use crate::cf_ip_filter::CachedCloudflareFilter;
use crate::cloudflare::{CloudflareHandle, SetResult, canonical_ip_key};
use crate::config::AppConfig;
use crate::notifier::Notifier;
use crate::pp::PP;
use crate::provider::{DetectionOutcome, IpType, ProviderClients};
use reqwest::Client;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

/// Run a single update cycle.
///
/// Returns whether every operation succeeded (including IP detection and
/// Cloudflare IP-range filtering). Only `@once` acts on this — it becomes the
/// process exit code. Under `@every` the caller discards it and the process
/// keeps running, so a failure there surfaces only as a log line; see
/// [`crate::run_schedule`].
#[allow(clippy::too_many_arguments)]
pub async fn update_once(
    config: &AppConfig,
    handle: &CloudflareHandle,
    notifier: &Notifier,
    cf_cache: &mut CachedCloudflareFilter,
    provider_clients: &ProviderClients,
    ppfmt: &PP,
    noop_reported: &mut HashSet<String>,
    range_client: &Client,
) -> bool {
    let mut all_ok = true;
    let mut messages: Vec<String> = Vec::new();

    // Detect IPv4 and IPv6 concurrently so a stalled family does not delay the
    // other, while logging and applying results in deterministic V4 -> V6 order.
    let mut detected_ips: BTreeMap<IpType, Vec<IpAddr>> = BTreeMap::new();
    let mut detection_failed: HashSet<IpType> = HashSet::new();

    for (ip_type, provider) in &config.providers {
        ppfmt.infof(&format!(
            "Detecting {} via {}",
            ip_type.describe(),
            provider.name()
        ));
    }

    let detect_family = |ip_type| async move {
        match config.providers.get(&ip_type) {
            Some(provider) => Some(
                provider
                    .detect(ip_type, config.detection_timeout, provider_clients, ppfmt)
                    .await,
            ),
            None => None,
        }
    };
    let (v4_outcome, v6_outcome) =
        tokio::join!(detect_family(IpType::V4), detect_family(IpType::V6));

    for (ip_type, outcome) in [(IpType::V4, v4_outcome), (IpType::V6, v6_outcome)] {
        let Some(outcome) = outcome else {
            continue;
        };
        match outcome {
            DetectionOutcome::Ips(ips) => {
                let ip_strs: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
                ppfmt.infof(&format!(
                    "Detected {}: {}",
                    ip_type.describe(),
                    ip_strs.join(", ")
                ));
                detected_ips.insert(ip_type, ips);
            }
            DetectionOutcome::NoIp => {
                ppfmt.warningf(&format!("No {} address detected", ip_type.describe()));
            }
            DetectionOutcome::Failed => {
                ppfmt.warningf(&format!(
                    "{} detection failed; skipping {} updates this cycle (existing records preserved)",
                    ip_type.describe(),
                    ip_type.describe()
                ));
                detection_failed.insert(ip_type);
                all_ok = false;
            }
        }
    }

    if config.reject_cloudflare_ips && !detected_ips.is_empty() {
        let need_v4 = detected_ips.contains_key(&IpType::V4);
        let need_v6 = detected_ips.contains_key(&IpType::V6);
        cf_cache
            .refresh_for(
                need_v4,
                need_v6,
                range_client,
                config.detection_timeout,
                ppfmt,
            )
            .await;

        for ip_type in [IpType::V4, IpType::V6] {
            let Some(ips) = detected_ips.get_mut(&ip_type) else {
                continue;
            };
            if let Some(cf_filter) = cf_cache.filter_for(ip_type) {
                let before_count = ips.len();
                ips.retain(|ip| {
                    if cf_filter.contains(ip) {
                        ppfmt.warningf(&format!(
                            "Rejected {ip}: matches Cloudflare IP range ({})",
                            ip_type.describe()
                        ));
                        false
                    } else {
                        true
                    }
                });
                if ips.is_empty() && before_count > 0 {
                    ppfmt.warningf(&format!(
                        "All detected {} addresses were Cloudflare IPs; skipping updates for this type",
                        ip_type.describe()
                    ));
                    // The real IP is unknown, not absent - preserve records.
                    detection_failed.insert(ip_type);
                    all_ok = false;
                }
            } else {
                ppfmt.warningf(&format!(
                    "Could not fetch Cloudflare {} IP ranges; skipping {} updates to avoid writing Cloudflare IPs",
                    ip_type.describe(),
                    ip_type.describe()
                ));
                detection_failed.insert(ip_type);
                detected_ips.remove(&ip_type);
                all_ok = false;
            }
        }
    }

    // A family without a usable IP this cycle is degraded: its records are
    // preserved and WAF updates are skipped this cycle.
    let any_degraded = config
        .providers
        .keys()
        .any(|ip_type| detected_ips.get(ip_type).is_none_or(|ips| ips.is_empty()));

    if let Some(zone_id) = config.zone_id.as_deref() {
        for (ip_type, domains) in &config.domains {
            let ips = detected_ips.get(ip_type).map(Vec::as_slice).unwrap_or(&[]);

            if ips.is_empty() {
                // Transient detection failure: the real IP is unknown, so never
                // touch existing records - not even with delete_on_failure set.
                if detection_failed.contains(ip_type) {
                    ppfmt.warningf(&format!(
                        "Skipping {} update for {}: IP detection failed (existing records preserved)",
                        ip_type.describe(),
                        domains.join(", ")
                    ));
                    continue;
                }
                // Definitive "no address of this family": deletion is the
                // documented delete_on_failure=true behavior; otherwise skip.
                if !config.delete_on_failure {
                    ppfmt.warningf(&format!(
                        "Skipping {} update for {}: no {} address detected (existing records preserved)",
                        ip_type.describe(),
                        domains.join(", "),
                        ip_type.describe()
                    ));
                    continue;
                }
            }

            let record_type = ip_type.record_type();

            for domain_str in domains {
                let result = handle
                    .set_ips(
                        zone_id,
                        domain_str,
                        record_type,
                        ips,
                        config.proxied,
                        config.ttl,
                        config.record_comment.as_deref(),
                        config.dry_run,
                        ppfmt,
                    )
                    .await;

                let noop_key = format!("{domain_str}:{record_type}");
                match result {
                    SetResult::Updated(previous) => {
                        noop_reported.remove(&noop_key);
                        let ip_strs: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
                        // A metadata-only rewrite (proxied/ttl/comment) reports
                        // Updated with an unchanged address set; that is not worth
                        // notifying about.
                        if addresses_changed(&previous, &ip_strs) {
                            if ips.is_empty() {
                                let reason = format!("未检测到 {} 地址", ip_type.describe());
                                messages.push(format!(
                                    "域名：{domain_str}\n已删除 DNS 记录（原地址 {}，{reason}）",
                                    previous.join(", ")
                                ));
                            } else {
                                messages.push(set_change_message(
                                    &format!("域名：{domain_str}"),
                                    &previous,
                                    &ip_strs,
                                ));
                            }
                        }
                    }
                    SetResult::Failed => {
                        // Operational problems stay in the logs; nothing is pushed.
                        noop_reported.remove(&noop_key);
                        all_ok = false;
                    }
                    SetResult::Noop => {
                        if noop_reported.insert(noop_key) {
                            ppfmt.infof(&format!("Record {domain_str} is up to date"));
                        }
                    }
                }
            }
        }
    }

    // Update WAF lists.
    // A WAF list holds IPs from every configured family, so updating it
    // while any family lacks a usable IP would silently strip that family's
    // IPs from the list. Transient failures always preserve the list; a
    // definitive absence preserves it too unless delete_on_failure is set.
    let all_ips: Vec<IpAddr> = detected_ips.values().flatten().copied().collect();
    for waf_list in &config.waf_lists {
        if !detection_failed.is_empty() {
            ppfmt.warningf(&format!(
                "Skipping WAF list {} update: IP detection failed (existing items preserved)",
                waf_list.describe()
            ));
            continue;
        }

        if !config.delete_on_failure && (any_degraded || all_ips.is_empty()) {
            ppfmt.warningf(&format!(
                "Skipping WAF list {} update: not all address families have an address (existing items preserved)",
                waf_list.describe()
            ));
            continue;
        }

        let result = handle
            .set_waf_list(
                waf_list,
                &all_ips,
                config.waf_list_item_comment.as_deref(),
                config.dry_run,
                ppfmt,
            )
            .await;

        let noop_key = format!("waf:{}", waf_list.describe());
        match result {
            SetResult::Updated(previous) => {
                noop_reported.remove(&noop_key);
                let all_ip_strs: Vec<String> = all_ips.iter().map(|ip| ip.to_string()).collect();
                // Same as the DNS path: a comment-only rewrite leaves the
                // address set alone and must not notify.
                if addresses_changed(&previous, &all_ip_strs) {
                    messages.push(set_change_message(
                        &format!("WAF 列表：{}", waf_list.list_name),
                        &previous,
                        &all_ip_strs,
                    ));
                }
            }
            SetResult::Failed => {
                // Operational problems stay in the logs; nothing is pushed.
                noop_reported.remove(&noop_key);
                all_ok = false;
            }
            SetResult::Noop => {
                if noop_reported.insert(noop_key) {
                    ppfmt.infof(&format!("WAF list {} is up to date", waf_list.describe()));
                }
            }
        }
    }

    // Notify only about content changes (an IP change rippling into records
    // or lists). Operational problems stay in the logs, and dry run changes
    // nothing, so it never notifies either.
    if !config.dry_run {
        notifier.send(&messages, ppfmt).await;
    }

    all_ok
}

/// Whether the managed address set actually changed.
///
/// `SetResult::Updated` also fires for metadata-only writes — a changed
/// `proxied`, `ttl`, or comment rewrites the record while the address stays the
/// same. Those must not notify, so the address sets are compared directly.
fn addresses_changed(previous: &[String], current: &[String]) -> bool {
    let old: HashSet<String> = previous.iter().map(|s| canonical_ip_key(s)).collect();
    let new: HashSet<String> = current.iter().map(|s| canonical_ip_key(s)).collect();
    old != new
}

/// Compose a labeled target and its address change for a notification.
/// Only called when [`addresses_changed`] is true.
fn set_change_message(target: &str, previous: &[String], current: &[String]) -> String {
    if current.is_empty() {
        return format!("{target}\n已清空（原地址 {}）", previous.join(", "));
    }
    let new = current.join(", ");
    if previous.is_empty() {
        return format!("{target}\n已添加：{new}");
    }
    format!("{target}\n{} -> {new}", previous.join(", "))
}

/// Delete records and WAF entries when the process stops.
pub async fn final_delete(config: &AppConfig, handle: &CloudflareHandle, ppfmt: &PP) -> bool {
    let mut all_ok = true;

    if let Some(zone_id) = config.zone_id.as_deref() {
        for (ip_type, domains) in &config.domains {
            let record_type = ip_type.record_type();

            for domain_str in domains {
                let deleted = handle
                    .final_delete(zone_id, domain_str, record_type, ppfmt)
                    .await;
                all_ok &= deleted;
            }
        }
    }

    for waf_list in &config.waf_lists {
        let cleared = handle.final_clear_waf_list(waf_list, ppfmt).await;
        all_ok &= cleared;
    }

    all_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudflare::{Auth, CloudflareHandle, Ttl, WAFList};
    use crate::config::{AppConfig, CronSchedule};
    use crate::notifier::{Notifier, TelegramNotifier};
    use crate::pp::PP;
    use crate::provider::{IpType, ProviderType};
    use std::net::IpAddr;
    use std::time::Duration;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn pp() -> PP {
        PP::new(true)
    }

    fn empty_notifier() -> Notifier {
        Notifier::new(None)
    }

    fn make_config(
        providers: BTreeMap<IpType, ProviderType>,
        domains: BTreeMap<IpType, Vec<String>>,
        waf_lists: Vec<WAFList>,
        dry_run: bool,
    ) -> AppConfig {
        let mut config = make_config_preserving(providers, domains, waf_lists, dry_run);
        config.delete_on_failure = true;
        config
    }

    fn make_config_preserving(
        providers: BTreeMap<IpType, ProviderType>,
        domains: BTreeMap<IpType, Vec<String>>,
        waf_lists: Vec<WAFList>,
        dry_run: bool,
    ) -> AppConfig {
        AppConfig {
            auth: Auth::token("test-token"),
            account_id: Some("account-123".to_string()),
            zone_id: Some("zone-abc".to_string()),
            providers,
            domains,
            waf_lists,
            update_cron: CronSchedule::Once,
            update_on_start: true,
            delete_on_stop: false,
            delete_on_failure: false,
            ttl: Ttl::AUTO,
            proxied: false,
            record_comment: None,
            managed_comment_regex: None,
            waf_list_item_comment: None,
            managed_waf_comment_regex: None,
            detection_timeout: Duration::from_secs(5),
            update_timeout: Duration::from_secs(5),
            reject_cloudflare_ips: false,
            dry_run,
            quiet: true,
            name: None,
            telegram: None,
            bark: None,
            webhook: None,
        }
    }

    fn handle(base_url: &str) -> CloudflareHandle {
        CloudflareHandle::with_base_url(base_url, Auth::token("test-token"))
    }

    fn dns_records_empty() -> serde_json::Value {
        serde_json::json!({ "result": [] })
    }

    fn dns_records_one(id: &str, name: &str, content: &str) -> serde_json::Value {
        serde_json::json!({
            "result": [{
                "id": id,
                "name": name,
                "content": content,
                "proxied": false,
                "ttl": 1,
                "comment": null
            }]
        })
    }

    fn dns_record_created(id: &str, name: &str, content: &str) -> serde_json::Value {
        serde_json::json!({
            "result": {
                "id": id,
                "name": name,
                "content": content,
                "proxied": false,
                "ttl": 1,
                "comment": null
            }
        })
    }

    fn waf_lists_response(list_id: &str, list_name: &str) -> serde_json::Value {
        serde_json::json!({
            "result": [{ "id": list_id, "name": list_name }]
        })
    }

    fn waf_items_response(items: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "result": items })
    }

    async fn mock_waf_replace(server: &MockServer, account_id: &str, list_id: &str) {
        Mock::given(method("PUT"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "result": { "operation_id": "op-1" }
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/bulk_operations/op-1"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "result": { "status": "completed" }
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    async fn run_update(
        config: &AppConfig,
        cf: &CloudflareHandle,
        notifier: &Notifier,
        cf_cache: &mut CachedCloudflareFilter,
        noop_reported: &mut HashSet<String>,
    ) -> bool {
        let clients = ProviderClients::for_tests();
        let ppfmt = pp();
        update_once(
            config,
            cf,
            notifier,
            cf_cache,
            &clients,
            &ppfmt,
            noop_reported,
            &crate::test_client(),
        )
        .await
    }

    #[tokio::test]
    async fn test_update_once_creates_new_record() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_record_created("rec-1", domain, ip)),
            )
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_noop_when_record_up_to_date() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_records_one("rec-1", domain, ip)),
            )
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let mut cf_cache = CachedCloudflareFilter::new();
        let mut noop_reported = HashSet::new();

        assert!(
            run_update(
                &config,
                &cf,
                &empty_notifier(),
                &mut cf_cache,
                &mut noop_reported
            )
            .await
        );
        assert!(noop_reported.contains("home.example.com:A"));

        assert!(
            run_update(
                &config,
                &cf,
                &empty_notifier(),
                &mut cf_cache,
                &mut noop_reported
            )
            .await
        );
        assert_eq!(noop_reported.len(), 1);
    }

    #[tokio::test]
    async fn test_update_once_noop_reported_cleared_on_change() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let old_ip = "198.51.100.42";
        let new_ip = "198.51.100.99";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_records_one("rec-1", domain, old_ip)),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/zones/{zone_id}/dns_records/rec-1")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(dns_record_created("rec-1", domain, new_ip)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![new_ip.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let mut noop_reported = HashSet::new();
        noop_reported.insert("home.example.com:A".to_string());

        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut noop_reported,
        )
        .await;
        assert!(ok);
        assert!(!noop_reported.contains("home.example.com:A"));
    }

    #[tokio::test]
    async fn test_update_once_empty_ip_detection_with_none_provider() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::None);
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    /// A transient detection failure must preserve existing DNS records even
    /// with delete_on_failure enabled, and return false so `@once` exits non-zero.
    #[tokio::test]
    async fn test_update_once_detection_failure_skips_dns_update_and_reports_failure() {
        let server = MockServer::start().await;
        let domain = "home.example.com";

        Mock::given(method("GET"))
            .and(path("/detect-ip"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::CustomURL {
                url: format!("{}/detect-ip", server.uri()),
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());

        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok, "detection failure must surface as false for @once");
    }

    /// When Cloudflare IP ranges fail to load for IPv6, IPv4 updates still
    /// succeed while IPv6 fails closed and the cycle returns false.
    #[tokio::test]
    async fn test_update_once_cf_range_failure_is_isolated_per_family() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";

        Mock::given(method("GET"))
            .and(path("/ips-v4"))
            .respond_with(ResponseTemplate::new(200).set_body_string("104.16.0.0/13\n"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ips-v6"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_record_created(
                "rec-v4",
                "v4.example.com",
                "198.51.100.42",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec!["198.51.100.42".parse().unwrap()],
            },
        );
        providers.insert(
            IpType::V6,
            ProviderType::Literal {
                ips: vec!["2001:db8::1".parse().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec!["v4.example.com".to_string()]);
        domains.insert(IpType::V6, vec!["v6.example.com".to_string()]);

        let mut config = make_config_preserving(providers, domains, vec![], false);
        config.reject_cloudflare_ips = true;
        let cf = handle(&server.uri());
        let mut cf_cache = CachedCloudflareFilter::with_urls(
            format!("{}/ips-v4", server.uri()),
            format!("{}/ips-v6", server.uri()),
        );

        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut cf_cache,
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok, "V6 range load failure should mark cycle unsuccessful");
    }

    #[tokio::test]
    async fn test_update_once_no_ip_deletes_records_with_delete_on_failure() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let record_id = "rec-stale";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_one(
                record_id,
                domain,
                "198.51.100.42",
            )))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/zones/{zone_id}/dns_records/{record_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": { "id": record_id }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::None);
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_no_ip_skips_when_delete_on_failure_disabled() {
        let server = MockServer::start().await;
        let domain = "home.example.com";

        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::None);
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config_preserving(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok, "definitive NoIp skip should not be an error");
    }

    #[tokio::test]
    async fn test_update_once_detection_failure_skips_waf_update() {
        let server = MockServer::start().await;
        let account_id = "acc-123";

        Mock::given(method("GET"))
            .and(path("/detect-ip"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_lists_response("list-id-1", "my_list")),
            )
            .expect(0)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::CustomURL {
                url: format!("{}/detect-ip", server.uri()),
            },
        );
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: "my_list".to_string(),
        };

        let config = make_config(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok);
    }

    #[tokio::test]
    async fn test_update_once_no_ip_preserves_waf_list_when_delete_on_failure_disabled() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let list_id = "list-id-1";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "result": { "operation_id": "op-1" }
            })))
            .expect(0)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::Literal { ips: Vec::new() });
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config_preserving(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_partial_detection_failure_skips_waf_update() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let ip_v4 = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path("/detect-ip"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_lists_response("list-id-1", "my_list")),
            )
            .expect(0)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip_v4.parse::<IpAddr>().unwrap()],
            },
        );
        providers.insert(
            IpType::V6,
            ProviderType::CustomURL {
                url: format!("{}/detect-ip", server.uri()),
            },
        );
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: "my_list".to_string(),
        };

        let config = make_config(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok);
    }

    #[tokio::test]
    async fn test_update_once_dry_run_does_not_create_record() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(providers, domains, vec![], true);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_with_waf_list() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let list_id = "list-id-1";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_items_response(&serde_json::json!([]))),
            )
            .mount(&server)
            .await;
        mock_waf_replace(&server, account_id, list_id).await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_waf_list_dry_run() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let list_id = "list-id-1";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_items_response(&serde_json::json!([]))),
            )
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(providers, BTreeMap::new(), vec![waf_list], true);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_waf_list_not_found_returns_false() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "result": [] })),
            )
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok);
    }

    #[tokio::test]
    async fn test_update_once_v4_and_v6_domains() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain_v4 = "v4.example.com";
        let domain_v6 = "v6.example.com";
        let ip_v4 = "198.51.100.42";
        let ip_v6 = "2001:db8::1";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(dns_record_created("rec-v4", domain_v4, ip_v4)),
            )
            .expect(2)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip_v4.parse::<IpAddr>().unwrap()],
            },
        );
        providers.insert(
            IpType::V6,
            ProviderType::Literal {
                ips: vec![ip_v6.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain_v4.to_string()]);
        domains.insert(IpType::V6, vec![domain_v6.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_update_once_no_providers_no_domains() {
        let server = MockServer::start().await;
        let config = make_config(BTreeMap::new(), BTreeMap::new(), vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_final_delete_removes_dns_records() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let record_id = "rec-to-delete";
        let ip = "198.51.100.1";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_records_one(record_id, domain, ip)),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/zones/{zone_id}/dns_records/{record_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": { "id": record_id }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(BTreeMap::new(), domains, vec![], false);
        let cf = handle(&server.uri());
        assert!(final_delete(&config, &cf, &pp()).await);
    }

    #[tokio::test]
    async fn test_final_delete_noop_when_no_records() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;

        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let config = make_config(BTreeMap::new(), domains, vec![], false);
        let cf = handle(&server.uri());
        assert!(final_delete(&config, &cf, &pp()).await);
    }

    #[tokio::test]
    async fn test_final_delete_clears_waf_list() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let list_id = "list-id-1";
        let item_id = "item-abc";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(waf_items_response(
                &serde_json::json!([
                    { "id": item_id, "ip": ip, "comment": null }
                ]),
            )))
            .mount(&server)
            .await;
        mock_waf_replace(&server, account_id, list_id).await;

        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(BTreeMap::new(), BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        assert!(final_delete(&config, &cf, &pp()).await);
    }

    #[tokio::test]
    async fn test_final_delete_waf_list_no_items() {
        let server = MockServer::start().await;
        let account_id = "acc-123";
        let list_name = "my_list";
        let list_id = "list-id-1";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_items_response(&serde_json::json!([]))),
            )
            .mount(&server)
            .await;

        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(BTreeMap::new(), BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        assert!(final_delete(&config, &cf, &pp()).await);
    }

    #[tokio::test]
    async fn test_final_delete_dns_and_waf() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let record_id = "rec-del";
        let ip = "198.51.100.5";
        let account_id = "acc-999";
        let list_name = "ddns_ips";
        let list_id = "list-xyz";
        let item_id = "item-xyz";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_records_one(record_id, domain, ip)),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/zones/{zone_id}/dns_records/{record_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": { "id": record_id }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(waf_lists_response(list_id, list_name)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/accounts/{account_id}/rules/lists/{list_id}/items"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(waf_items_response(
                &serde_json::json!([
                    { "id": item_id, "ip": ip, "comment": null }
                ]),
            )))
            .mount(&server)
            .await;
        mock_waf_replace(&server, account_id, list_id).await;

        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: list_name.to_string(),
        };

        let config = make_config(BTreeMap::new(), domains, vec![waf_list], false);
        let cf = handle(&server.uri());
        assert!(final_delete(&config, &cf, &pp()).await);
    }

    #[tokio::test]
    async fn test_update_once_literal_v4_not_used_for_v6_domain() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain_v6 = "v6only.example.com";
        let ip_v4 = "198.51.100.1";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip_v4.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V6, vec![domain_v6.to_string()]);

        let config = make_config(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_skip_v4_domains_when_v4_has_no_ip() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let ip_v6 = "2001:db8::1";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_record_created(
                "rec-1",
                "v6.example.com",
                ip_v6,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::None);
        providers.insert(
            IpType::V6,
            ProviderType::Literal {
                ips: vec![ip_v6.parse().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec!["v4.example.com".to_string()]);
        domains.insert(IpType::V6, vec!["v6.example.com".to_string()]);

        let config = make_config_preserving(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_skip_v6_domains_when_v6_has_no_ip() {
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let ip_v4 = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_records_empty()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/zones/{zone_id}/dns_records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(dns_record_created(
                "rec-1",
                "v4.example.com",
                ip_v4,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip_v4.parse().unwrap()],
            },
        );
        providers.insert(IpType::V6, ProviderType::None);
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec!["v4.example.com".to_string()]);
        domains.insert(IpType::V6, vec!["v6.example.com".to_string()]);

        let config = make_config_preserving(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn test_skip_all_domains_when_both_have_no_ip() {
        let server = MockServer::start().await;
        let mut providers = BTreeMap::new();
        providers.insert(IpType::V4, ProviderType::None);
        providers.insert(IpType::V6, ProviderType::None);
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec!["v4.example.com".to_string()]);
        domains.insert(IpType::V6, vec!["v6.example.com".to_string()]);

        let config = make_config_preserving(providers, domains, vec![], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[test]
    fn set_change_message_covers_add_update_and_clear() {
        assert_eq!(
            set_change_message("域名：a.example.com", &[], &["1.2.3.4".to_string()]),
            "域名：a.example.com\n已添加：1.2.3.4"
        );
        assert_eq!(
            set_change_message(
                "域名：a.example.com",
                &["1.2.3.4".to_string()],
                &["5.6.7.8".to_string()]
            ),
            "域名：a.example.com\n1.2.3.4 -> 5.6.7.8"
        );
        assert_eq!(
            set_change_message("WAF 列表：my_list", &["1.2.3.4".to_string()], &[]),
            "WAF 列表：my_list\n已清空（原地址 1.2.3.4）"
        );
    }

    #[test]
    fn addresses_changed_ignores_order_and_ipv6_formatting() {
        let one = ["1.2.3.4".to_string()];
        let two = ["1.2.3.4".to_string(), "5.6.7.8".to_string()];
        let two_reordered = ["5.6.7.8".to_string(), "1.2.3.4".to_string()];

        assert!(!addresses_changed(&one, &one));
        assert!(!addresses_changed(&two, &two_reordered));
        assert!(!addresses_changed(&[], &[]));
        assert!(!addresses_changed(
            &["2001:0DB8::1".to_string()],
            &["2001:db8::1".to_string()]
        ));

        assert!(addresses_changed(&one, &two));
        assert!(addresses_changed(&two, &one));
        assert!(addresses_changed(&[], &one));
        assert!(addresses_changed(&one, &[]));
        assert!(addresses_changed(&one, &["5.6.7.8".to_string()]));
    }

    #[tokio::test]
    async fn metadata_only_change_updates_record_without_notifying() {
        crate::init_crypto();
        let server = MockServer::start().await;
        let zone_id = "zone-abc";
        let domain = "home.example.com";
        let ip = "198.51.100.42";

        Mock::given(method("GET"))
            .and(path_regex(format!("/zones/{zone_id}/dns_records")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_records_one("rec-1", domain, ip)),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/zones/{zone_id}/dns_records/rec-1")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(dns_record_created("rec-1", domain, ip)),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/botbot-token/sendMessage"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let notifier = Notifier::new(None).with_telegram(
            TelegramNotifier::with_api_base("bot-token", "1", &server.uri()).unwrap(),
        );
        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec![ip.parse::<IpAddr>().unwrap()],
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec![domain.to_string()]);

        let mut config = make_config(providers, domains, vec![], false);
        config.proxied = true;

        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &notifier,
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn detection_failure_does_not_notify() {
        crate::init_crypto();
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/detect-ip"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/botbot-token/sendMessage"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let notifier = Notifier::new(None).with_telegram(
            TelegramNotifier::with_api_base("bot-token", "1", &server.uri()).unwrap(),
        );
        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::CustomURL {
                url: format!("{}/detect-ip", server.uri()),
            },
        );
        let mut domains = BTreeMap::new();
        domains.insert(IpType::V4, vec!["home.example.com".to_string()]);
        let config = make_config(providers, domains, vec![], false);

        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &notifier,
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(!ok);
    }

    #[tokio::test]
    async fn test_update_once_partial_no_ip_preserves_waf_list() {
        let server = MockServer::start().await;
        let account_id = "acc-123";

        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/rules/lists")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(waf_lists_response("list-id-1", "my_list")),
            )
            .expect(0)
            .mount(&server)
            .await;

        let mut providers = BTreeMap::new();
        providers.insert(
            IpType::V4,
            ProviderType::Literal {
                ips: vec!["198.51.100.42".parse().unwrap()],
            },
        );
        providers.insert(IpType::V6, ProviderType::None);
        let waf_list = WAFList {
            account_id: account_id.to_string(),
            list_name: "my_list".to_string(),
        };

        let config = make_config_preserving(providers, BTreeMap::new(), vec![waf_list], false);
        let cf = handle(&server.uri());
        let ok = run_update(
            &config,
            &cf,
            &empty_notifier(),
            &mut CachedCloudflareFilter::new(),
            &mut HashSet::new(),
        )
        .await;
        assert!(ok);
    }
}
