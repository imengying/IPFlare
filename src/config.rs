use crate::cloudflare::{Auth, Ttl, WAFList};
use crate::domain;
use crate::notifier::{BarkNotifier, Notifier, TelegramNotifier, WebhookNotifier};
use crate::pp::PP;
use crate::provider::{IpType, ProviderType};
use reqwest::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const DEFAULT_BARK_SERVER: &str = "https://api.day.app";

/// Runtime configuration after parsing and validating the JSON config file.
pub struct AppConfig {
    pub auth: Auth,
    pub account_id: Option<String>,
    pub zone_id: Option<String>,
    pub providers: BTreeMap<IpType, ProviderType>,
    pub domains: BTreeMap<IpType, Vec<String>>,
    pub waf_lists: Vec<WAFList>,
    pub update_cron: CronSchedule,
    pub update_on_start: bool,
    pub delete_on_stop: bool,
    pub delete_on_failure: bool,
    pub ttl: Ttl,
    pub proxied: bool,
    pub record_comment: Option<String>,
    pub managed_comment_regex: Option<regex_lite::Regex>,
    pub waf_list_item_comment: Option<String>,
    pub managed_waf_comment_regex: Option<regex_lite::Regex>,
    pub detection_timeout: Duration,
    pub update_timeout: Duration,
    pub reject_cloudflare_ips: bool,
    pub dry_run: bool,
    pub quiet: bool,
    pub name: Option<String>,
    pub telegram: Option<TelegramConfig>,
    pub bark: Option<BarkConfig>,
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
}

/// Bark push credentials. `server` is filled in during parsing, so the runtime
/// configuration always holds a complete target.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarkConfig {
    pub device_key: String,
    #[serde(default = "default_bark_server")]
    pub server: String,
    #[serde(default)]
    pub group: Option<String>,
}

/// Generic HTTP JSON webhook configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum CronSchedule {
    Every(Duration),
    Once,
}

impl CronSchedule {
    pub fn describe(&self) -> String {
        match self {
            CronSchedule::Every(duration) => format!("@every {}s", duration.as_secs()),
            CronSchedule::Once => "@once".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    api_token: String,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    zone_id: Option<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    ipv4_domains: Vec<String>,
    #[serde(default)]
    ipv6_domains: Vec<String>,
    #[serde(default = "default_ipv4_provider")]
    ipv4_provider: String,
    #[serde(default = "default_ipv6_provider")]
    ipv6_provider: String,
    #[serde(default)]
    waf_lists: Vec<String>,
    #[serde(default = "default_schedule")]
    schedule: String,
    #[serde(default = "default_true")]
    update_on_start: bool,
    #[serde(default)]
    delete_on_stop: bool,
    #[serde(default)]
    delete_on_failure: bool,
    #[serde(default = "default_ttl")]
    ttl: i64,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    record_comment: Option<String>,
    #[serde(default)]
    managed_records_comment_regex: Option<String>,
    #[serde(default)]
    waf_list_item_comment: Option<String>,
    #[serde(default)]
    managed_waf_list_items_comment_regex: Option<String>,
    #[serde(default = "default_detection_timeout")]
    detection_timeout: String,
    #[serde(default = "default_update_timeout")]
    update_timeout: String,
    #[serde(default = "default_true")]
    reject_cloudflare_ips: bool,
    #[serde(default)]
    quiet: bool,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    telegram: Option<TelegramConfig>,
    #[serde(default)]
    bark: Option<BarkConfig>,
    #[serde(default)]
    webhook: Option<WebhookConfig>,
}

fn default_true() -> bool {
    true
}

fn default_ipv4_provider() -> String {
    "cloudflare.trace".to_string()
}

fn default_ipv6_provider() -> String {
    "none".to_string()
}

fn default_schedule() -> String {
    "@every 5m".to_string()
}

fn default_ttl() -> i64 {
    1
}

fn default_detection_timeout() -> String {
    "10s".to_string()
}

fn default_update_timeout() -> String {
    "30s".to_string()
}

fn parse_duration(input: &str, field: &str) -> Result<Duration, String> {
    let input = input.trim();
    let (number, multiplier) = if let Some(value) = input.strip_suffix('s') {
        (value, 1)
    } else if let Some(value) = input.strip_suffix('m') {
        (value, 60)
    } else if let Some(value) = input.strip_suffix('h') {
        (value, 60 * 60)
    } else {
        (input, 1)
    };

    let value = number
        .parse::<u64>()
        .map_err(|_| format!("Invalid {field} duration '{input}'"))?;
    let seconds = value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("{field} duration is too large"))?;
    if seconds == 0 {
        return Err(format!("{field} duration must be greater than zero"));
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_schedule(input: &str) -> Result<CronSchedule, String> {
    let input = input.trim();
    if input == "@once" {
        return Ok(CronSchedule::Once);
    }
    let duration = input.strip_prefix("@every ").ok_or_else(|| {
        format!("Invalid schedule '{input}'; expected '@every <duration>' or '@once'")
    })?;
    Ok(CronSchedule::Every(parse_duration(duration, "schedule")?))
}

fn parse_regex(value: Option<String>, field: &str) -> Result<Option<regex_lite::Regex>, String> {
    non_empty(value)
        .map(|pattern| {
            regex_lite::Regex::new(&pattern)
                .map_err(|error| format!("Invalid {field} regex: {error}"))
        })
        .transpose()
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn clean_list(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

fn clean_domains(values: Vec<String>, field: &str) -> Result<Vec<String>, String> {
    let mut domains = Vec::new();
    for value in values {
        if value.trim().is_empty() {
            continue;
        }
        let normalized = domain::normalize_name(&value)
            .map_err(|error| format!("Invalid {field} entry: {error}"))?;
        if !domains.contains(&normalized) {
            domains.push(normalized);
        }
    }
    Ok(domains)
}

fn parse_optional_resource_id(
    value: Option<String>,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(value) = non_empty(value) else {
        return Ok(None);
    };
    if value.len() != 32 || !value.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(format!(
            "{field} must be a 32-character hexadecimal Cloudflare ID"
        ));
    }
    Ok(Some(value.to_ascii_lowercase()))
}

fn parse_telegram(config: Option<TelegramConfig>) -> Result<Option<TelegramConfig>, String> {
    config
        .map(|config| {
            let bot_token = config.bot_token.trim().to_string();
            let chat_id = config.chat_id.trim().to_string();
            if bot_token.is_empty() {
                return Err("telegram.bot_token must not be empty".to_string());
            }
            if chat_id.is_empty() {
                return Err("telegram.chat_id must not be empty".to_string());
            }
            Ok(TelegramConfig { bot_token, chat_id })
        })
        .transpose()
}

fn default_bark_server() -> String {
    DEFAULT_BARK_SERVER.to_string()
}

fn validate_http_url(url: &str, field: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|error| format!("Invalid {field} URL '{url}': {error}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(format!("{field} must use http or https: {url}"));
    }
    Ok(url.to_string())
}

fn parse_bark(config: Option<BarkConfig>) -> Result<Option<BarkConfig>, String> {
    config
        .map(|config| {
            let device_key = config.device_key.trim().to_string();
            if device_key.is_empty() {
                return Err("bark.device_key must not be empty".to_string());
            }

            // An omitted or blank server means the public Bark server; only a
            // self-hosted instance has to set it.
            let server = config.server.trim();
            let server = if server.is_empty() {
                default_bark_server()
            } else {
                validate_http_url(server, "bark.server")?
            };

            Ok(BarkConfig {
                device_key,
                server,
                group: non_empty(config.group),
            })
        })
        .transpose()
}

fn parse_webhook(config: Option<WebhookConfig>) -> Result<Option<WebhookConfig>, String> {
    config
        .map(|config| {
            let url = config.url.trim();
            if url.is_empty() {
                return Err("webhook.url must not be empty".to_string());
            }
            let url = validate_http_url(url, "webhook.url")?;

            let mut headers = BTreeMap::new();
            for (key, value) in config.headers {
                let key = key.trim().to_string();
                let value = value.trim().to_string();
                HeaderName::from_bytes(key.as_bytes())
                    .map_err(|error| format!("Invalid webhook header name '{key}': {error}"))?;
                HeaderValue::from_str(&value).map_err(|error| {
                    format!("Invalid webhook header value for '{key}': {error}")
                })?;
                headers.insert(key, value);
            }

            Ok(WebhookConfig { url, headers })
        })
        .transpose()
}

fn parse_config_content(content: &str, source: &str, dry_run: bool) -> Result<AppConfig, String> {
    let file: FileConfig = serde_json::from_str(content)
        .map_err(|error| format!("Error parsing {source}: {error}"))?;

    let api_token = file.api_token.trim();
    if api_token.is_empty() {
        return Err("api_token must not be empty".to_string());
    }
    let account_id = parse_optional_resource_id(file.account_id, "account_id")?;
    let zone_id = parse_optional_resource_id(file.zone_id, "zone_id")?;

    let ipv4_provider = ProviderType::parse(&file.ipv4_provider)
        .map_err(|error| format!("Invalid ipv4_provider: {error}"))?;
    let ipv6_provider = ProviderType::parse(&file.ipv6_provider)
        .map_err(|error| format!("Invalid ipv6_provider: {error}"))?;
    let ipv4_enabled = !matches!(ipv4_provider, ProviderType::None);
    let ipv6_enabled = !matches!(ipv6_provider, ProviderType::None);
    let mut providers = BTreeMap::new();
    if ipv4_enabled {
        providers.insert(IpType::V4, ipv4_provider);
    }
    if ipv6_enabled {
        providers.insert(IpType::V6, ipv6_provider);
    }
    if providers.is_empty() {
        return Err("No IP provider enabled; configure ipv4_provider or ipv6_provider".to_string());
    }

    let shared_domains = clean_domains(file.domains, "domains")?;
    let ipv4_only_domains = clean_domains(file.ipv4_domains, "ipv4_domains")?;
    if !ipv4_only_domains.is_empty() && !ipv4_enabled {
        return Err("ipv4_domains configured but ipv4_provider is disabled (none)".to_string());
    }
    let ipv6_only_domains = clean_domains(file.ipv6_domains, "ipv6_domains")?;
    if !ipv6_only_domains.is_empty() && !ipv6_enabled {
        return Err("ipv6_domains configured but ipv6_provider is disabled (none)".to_string());
    }

    let mut ipv4_domains = shared_domains.clone();
    ipv4_domains.extend(ipv4_only_domains);
    ipv4_domains.sort();
    ipv4_domains.dedup();
    let mut ipv6_domains = shared_domains;
    ipv6_domains.extend(ipv6_only_domains);
    ipv6_domains.sort();
    ipv6_domains.dedup();
    let mut domains = BTreeMap::new();
    if ipv4_enabled && !ipv4_domains.is_empty() {
        domains.insert(IpType::V4, ipv4_domains);
    }
    if ipv6_enabled && !ipv6_domains.is_empty() {
        domains.insert(IpType::V6, ipv6_domains);
    }

    let raw_waf_lists = clean_list(file.waf_lists);
    let waf_lists = if raw_waf_lists.is_empty() {
        Vec::new()
    } else {
        let Some(ref account_id) = account_id else {
            return Err("account_id is required when waf_lists is configured".to_string());
        };
        raw_waf_lists
            .into_iter()
            .map(|value| WAFList::new(account_id, &value))
            .collect::<Result<Vec<_>, _>>()?
    };

    if domains.is_empty() && waf_lists.is_empty() {
        return Err(
            "No update targets configured; add domains, ipv4_domains, ipv6_domains, or waf_lists"
                .to_string(),
        );
    }
    if !domains.is_empty() && zone_id.is_none() {
        return Err("zone_id is required when domains are configured".to_string());
    }

    let update_cron = parse_schedule(&file.schedule)?;
    if matches!(update_cron, CronSchedule::Once) {
        if !file.update_on_start {
            return Err("update_on_start must be true when schedule is @once".to_string());
        }
        if file.delete_on_stop {
            return Err("delete_on_stop must be false when schedule is @once".to_string());
        }
    }

    let record_comment = non_empty(file.record_comment);
    let managed_comment_regex = parse_regex(
        file.managed_records_comment_regex,
        "managed_records_comment_regex",
    )?;
    if let Some(regex) = &managed_comment_regex {
        let comment = record_comment.as_deref().unwrap_or("");
        if !regex.is_match(comment) {
            return Err(format!(
                "record_comment '{comment}' does not match managed_records_comment_regex '{}'",
                regex.as_str()
            ));
        }
    }
    let waf_list_item_comment = non_empty(file.waf_list_item_comment);
    let managed_waf_comment_regex = parse_regex(
        file.managed_waf_list_items_comment_regex,
        "managed_waf_list_items_comment_regex",
    )?;
    if let Some(regex) = &managed_waf_comment_regex {
        let comment = waf_list_item_comment.as_deref().unwrap_or("");
        if !regex.is_match(comment) {
            return Err(format!(
                "waf_list_item_comment '{comment}' does not match managed_waf_list_items_comment_regex '{}'",
                regex.as_str()
            ));
        }
    }

    Ok(AppConfig {
        auth: Auth::token(api_token),
        account_id,
        zone_id,
        providers,
        domains,
        waf_lists,
        update_cron,
        update_on_start: file.update_on_start,
        delete_on_stop: file.delete_on_stop,
        delete_on_failure: file.delete_on_failure,
        ttl: Ttl::new(file.ttl),
        proxied: file.proxied,
        record_comment,
        managed_comment_regex,
        waf_list_item_comment,
        managed_waf_comment_regex,
        detection_timeout: parse_duration(&file.detection_timeout, "detection_timeout")?,
        update_timeout: parse_duration(&file.update_timeout, "update_timeout")?,
        reject_cloudflare_ips: file.reject_cloudflare_ips,
        dry_run,
        quiet: file.quiet,
        name: non_empty(file.name),
        telegram: parse_telegram(file.telegram)?,
        bark: parse_bark(file.bark)?,
        webhook: parse_webhook(file.webhook)?,
    })
}

pub fn load_config(path: &Path, dry_run: bool) -> Result<AppConfig, String> {
    let display = path.display().to_string();
    let content = std::fs::read_to_string(path)
        .map_err(|error| format!("Error reading {display}: {error}"))?;
    parse_config_content(&content, &display, dry_run)
}

/// Build the notifier from the configured channels. Every channel is optional
/// and independent: one failing to set up must not disable the others, so
/// failures are reported and the remaining channels still run. With nothing
/// configured the returned notifier simply never sends.
pub fn setup_notifier(config: &AppConfig, ppfmt: &PP) -> Notifier {
    let mut notifier = Notifier::new(config.name.clone());

    if let Some(telegram) = &config.telegram {
        match TelegramNotifier::new(&telegram.bot_token, &telegram.chat_id) {
            Ok(client) => {
                notifier = notifier.with_telegram(client);
                ppfmt.infof("Notifications: Telegram");
            }
            Err(error) => {
                ppfmt.warningf(&format!("Failed to setup Telegram notifications: {error}"));
            }
        }
    }

    if let Some(bark) = &config.bark {
        match BarkNotifier::new(&bark.device_key, &bark.server, bark.group.clone()) {
            Ok(client) => {
                notifier = notifier.with_bark(client);
                ppfmt.infof("Notifications: Bark");
            }
            Err(error) => {
                ppfmt.warningf(&format!("Failed to setup Bark notifications: {error}"));
            }
        }
    }

    if let Some(webhook) = &config.webhook {
        match WebhookNotifier::new(&webhook.url, &webhook.headers) {
            Ok(client) => {
                notifier = notifier.with_webhook(client);
                ppfmt.infof("Notifications: Webhook");
            }
            Err(error) => {
                ppfmt.warningf(&format!("Failed to setup Webhook notifications: {error}"));
            }
        }
    }

    notifier
}

pub fn print_config_summary(config: &AppConfig, ppfmt: &PP) {
    let inner = ppfmt.indent();
    ppfmt.infof("Configuration:");
    if let Some(name) = &config.name {
        inner.infof(&format!("Instance name: {name}"));
    }
    if let Some(account_id) = &config.account_id {
        inner.infof(&format!("Account ID: {account_id}"));
    }
    if let Some(zone_id) = &config.zone_id {
        inner.infof(&format!("Zone ID: {zone_id}"));
    }

    for ip_type in [IpType::V4, IpType::V6] {
        if let Some(domains) = config.domains.get(&ip_type) {
            inner.infof(&format!(
                "{} domains: {}",
                ip_type.describe(),
                domains.join(", ")
            ));
        }
        if let Some(provider) = config.providers.get(&ip_type) {
            inner.infof(&format!(
                "{} provider: {}",
                ip_type.describe(),
                provider.name()
            ));
        }
    }

    for waf_list in &config.waf_lists {
        inner.infof(&format!("WAF list: {}", waf_list.describe()));
    }
    inner.infof(&format!("TTL: {}", config.ttl.describe()));
    if config.proxied && config.ttl != Ttl::AUTO {
        inner.warningf("TTL is ignored while proxied is enabled (Cloudflare enforces auto TTL)");
    }
    inner.infof(&format!("Schedule: {}", config.update_cron.describe()));
    if config.delete_on_stop {
        inner.infof("Delete on stop: enabled");
    }
    if !config.reject_cloudflare_ips {
        inner.warningf("Cloudflare IP rejection: disabled");
    }
    if let Some(comment) = &config.record_comment {
        inner.infof(&format!("Record comment: {comment}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> Result<AppConfig, String> {
        parse_config_content(content, "config.json", false)
    }

    fn minimal_config(extra: &str) -> String {
        format!(
            r#"{{
                "api_token": "test-token",
                "zone_id": "22222222222222222222222222222222",
                "domains": ["example.com"],
                {extra}
                "quiet": true
            }}"#
        )
    }

    #[test]
    fn parses_minimal_dns_config_without_account_id() {
        let config = parse(&minimal_config("")).unwrap();
        assert_eq!(config.auth.0, "test-token");
        assert_eq!(config.account_id, None);
        assert_eq!(
            config.zone_id.as_deref(),
            Some("22222222222222222222222222222222")
        );
        assert_eq!(config.domains[&IpType::V4], ["example.com"]);
        assert!(!config.domains.contains_key(&IpType::V6));
        assert!(
            matches!(config.update_cron, CronSchedule::Every(duration) if duration == Duration::from_secs(300))
        );
        assert_eq!(config.ttl, Ttl::AUTO);
    }

    #[test]
    fn parses_waf_only_config_without_zone_id() {
        let config = parse(
            r#"{
                "api_token": "test-token",
                "account_id": "11111111111111111111111111111111",
                "waf_lists": ["allow_list"]
            }"#,
        )
        .unwrap();
        assert_eq!(config.zone_id, None);
        assert_eq!(config.waf_lists.len(), 1);
        assert!(config.domains.is_empty());
    }

    #[test]
    fn requires_zone_id_for_domains_and_account_id_for_waf_lists() {
        let missing_zone = parse(
            r#"{
                "api_token": "test-token",
                "domains": ["example.com"]
            }"#,
        )
        .err()
        .unwrap();
        assert!(missing_zone.contains("zone_id is required"));

        let missing_account = parse(
            r#"{
                "api_token": "test-token",
                "waf_lists": ["allow_list"]
            }"#,
        )
        .err()
        .unwrap();
        assert!(missing_account.contains("account_id is required"));
    }

    #[test]
    fn example_config_is_valid() {
        parse(include_str!("../config-example.json")).unwrap();
    }

    #[test]
    fn separates_ip_specific_domains() {
        let config = parse(
            r#"{
                "api_token": "test-token",
                "zone_id": "22222222222222222222222222222222",
                "ipv4_domains": ["v4.example.com"],
                "ipv6_domains": ["v6.example.com"],
                "ipv6_provider": "cloudflare.trace"
            }"#,
        )
        .unwrap();
        assert_eq!(config.domains[&IpType::V4], ["v4.example.com"]);
        assert_eq!(config.domains[&IpType::V6], ["v6.example.com"]);
    }

    #[test]
    fn rejects_family_domains_when_provider_is_disabled() {
        let v6_error = parse(&minimal_config(r#""ipv6_domains": ["v6.example.com"],"#))
            .err()
            .unwrap();
        assert!(v6_error.contains("ipv6_domains"));

        let v4_error = parse(
            r#"{
                "api_token": "test-token",
                "zone_id": "22222222222222222222222222222222",
                "ipv4_provider": "none",
                "ipv6_provider": "cloudflare.trace",
                "ipv4_domains": ["v4.example.com"]
            }"#,
        )
        .err()
        .unwrap();
        assert!(v4_error.contains("ipv4_domains"));
    }

    #[test]
    fn rejects_waf_lists_when_all_providers_are_disabled() {
        let error = parse(
            r#"{
                "api_token": "test-token",
                "account_id": "11111111111111111111111111111111",
                "ipv4_provider": "none",
                "ipv6_provider": "none",
                "waf_lists": ["allow_list"]
            }"#,
        )
        .err()
        .unwrap();
        assert!(error.contains("No IP provider enabled"));
    }

    #[test]
    fn normalizes_and_deduplicates_idn_domains() {
        let config = parse(&minimal_config(
            r#""ipv4_domains": ["例子.COM", "xn--fsqu00a.com"],"#,
        ))
        .unwrap();
        assert_eq!(
            config.domains[&IpType::V4],
            ["example.com", "xn--fsqu00a.com"]
        );
    }

    #[test]
    fn rejects_mismatched_waf_managed_comment() {
        let error = parse(&minimal_config(
            r#""waf_list_item_comment": "ipflare", "managed_waf_list_items_comment_regex": "^other$","#,
        ))
        .err()
        .unwrap();
        assert!(error.contains("waf_list_item_comment"));
    }

    #[test]
    fn rejects_missing_comments_when_managed_regex_requires_them() {
        let dns = minimal_config(r#""managed_records_comment_regex": "^ipflare$","#);
        let error = parse(&dns).err().unwrap();
        assert!(error.contains("record_comment"));

        let waf = minimal_config(r#""managed_waf_list_items_comment_regex": "^ipflare$","#);
        let error = parse(&waf).err().unwrap();
        assert!(error.contains("waf_list_item_comment"));
    }

    #[test]
    fn disabled_provider_removes_that_address_family() {
        let config = parse(&minimal_config(r#""ipv6_provider": "none","#)).unwrap();
        assert!(config.domains.contains_key(&IpType::V4));
        assert!(!config.domains.contains_key(&IpType::V6));
        assert!(!config.providers.contains_key(&IpType::V6));
    }

    #[test]
    fn parses_instance_name() {
        let config = parse(&minimal_config(r#""name": " home ","#)).unwrap();
        assert_eq!(config.name.as_deref(), Some("home"));
        let config = parse(&minimal_config("")).unwrap();
        assert_eq!(config.name, None);
    }

    #[test]
    fn parses_telegram_notification() {
        let config = parse(&minimal_config(
            r#""telegram": {
                   "bot_token": "bot-token",
                   "chat_id": "-100123"
               },
            "#,
        ))
        .unwrap();
        let telegram = config.telegram.unwrap();
        assert_eq!(telegram.bot_token, "bot-token");
        assert_eq!(telegram.chat_id, "-100123");
    }

    #[test]
    fn parses_bark_notification_with_defaults() {
        let config = parse(&minimal_config(
            r#""bark": { "device_key": "  test-key  " },"#,
        ))
        .unwrap();
        let bark = config.bark.unwrap();
        assert_eq!(bark.device_key, "test-key");
        assert_eq!(bark.server, "https://api.day.app");
        assert_eq!(bark.group, None);
    }

    #[test]
    fn blank_bark_server_falls_back_to_the_default() {
        let config = parse(&minimal_config(
            r#""bark": { "device_key": "test-key", "server": "  " },"#,
        ))
        .unwrap();
        assert_eq!(config.bark.unwrap().server, "https://api.day.app");
    }

    #[test]
    fn parses_self_hosted_bark_server_and_group() {
        let config = parse(&minimal_config(
            r#""bark": {
                   "device_key": "test-key",
                   "server": "https://bark.example.com",
                   "group": " ipflare "
               },
            "#,
        ))
        .unwrap();
        let bark = config.bark.unwrap();
        assert_eq!(bark.server, "https://bark.example.com");
        assert_eq!(bark.group.as_deref(), Some("ipflare"));
    }

    #[test]
    fn parses_webhook_notification() {
        let config = parse(&minimal_config(
            r#""webhook": {
                   "url": "https://hooks.example.com/ipflare",
                   "headers": {
                       "Authorization": "Bearer secret"
                   }
               },
            "#,
        ))
        .unwrap();
        let webhook = config.webhook.unwrap();
        assert_eq!(webhook.url, "https://hooks.example.com/ipflare");
        assert_eq!(webhook.headers["Authorization"], "Bearer secret");
    }

    #[test]
    fn rejects_invalid_webhook_config() {
        assert!(
            parse(&minimal_config(
                r#""webhook": { "url": "ftp://example.com" },"#
            ))
            .err()
            .unwrap()
            .contains("webhook.url")
        );
        assert!(
            parse(&minimal_config(r#""webhook": { "url": " " },"#))
                .err()
                .unwrap()
                .contains("webhook.url")
        );
        assert!(
            parse(&minimal_config(
                r#""webhook": { "url": "https://example.com", "headers": { "bad header": "v" } },"#
            ))
            .err()
            .unwrap()
            .contains("Invalid webhook header name")
        );
    }

    #[test]
    fn parses_all_notification_channels_together() {
        let config = parse(&minimal_config(
            r#""telegram": { "bot_token": "bot-token", "chat_id": "1" },
              "bark": { "device_key": "test-key" },
              "webhook": { "url": "https://hooks.example.com/ip" },"#,
        ))
        .unwrap();
        assert!(config.telegram.is_some());
        assert!(config.bark.is_some());
        assert!(config.webhook.is_some());
    }

    #[test]
    fn rejects_empty_bark_device_key() {
        let error = parse(&minimal_config(r#""bark": { "device_key": " " },"#))
            .err()
            .unwrap();
        assert!(error.contains("bark.device_key"));
    }

    #[test]
    fn rejects_invalid_bark_server() {
        let error = parse(&minimal_config(
            r#""bark": { "device_key": "key", "server": "ftp://example.com" },"#,
        ))
        .err()
        .unwrap();
        assert!(error.contains("bark.server"));

        let error = parse(&minimal_config(
            r#""bark": { "device_key": "key", "server": "not-a-url" },"#,
        ))
        .err()
        .unwrap();
        assert!(error.contains("Invalid bark.server"));
    }

    #[test]
    fn rejects_invalid_fields() {
        let error = parse(
            r#"{
                "api_token": "test-token",
                "zone_id": "22222222222222222222222222222222",
                "domains": ["example.com"],
                "unsupported": true
            }"#,
        )
        .err()
        .unwrap();
        assert!(error.contains("unknown field `unsupported`"));
    }

    #[test]
    fn rejects_invalid_schedule() {
        let error = parse(&minimal_config(r#""schedule": "*/5 * * * *","#))
            .err()
            .unwrap();
        assert!(error.contains("Invalid schedule"));
    }

    #[test]
    fn rejects_zero_interval() {
        let error = parse(&minimal_config(r#""schedule": "@every 0s","#))
            .err()
            .unwrap();
        assert!(error.contains("greater than zero"));
    }

    #[test]
    fn rejects_once_with_delete_on_stop() {
        let error = parse(&minimal_config(
            r#""schedule": "@once", "delete_on_stop": true,"#,
        ))
        .err()
        .unwrap();
        assert!(error.contains("delete_on_stop"));
    }

    #[test]
    fn rejects_invalid_provider() {
        let error = parse(&minimal_config(r#""ipv4_provider": "unknown","#))
            .err()
            .unwrap();
        assert!(error.contains("Invalid ipv4_provider"));
    }

    #[test]
    fn rejects_empty_targets() {
        let error = parse(
            r#"{
                "api_token":"test-token",
                "zone_id":"22222222222222222222222222222222"
            }"#,
        )
        .err()
        .unwrap();
        assert!(error.contains("No update targets"));
    }

    #[test]
    fn rejects_invalid_cloudflare_ids() {
        let error = parse(
            r#"{
                "api_token": "test-token",
                "zone_id": "not-a-zone-id",
                "domains": ["example.com"]
            }"#,
        )
        .err()
        .unwrap();
        assert!(error.contains("zone_id must be a 32-character hexadecimal"));
    }

    #[test]
    fn parses_duration_units() {
        assert_eq!(
            parse_duration("30s", "test").unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            parse_duration("5m", "test").unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_duration("2h", "test").unwrap(),
            Duration::from_secs(7200)
        );
    }
}
