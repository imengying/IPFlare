mod cf_ip_filter;
mod cloudflare;
mod config;
mod domain;
mod notifier;
mod pp;
mod provider;
mod updater;

use crate::cloudflare::CloudflareHandle;
use crate::config::{AppConfig, CronSchedule};
use crate::notifier::Notifier;
use crate::pp::PP;
use crate::provider::ProviderClients;
use rand::RngExt;
use reqwest::Client;
use std::collections::HashSet;
use std::path::PathBuf;
use tokio::signal;
use tokio::sync::watch;
use tokio::time::{Duration, sleep};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_CONFIG_FILE: &str = "config.json";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run { config_path: PathBuf, dry_run: bool },
    Help,
    Version,
}

fn parse_cli_args<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_FILE);
    let mut dry_run = false;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--dry-run" => dry_run = true,
            "-c" | "--config" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("Missing value for {arg}"))?;
                if value.trim().is_empty() {
                    return Err(format!("Empty path for {arg}"));
                }
                config_path = PathBuf::from(value);
            }
            _ => {
                if let Some(value) = arg.strip_prefix("--config=") {
                    if value.trim().is_empty() {
                        return Err("Empty path for --config".to_string());
                    }
                    config_path = PathBuf::from(value);
                } else {
                    return Err(format!(
                        "Unrecognized argument: {arg}\nRun with --help to see supported options."
                    ));
                }
            }
        }
    }

    Ok(CliAction::Run {
        config_path,
        dry_run,
    })
}

fn print_help() {
    println!(
        "\
ipflare v{VERSION}
Update Cloudflare DNS records and WAF lists from a dynamic IP address.

Usage: ipflare [OPTIONS]

Options:
  -c, --config <PATH>  Path to JSON configuration file (default: {DEFAULT_CONFIG_FILE})
      --dry-run        Preview changes without modifying Cloudflare resources
  -V, --version        Print version information and exit
  -h, --help           Print help information and exit"
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let (config_path, dry_run) = match parse_cli_args(std::env::args().skip(1)) {
        Ok(CliAction::Help) => {
            print_help();
            return;
        }
        Ok(CliAction::Version) => {
            println!("ipflare v{VERSION}");
            return;
        }
        Ok(CliAction::Run {
            config_path,
            dry_run,
        }) => (config_path, dry_run),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    println!("ipflare v{VERSION}");
    let app_config = match config::load_config(&config_path, dry_run) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };

    let ppfmt = PP::new(app_config.quiet);
    if dry_run {
        ppfmt.infof("[DRY RUN] No records will be created, updated, or deleted.");
    }
    config::print_config_summary(&app_config, &ppfmt);

    let notifier = config::setup_notifier(&app_config, &ppfmt);
    let handle = CloudflareHandle::new(
        app_config.auth.clone(),
        app_config.update_timeout,
        app_config.managed_comment_regex.clone(),
        app_config.managed_waf_comment_regex.clone(),
    );
    let provider_clients =
        match ProviderClients::for_providers(&app_config.providers, app_config.detection_timeout) {
            Ok(clients) => clients,
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        println!("Stopping...");
        let _ = shutdown_tx.send(true);
    });

    let mut cf_cache = cf_ip_filter::CachedCloudflareFilter::new();
    // Only used to fetch Cloudflare's published IP ranges. IP detection uses
    // the family-pinned clients in `provider_clients`.
    let range_client = Client::builder()
        .timeout(app_config.detection_timeout)
        .build()
        .expect("Failed to build HTTP client for Cloudflare IP ranges");

    let mut success = run_schedule(
        &app_config,
        &handle,
        &notifier,
        &ppfmt,
        shutdown_rx,
        &mut cf_cache,
        &provider_clients,
        &range_client,
    )
    .await;

    if app_config.delete_on_stop {
        if app_config.dry_run {
            ppfmt.infof("[DRY RUN] Would delete records on stop.");
        } else {
            ppfmt.infof("Deleting records on stop...");
            success &= updater::final_delete(&app_config, &handle, &ppfmt).await;
        }
    }
    if !success {
        std::process::exit(1);
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal as unix_signal};

        match unix_signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
            }
            Err(_) => {
                let _ = signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }
}

/// Run the configured schedule.
///
/// The return value only reports failures under `@once`, where it becomes the
/// exit code. A long-running `@every` schedule deliberately survives a failed
/// cycle — the next cycle retries — so failures there are left in the log and
/// this returns true after shutdown.
#[allow(clippy::too_many_arguments)]
async fn run_schedule(
    config: &AppConfig,
    handle: &CloudflareHandle,
    notifier: &Notifier,
    ppfmt: &PP,
    mut shutdown: watch::Receiver<bool>,
    cf_cache: &mut cf_ip_filter::CachedCloudflareFilter,
    provider_clients: &ProviderClients,
    range_client: &Client,
) -> bool {
    let mut noop_reported = HashSet::new();

    let CronSchedule::Every(interval) = config.update_cron else {
        return updater::update_once(
            config,
            handle,
            notifier,
            cf_cache,
            provider_clients,
            ppfmt,
            &mut noop_reported,
            range_client,
        )
        .await;
    };

    ppfmt.infof(&format!(
        "Started ipflare, updating every {}",
        describe_duration(interval)
    ));

    if config.update_on_start {
        updater::update_once(
            config,
            handle,
            notifier,
            cf_cache,
            provider_clients,
            ppfmt,
            &mut noop_reported,
            range_client,
        )
        .await;
    }

    while !*shutdown.borrow() {
        let max_jitter = jitter_bound(interval.as_secs());
        let random_value = if max_jitter > 0 {
            rand::rng().random_range(0..=(max_jitter * 2))
        } else {
            0
        };
        let wait = jitter_duration(interval.as_secs(), random_value);

        ppfmt.infof(&format!("Next update in {}", describe_duration(wait)));
        if !sleep_until_shutdown(wait, &mut shutdown).await {
            return true;
        }

        updater::update_once(
            config,
            handle,
            notifier,
            cf_cache,
            provider_clients,
            ppfmt,
            &mut noop_reported,
            range_client,
        )
        .await;
    }

    true
}

/// Wait for `wait` or until a shutdown signal arrives.
/// Returns false if shutdown was requested before the wait elapsed.
async fn sleep_until_shutdown(wait: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return false;
    }
    tokio::select! {
        _ = sleep(wait) => !*shutdown.borrow(),
        _ = shutdown.changed() => false,
    }
}

/// Half-width of the jitter window: 10% of the interval, so the wait lands
/// within ±10% of the configured value.
fn jitter_bound(interval_secs: u64) -> u64 {
    interval_secs / 10
}

/// Apply `random_value` (expected in `0..=jitter_bound*2`) as an offset centred
/// on the interval, keeping the average cycle equal to the configured interval.
fn jitter_duration(interval_secs: u64, random_value: u64) -> Duration {
    let max_jitter = jitter_bound(interval_secs);
    if max_jitter == 0 {
        return Duration::from_secs(interval_secs);
    }
    let offset = random_value.min(max_jitter * 2);
    Duration::from_secs(interval_secs + offset - max_jitter)
}

fn describe_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 3600 {
        let hours = seconds / 3600;
        let minutes = (seconds % 3600) / 60;
        if minutes > 0 {
            format!("{hours}h{minutes}m")
        } else {
            format!("{hours}h")
        }
    } else if seconds >= 60 {
        let minutes = seconds / 60;
        let remainder = seconds % 60;
        if remainder > 0 {
            format!("{minutes}m{remainder}s")
        } else {
            format!("{minutes}m")
        }
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
pub(crate) fn init_crypto() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[cfg(test)]
pub(crate) fn test_client() -> reqwest::Client {
    init_crypto();
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("Failed to build test HTTP client")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_cli_flags() {
        assert_eq!(
            parse_cli_args(args(&[])).unwrap(),
            CliAction::Run {
                config_path: PathBuf::from("config.json"),
                dry_run: false,
            }
        );
        assert_eq!(
            parse_cli_args(args(&["--dry-run", "-c", "/etc/ipflare/prod.json"])).unwrap(),
            CliAction::Run {
                config_path: PathBuf::from("/etc/ipflare/prod.json"),
                dry_run: true,
            }
        );
        assert_eq!(
            parse_cli_args(args(&["--config=/tmp/c.json"])).unwrap(),
            CliAction::Run {
                config_path: PathBuf::from("/tmp/c.json"),
                dry_run: false,
            }
        );
        assert_eq!(parse_cli_args(args(&["-h"])).unwrap(), CliAction::Help);
        assert_eq!(parse_cli_args(args(&["--help"])).unwrap(), CliAction::Help);
        assert_eq!(parse_cli_args(args(&["-V"])).unwrap(), CliAction::Version);
        assert_eq!(
            parse_cli_args(args(&["--version"])).unwrap(),
            CliAction::Version
        );
    }

    #[test]
    fn rejects_invalid_cli_flags() {
        assert!(parse_cli_args(args(&["-c"])).is_err());
        assert!(parse_cli_args(args(&["--config="])).is_err());
        assert!(parse_cli_args(args(&["--unknown"])).is_err());
    }

    #[tokio::test]
    async fn sleep_until_shutdown_wakes_immediately_on_signal() {
        let (tx, mut rx) = watch::channel(false);
        tokio::spawn(async move {
            sleep(Duration::from_millis(20)).await;
            let _ = tx.send(true);
        });
        let started = tokio::time::Instant::now();
        let completed = sleep_until_shutdown(Duration::from_secs(30), &mut rx).await;
        assert!(!completed);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn jitter_is_centred_on_the_interval() {
        assert_eq!(jitter_duration(300, 0), Duration::from_secs(270));
        assert_eq!(jitter_duration(300, 30), Duration::from_secs(300));
        assert_eq!(jitter_duration(300, 60), Duration::from_secs(330));
        assert_eq!(jitter_duration(300, 999), Duration::from_secs(330));
    }

    #[test]
    fn jitter_preserves_short_intervals() {
        assert_eq!(jitter_bound(9), 0);
        assert_eq!(jitter_duration(9, 99), Duration::from_secs(9));
        assert_eq!(jitter_duration(1, 0), Duration::from_secs(1));
    }

    #[test]
    fn jitter_window_averages_to_the_interval() {
        let bound = jitter_bound(600);
        let total: u64 = (0..=(bound * 2))
            .map(|value| jitter_duration(600, value).as_secs())
            .sum();
        let samples = bound * 2 + 1;
        assert_eq!(total / samples, 600);
    }

    #[test]
    fn formats_durations() {
        assert_eq!(describe_duration(Duration::from_secs(45)), "45s");
        assert_eq!(describe_duration(Duration::from_secs(330)), "5m30s");
        assert_eq!(describe_duration(Duration::from_secs(5400)), "1h30m");
    }
}
