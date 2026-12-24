# ipflare

[中文](README.md) | English

A small Rust client that updates Cloudflare A/AAAA records and WAF IP lists
when the public IP address changes.

## Features

- Independent IPv4 and IPv6 detection (run concurrently in dual-stack mode)
- Multiple domains in one Cloudflare zone, wildcard records, and IDN domains
- Cloudflare WAF IP list synchronization
- Optional Cloudflare proxying
- Comment markers to scope which DNS records and WAF list items are managed
- Optional Telegram, Bark, and generic Webhook notifications
- One-shot or interval-based execution
- Custom config path, dry-run mode, and graceful shutdown cleanup
- Rejection of Cloudflare anycast addresses

## Install

### Linux one-line installer

The installer is portable across Linux x86_64 and aarch64. It uses POSIX `sh`,
supports `curl` or `wget`, verifies `SHA256SUMS`, and detects systemd or
OpenRC automatically. It installs these files:

```text
/etc/ipflare/ipflare
/etc/ipflare/config.json
```

With `curl`:

```sh
curl -fsSL https://raw.githubusercontent.com/imengying/IPFlare/main/install.sh | sudo sh
```

Use `wget` when `curl` is unavailable:

```sh
wget -qO- https://raw.githubusercontent.com/imengying/IPFlare/main/install.sh | sudo sh
```

Omit `sudo` when already running as root.

The required prompts cover the Cloudflare API Token, Zone ID, domain(s)
(comma-separated, including wildcards and IDNs), and IPv4/IPv6 switches. Proxy
mode, update interval, WAF (which prompts for Account ID only when set), and
notifications (Telegram, Bark, and/or Webhook) are grouped under the optional
"Other options" prompt. Enabling any notification channel also asks for an
optional instance name to distinguish notifications from multiple instances.
IPv4 is enabled by default and IPv6 is disabled; disabling an address family
also disables its public IP lookup.

Run the installer again to open its update, reconfiguration, and uninstall
menu. Updates preserve the configuration and replace the binary atomically.
Reconfiguration backs up the existing file to `/etc/ipflare/config.json.bak`
first. Uninstall removes `config.json` only after explicit confirmation. No
separate local management command is installed.

### Release files

Each GitHub Release archive contains only the executable, accompanied by a
`SHA256SUMS` checksum file:

- Linux x86_64 and aarch64 (static musl binaries, including Alpine)
- macOS Apple Silicon
- Windows x86_64

Building from source requires Rust 1.100.1 or newer. The project selects the
stable toolchain through `rust-toolchain.toml`, and release CI installs the latest
stable toolchain for each build. When using rustup, update it before building:

```bash
rustup update stable
cargo build --release --locked
```

## Configuration

The application reads `config.json` from the current working directory by
default (or the path given to `-c` / `--config`). Environment variables are not
supported and unknown fields are rejected.

Create a configuration from the repository example:

```bash
cp config-example.json config.json
```

Minimal configuration (DNS only — `account_id` is not required):

```json
{
  "api_token": "your-cloudflare-api-token",
  "zone_id": "22222222222222222222222222222222",
  "domains": ["home.example.com"]
}
```

When syncing only `waf_lists`, only `account_id` is required and `zone_id` can
be omitted.

This project uses the current API Token authentication scheme and sends it as
`Authorization: Bearer <API_TOKEN>`. Global API keys and email/key
authentication are not supported. Create a scoped token with `Zone / DNS /
Edit` for the selected zone. WAF synchronization additionally requires
`Account / Account Filter Lists / Edit` for the selected account.

All configured domains must belong to `zone_id`. Run another instance with a
separate config file (`--config`) and service when managing a different zone.

### Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `api_token` | string | required | Cloudflare API token |
| `account_id` | string/null | `null` | 32-character Cloudflare Account ID; required when `waf_lists` is configured |
| `zone_id` | string/null | `null` | 32-character Cloudflare Zone ID; required when domains are configured |
| `domains` | string[] | `[]` | Domains updated for IPv4 and IPv6 |
| `ipv4_domains` | string[] | `[]` | Additional IPv4-only domains (requires `ipv4_provider`) |
| `ipv6_domains` | string[] | `[]` | Additional IPv6-only domains (requires `ipv6_provider`) |
| `ipv4_provider` | string | `cloudflare.trace` | IPv4 detection provider |
| `ipv6_provider` | string | `none` | IPv6 detection provider; `none` disables IPv6 detection and updates |
| `waf_lists` | string[] | `[]` | WAF list names under `account_id` |
| `schedule` | string | `@every 5m` | `@every <duration>` or `@once` |
| `update_on_start` | boolean | `true` | Update immediately at startup |
| `delete_on_stop` | boolean | `false` | Remove managed records and list items on shutdown |
| `delete_on_failure` | boolean | `false` | Delete records after a definitive no-address result |
| `ttl` | integer | `1` | DNS TTL; values below 30 or proxied records use automatic TTL |
| `proxied` | boolean | `false` | Enable the Cloudflare proxy |
| `record_comment` | string/null | `null` | Comment written to managed DNS records |
| `managed_records_comment_regex` | string/null | `null` | Only manage DNS records whose comment matches |
| `waf_list_item_comment` | string/null | `null` | Comment written to WAF list items |
| `managed_waf_list_items_comment_regex` | string/null | `null` | Only manage WAF items whose comment matches |
| `detection_timeout` | string | `10s` | Public IP lookup timeout |
| `update_timeout` | string | `30s` | Cloudflare API timeout |
| `reject_cloudflare_ips` | boolean | `true` | Reject addresses in Cloudflare's published ranges |
| `quiet` | boolean | `false` | Suppress informational output |
| `name` | string/null | `null` | Instance name prefixed to the notification summary line/title |
| `telegram` | object/null | `null` | Telegram Bot API credentials |
| `bark` | object/null | `null` | Bark push credentials |
| `webhook` | object/null | `null` | Generic HTTP JSON webhook configuration |

At least one IP provider and at least one domain field or `waf_lists` entry are
required. Durations accept seconds (`30s`), minutes (`5m`), hours (`2h`), or an
integer number of seconds. For `@once`, `update_on_start` must be `true` and
`delete_on_stop` must be `false`; detection or update failures exit with code
`1`.

### Notifications

Telegram, Bark, and generic HTTP Webhook are supported. Configure any
combination — every enabled channel runs independently.

Telegram uses the Bot API:

```json
{
  "telegram": {
    "bot_token": "123456:bot-token",
    "chat_id": "-1001234567890"
  }
}
```

Bark pushes to a device key:

```json
{
  "bark": {
    "device_key": "your-device-key",
    "server": "https://api.day.app",
    "group": "ipflare"
  }
}
```

`bark.server` defaults to `https://api.day.app`; point it at your own address
for a self-hosted server. `group` is optional and files the push under a
category in Bark.

Webhook sends an HTTP `POST` with a JSON body and optional custom headers:

```json
{
  "webhook": {
    "url": "https://hooks.example.com/ipflare",
    "headers": {
      "Authorization": "Bearer your-secret"
    }
  }
}
```

Webhook request payload:

```json
{
  "name": "home",
  "title": "【home】IP已更新",
  "message": "域名：home.example.com\n1.2.3.4 -> 5.6.7.8",
  "lines": [
    "域名：home.example.com\n1.2.3.4 -> 5.6.7.8"
  ]
}
```

When `name` is unset, it is omitted from the JSON object.

Notifications are sent only when the addresses actually change, for example:

```text
IP已更新
域名：home.example.com
1.2.3.4 -> 5.6.7.8
```

Telegram carries the summary as the first line, prefixed with the instance name
when `name` is set, such as `【home】IP已更新`.
Bark uses separate title and body fields, so the summary becomes the title and
is not collapsed into the body by the system.

Nothing is sent when the addresses are unchanged — including a record rewritten
only because `proxied`, `ttl`, or `record_comment` changed — nor on detection or
update failures. Operational problems are written to the log only; inspect them
with journalctl or the service log. `--dry-run` prints to the console only.

Tokens, device keys, and custom headers are stored in `config.json`, so keep the
file at mode `0600`.

### IP providers

| Value | Description |
| --- | --- |
| `cloudflare.trace` | Cloudflare `/cdn-cgi/trace` endpoint |
| `cloudflare.doh` | Cloudflare DNS-over-HTTPS whoami lookup |
| `ipify` | ipify public IP API |
| `local` | Address selected from the local routing table |
| `local.iface:<name>` | Address assigned to a specific interface |
| `local.iface.stable:<name>` | Stable IPv6 address on a Linux interface (Linux only) |
| `url:<url>` | Custom HTTP(S) endpoint returning an IP address |
| `literal:<ips>` | Static comma-separated addresses |
| `none` | Disable this address family |

Network lookup failures and local OS/IO errors preserve existing records. Only
when a deterministic provider (`local`, `local.iface:*`, `literal:*`, `none`)
succeeds and definitively reports no address does `delete_on_failure` control
deletion.

## Usage

Run from the directory containing `config.json`:

```bash
./ipflare
```

Specify a config path and preview changes without modifying Cloudflare resources:

```bash
./ipflare --config /etc/ipflare/config.json --dry-run
```

Supported CLI flags:

- `-c, --config <PATH>`: path to the JSON config file (default: `config.json`)
- `--dry-run`: preview changes without modifying Cloudflare resources
- `-V, --version`: print version information and exit
- `-h, --help`: print help information and exit

Use systemd or OpenRC directly to start, stop, restart, and inspect the service.

## systemd

The installer creates `/etc/systemd/system/ipflare.service`:

```ini
[Unit]
Description=ipflare
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/etc/ipflare
ExecStart=/etc/ipflare/ipflare --config /etc/ipflare/config.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX

[Install]
WantedBy=multi-user.target
```

Day-to-day service management:

```bash
sudo systemctl start ipflare.service
sudo systemctl stop ipflare.service
sudo systemctl restart ipflare.service
sudo systemctl status ipflare.service
sudo journalctl -u ipflare.service -n 100
```

## OpenRC (Alpine)

On Alpine Linux, the installer creates `/etc/init.d/ipflare`:

```sh
#!/sbin/openrc-run

name="ipflare"
description="Cloudflare dynamic DNS updater"
command="/etc/ipflare/ipflare"
command_args="--config /etc/ipflare/config.json"
directory="/etc/ipflare"
supervisor="supervise-daemon"
respawn_delay=5
respawn_max=0

depend() {
    need net
}
```

The service name is `ipflare`. Manage it directly through OpenRC:

```sh
rc-service ipflare start
rc-service ipflare stop
rc-service ipflare restart
rc-service ipflare status
```

## Releases

Push a version tag, for example `v2.2.0`; the workflow applies the tag version to
`Cargo.toml`. It runs the test suite, builds native binaries, generates
`SHA256SUMS`, and publishes a GitHub Release. Commit subjects since the previous
tag are used as the release changelog.

## License

GPL-3.0. See [LICENSE](LICENSE).
