#!/bin/sh
set -eu

readonly repository="imengying/IPFlare"
readonly config_dir="/etc/ipflare"
readonly binary_path="${config_dir}/ipflare"
readonly config_path="${config_dir}/config.json"
readonly config_backup_path="${config_dir}/config.json.bak"
readonly systemd_service_name="ipflare.service"
readonly systemd_service_path="/etc/systemd/system/${systemd_service_name}"
readonly openrc_service_name="ipflare"
readonly openrc_service_path="/etc/init.d/${openrc_service_name}"

temp_dir=""
temp_binary=""
tty_open=false
tty_echo_disabled=false
init_system=""
service_path=""
downloader=""

cleanup() {
    if [ "${tty_echo_disabled}" = true ]; then
        stty echo <&3 2>/dev/null || true
    fi
    if [ -n "${temp_binary}" ] && [ -e "${temp_binary}" ]; then
        rm -f "${temp_binary}"
    fi
    if [ -n "${temp_dir}" ] && [ -d "${temp_dir}" ]; then
        rm -rf "${temp_dir}"
    fi
}
trap cleanup EXIT HUP INT TERM

fail() {
    echo "错误: $*" >&2
    exit 1
}

ensure_temp_dir() {
    if [ -z "${temp_dir}" ]; then
        temp_dir="$(mktemp -d)"
    fi
}

ensure_tty() {
    if [ "${tty_open}" = false ]; then
        if [ ! -r /dev/tty ] || [ ! -w /dev/tty ]; then
            fail "此操作需要交互终端"
        fi
        exec 3<>/dev/tty
        tty_open=true
    fi
}

require_commands() {
    for required_command in "$@"; do
        command -v "${required_command}" >/dev/null 2>&1 \
            || fail "缺少命令: ${required_command}"
    done
}

detect_init() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        init_system="systemd"
        service_path="${systemd_service_path}"
    elif command -v rc-service >/dev/null 2>&1 \
        && command -v rc-update >/dev/null 2>&1; then
        init_system="openrc"
        service_path="${openrc_service_path}"
    else
        fail "只支持 systemd 或 OpenRC 服务管理器"
    fi
}

select_downloader() {
    if command -v curl >/dev/null 2>&1; then
        downloader="curl"
    elif command -v wget >/dev/null 2>&1; then
        downloader="wget"
    else
        fail "缺少下载工具: 请安装 curl 或 wget"
    fi
}

download_file() {
    download_url="$1"
    download_destination="$2"
    case "${downloader}" in
        curl) curl -fL "${download_url}" -o "${download_destination}" ;;
        wget) wget -O "${download_destination}" "${download_url}" ;;
        *) fail "未选择下载工具" ;;
    esac
}

verify_checksum() {
    checksum_file="$1"
    target_file="$2"
    asset_name="$3"

    expected_hash="$(awk -v name="${asset_name}" '
        {
            file = $2
            sub(/^\*/, "", file)
            if (file == name) {
                print tolower($1)
                exit
            }
        }
    ' "${checksum_file}")"
    [ -n "${expected_hash}" ] || fail "SHA256SUMS 中未找到 ${asset_name} 的校验值"

    actual_hash="$(sha256sum "${target_file}" | awk '{ print tolower($1) }')"
    [ "${actual_hash}" = "${expected_hash}" ] \
        || fail "${asset_name} 校验失败（期望 ${expected_hash}，实际 ${actual_hash}）"
}

prompt_value() {
    prompt_label="$1"
    while true; do
        printf '%s: ' "${prompt_label}" >&3
        IFS= read -r prompt_result <&3 || fail "无法读取终端输入"
        if [ -n "${prompt_result}" ]; then
            return
        fi
        printf '该项不能为空。\n' >&3
    done
}

prompt_secret() {
    prompt_label="$1"
    while true; do
        printf '%s: ' "${prompt_label}" >&3
        stty -echo <&3
        tty_echo_disabled=true
        if IFS= read -r prompt_result <&3; then
            read_succeeded=true
        else
            read_succeeded=false
        fi
        stty echo <&3
        tty_echo_disabled=false
        printf '\n' >&3
        [ "${read_succeeded}" = true ] || fail "无法读取终端输入"
        if [ -n "${prompt_result}" ]; then
            return
        fi
        printf '该项不能为空。\n' >&3
    done
}

prompt_default() {
    prompt_label="$1"
    prompt_default_value="$2"
    printf '%s [%s]: ' "${prompt_label}" "${prompt_default_value}" >&3
    IFS= read -r prompt_result <&3 || fail "无法读取终端输入"
    prompt_result="${prompt_result:-${prompt_default_value}}"
}

confirm() {
    confirm_label="$1"
    confirm_default="$2"
    confirm_hint="y/N"
    [ "${confirm_default}" = yes ] && confirm_hint="Y/n"
    while true; do
        printf '%s [%s]: ' "${confirm_label}" "${confirm_hint}" >&3
        IFS= read -r confirm_answer <&3 || fail "无法读取终端输入"
        confirm_answer="$(printf '%s' "${confirm_answer}" | tr '[:upper:]' '[:lower:]')"
        if [ -z "${confirm_answer}" ]; then
            [ "${confirm_default}" = yes ]
            return
        fi
        case "${confirm_answer}" in
            y | yes) return 0 ;;
            n | no) return 1 ;;
            *) printf '请输入 y 或 n。\n' >&3 ;;
        esac
    done
}

validate_id() {
    [ "${#1}" -eq 32 ] || return 1
    case "$1" in
        *[!0-9A-Fa-f]*) return 1 ;;
        *) return 0 ;;
    esac
}

validate_json_string() {
    case "$1" in
        *\"* | *\\* | *[[:cntrl:]]*) return 1 ;;
        *) return 0 ;;
    esac
}

# Validate a single domain (including wildcards and Unicode IDN labels).
validate_domain() {
    domain_entry="$1"
    validate_json_string "${domain_entry}" || return 1
    case "${domain_entry}" in
        *[[:space:]]*) return 1 ;;
    esac
    printf '%s\n' "${domain_entry}" | awk -F. '
        {
            sub(/\.$/, "")
            if (NF < 2) exit 1
            for (i = 1; i <= NF; i++) {
                label = $i
                if (i == 1 && label == "*") continue
                if (length(label) < 1) exit 1
                if (index(label, "*") > 0) exit 1
                if (substr(label, 1, 1) == "-" || substr(label, length(label), 1) == "-") exit 1
            }
        }
    '
}

parse_domains_json() {
    raw_domains="$1"
    domains_json=""
    old_ifs="${IFS}"
    IFS=','
    set -f
    # shellcheck disable=SC2086
    set -- ${raw_domains}
    set +f
    IFS="${old_ifs}"

    for entry in "$@"; do
        entry="$(printf '%s' "${entry}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "${entry}" ] || continue
        validate_domain "${entry}" || return 1
        if [ -n "${domains_json}" ]; then
            domains_json="${domains_json}, \"${entry}\""
        else
            domains_json="\"${entry}\""
        fi
    done

    [ -n "${domains_json}" ] || return 1
    domains_json="[${domains_json}]"
}

validate_interval() {
    interval_value="$1"
    interval_unit="${interval_value#"${interval_value%?}"}"
    interval_number="${interval_value%?}"
    case "${interval_unit}" in
        s | m | h) ;;
        *) return 1 ;;
    esac
    case "${interval_number}" in
        '' | 0* | *[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

validate_http_url() {
    case "$1" in
        https://* | http://*) ;;
        *) return 1 ;;
    esac
    validate_json_string "$1" || return 1
    case "$1" in
        *[[:space:]]*) return 1 ;;
        *) return 0 ;;
    esac
}

configure() {
    ensure_tty
    ensure_temp_dir
    printf '\n配置 ipflare\n' >&3

    prompt_secret 'Cloudflare API Token（不是 Global API Key）'
    api_token="${prompt_result}"
    case "${api_token}" in
        *[!A-Za-z0-9_-]*) fail "API Token 包含不支持的字符" ;;
    esac

    while true; do
        prompt_value 'Cloudflare Zone ID'
        zone_id="${prompt_result}"
        validate_id "${zone_id}" && break
        printf 'Zone ID 必须是 32 位十六进制字符串。\n' >&3
    done

    while true; do
        prompt_value '需要更新的完整域名（多个域名用逗号分隔）'
        if parse_domains_json "${prompt_result}"; then
            break
        fi
        printf '请输入有效域名，例如 home.example.com 或 a.example.com,b.example.com。\n' >&3
    done

    ipv4_provider="none"
    ipv6_provider="none"
    while [ "${ipv4_provider}" = none ] && [ "${ipv6_provider}" = none ]; do
        if confirm "启用 IPv4 检测和 A 记录更新" yes; then
            ipv4_provider="cloudflare.trace"
        else
            ipv4_provider="none"
        fi
        if confirm "启用 IPv6 检测和 AAAA 记录更新" no; then
            ipv6_provider="cloudflare.trace"
        else
            ipv6_provider="none"
        fi
        if [ "${ipv4_provider}" = none ] && [ "${ipv6_provider}" = none ]; then
            printf 'IPv4 和 IPv6 至少启用一项。\n' >&3
        fi
    done

    interval="5m"
    proxied="false"
    account_id_json=""
    waf_lists_json="[]"
    telegram_json="null"
    bark_json="null"
    webhook_json="null"
    name_json=""
    if confirm "配置其他选项（代理、更新间隔、WAF、通知）" no; then
        if confirm "启用 Cloudflare 代理" no; then
            proxied="true"
        fi

        while true; do
            prompt_default '更新间隔（s/m/h）' '5m'
            interval="${prompt_result}"
            validate_interval "${interval}" && break
            printf '请输入例如 30s、5m 或 2h。\n' >&3
        done

        printf 'WAF IP 列表名（可留空）: ' >&3
        IFS= read -r waf_list_name <&3 || fail "无法读取终端输入"
        if [ -n "${waf_list_name}" ]; then
            case "${waf_list_name}" in
                *[!a-z0-9_]*) fail "WAF 列表名只能包含小写字母、数字和下划线" ;;
            esac
            while true; do
                prompt_value 'Cloudflare Account ID（WAF 列表必需）'
                account_id="${prompt_result}"
                validate_id "${account_id}" && break
                printf 'Account ID 必须是 32 位十六进制字符串。\n' >&3
            done
            account_id="$(printf '%s' "${account_id}" | tr '[:upper:]' '[:lower:]')"
            account_id_json="  \"account_id\": \"${account_id}\","
            waf_lists_json="[\"${waf_list_name}\"]"
        fi

        notification_enabled=false
        if confirm "启用 Telegram 通知" no; then
            notification_enabled=true
            prompt_secret 'Telegram Bot Token'
            telegram_bot_token="${prompt_result}"
            case "${telegram_bot_token}" in
                *[!A-Za-z0-9:_-]*) fail "Telegram Bot Token 包含不支持的字符" ;;
            esac
            while true; do
                prompt_value 'Telegram Chat ID'
                telegram_chat_id="${prompt_result}"
                case "${telegram_chat_id}" in
                    -[0-9]* | [0-9]*)
                        case "${telegram_chat_id#-}" in
                            '' | *[!0-9]*) ;;
                            *) break ;;
                        esac
                        ;;
                esac
                printf 'Chat ID 必须是整数。\n' >&3
            done
            telegram_json="{\"bot_token\":\"${telegram_bot_token}\",\"chat_id\":\"${telegram_chat_id}\"}"
        fi

        if confirm "启用 Bark 通知" no; then
            notification_enabled=true
            prompt_secret 'Bark Device Key'
            bark_device_key="${prompt_result}"
            case "${bark_device_key}" in
                *[!A-Za-z0-9_-]*) fail "Bark Device Key 包含不支持的字符" ;;
            esac
            prompt_default 'Bark 服务器地址' 'https://api.day.app'
            bark_server="${prompt_result}"
            validate_http_url "${bark_server}" \
                || fail "Bark 服务器地址必须是有效的 http:// 或 https:// URL"
            printf 'Bark 分组名称（可留空）: ' >&3
            IFS= read -r bark_group <&3 || fail "无法读取终端输入"
            if [ -n "${bark_group}" ]; then
                validate_json_string "${bark_group}" || fail "Bark 分组名称不能包含引号、反斜杠或控制字符"
                bark_json="{\"device_key\":\"${bark_device_key}\",\"server\":\"${bark_server}\",\"group\":\"${bark_group}\"}"
            else
                bark_json="{\"device_key\":\"${bark_device_key}\",\"server\":\"${bark_server}\"}"
            fi
        fi

        if confirm "启用 Webhook 通知" no; then
            notification_enabled=true
            prompt_value 'Webhook URL'
            webhook_url="${prompt_result}"
            validate_http_url "${webhook_url}" \
                || fail "Webhook URL 必须是有效的 http:// 或 https:// URL"
            webhook_json="{\"url\":\"${webhook_url}\"}"
        fi

        if [ "${notification_enabled}" = true ]; then
            printf '实例名称（可留空，多实例共用一个账号时用于区分）: ' >&3
            IFS= read -r instance_name <&3 || fail "无法读取终端输入"
            if [ -n "${instance_name}" ]; then
                validate_json_string "${instance_name}" || fail "实例名称不能包含引号、反斜杠或控制字符"
                name_json="  \"name\": \"${instance_name}\","
            fi
        fi
    fi

    zone_id="$(printf '%s' "${zone_id}" | tr '[:upper:]' '[:lower:]')"
    cat <<JSON | sed '/^[[:space:]]*$/d' >"${temp_dir}/config.json"
{
${name_json}
  "api_token": "${api_token}",
${account_id_json}
  "zone_id": "${zone_id}",
  "domains": ${domains_json},
  "ipv4_provider": "${ipv4_provider}",
  "ipv6_provider": "${ipv6_provider}",
  "waf_lists": ${waf_lists_json},
  "schedule": "@every ${interval}",
  "proxied": ${proxied},
  "record_comment": "ipflare",
  "telegram": ${telegram_json},
  "bark": ${bark_json},
  "webhook": ${webhook_json}
}
JSON
    install -d -m 0700 "${config_dir}"
    if [ -f "${config_path}" ]; then
        install -m 0600 "${config_path}" "${config_backup_path}"
        echo "已备份原有配置到 ${config_backup_path}。"
    fi
    install -m 0600 "${temp_dir}/config.json" "${config_path}"
}

write_service() {
    ensure_temp_dir
    if [ "${init_system}" = systemd ]; then
        cat >"${temp_dir}/ipflare.service" <<'UNIT'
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
UNIT
        install -m 0644 "${temp_dir}/ipflare.service" "${systemd_service_path}"
    else
        cat >"${temp_dir}/ipflare.openrc" <<'OPENRC'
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
OPENRC
        install -m 0755 "${temp_dir}/ipflare.openrc" "${openrc_service_path}"
    fi
}

enable_and_restart_service() {
    if [ "${init_system}" = systemd ]; then
        systemctl daemon-reload
        systemctl enable "${systemd_service_name}"
        systemctl restart "${systemd_service_name}"
    else
        rc-update add "${openrc_service_name}" default >/dev/null
        if rc-service "${openrc_service_name}" status >/dev/null 2>&1; then
            rc-service "${openrc_service_name}" restart
        else
            rc-service "${openrc_service_name}" start
        fi
    fi
}

disable_and_stop_service() {
    if [ "${init_system}" = systemd ]; then
        systemctl disable --now "${systemd_service_name}" >/dev/null 2>&1 || true
    else
        rc-service "${openrc_service_name}" stop >/dev/null 2>&1 || true
        rc-update del "${openrc_service_name}" default >/dev/null 2>&1 || true
    fi
}

reload_service_manager() {
    if [ "${init_system}" = systemd ]; then
        systemctl daemon-reload
    fi
}

# Query the installed binary for its version, so the menu stays correct
# without a separate version file on disk.
binary_version() {
    if [ ! -x "${binary_path}" ]; then
        printf '未安装'
        return
    fi
    version_output="$("${binary_path}" --version 2>/dev/null | head -n 1)"
    case "${version_output}" in
        "ipflare "*) printf '%s' "${version_output#ipflare }" ;;
        *) printf '未知版本' ;;
    esac
}

# "运行中，开机自启" style summary, so the menu shows state without the
# user having to remember which init system this host uses.
service_state() {
    state_running="已停止"
    state_enabled="未开机自启"
    if [ "${init_system}" = systemd ]; then
        if [ ! -f "${systemd_service_path}" ]; then
            printf '未安装服务'
            return
        fi
        systemctl is-active --quiet "${systemd_service_name}" \
            && state_running="运行中"
        systemctl is-enabled --quiet "${systemd_service_name}" 2>/dev/null \
            && state_enabled="开机自启"
    else
        if [ ! -f "${openrc_service_path}" ]; then
            printf '未安装服务'
            return
        fi
        rc-service "${openrc_service_name}" status >/dev/null 2>&1 \
            && state_running="运行中"
        rc-update show default 2>/dev/null \
            | awk -v name="${openrc_service_name}" '$1 == name { found = 1 }
                END { exit !found }' \
            && state_enabled="开机自启"
    fi
    printf '%s，%s' "${state_running}" "${state_enabled}"
}

resolve_platform() {
    case "$(uname -m)" in
        x86_64 | amd64) platform="linux-x86_64" ;;
        aarch64 | arm64) platform="linux-aarch64" ;;
        *) fail "不支持的架构: $(uname -m)" ;;
    esac
}

validate_tag() {
    printf '%s\n' "$1" | awk '
        /^v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*([.-][0-9A-Za-z.-][0-9A-Za-z.-]*)?$/ { valid = 1 }
        END { exit !valid }
    '
}

resolve_tag() {
    tag="${VERSION:-}"
    if [ -z "${tag}" ]; then
        if [ "${downloader}" = curl ]; then
            release_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' \
                "https://github.com/${repository}/releases/latest")"
            tag="${release_url##*/}"
        else
            redirect_location="$(wget -qS -O /dev/null \
                "https://github.com/${repository}/releases/latest" 2>&1 \
                | awk 'tolower($1) == "location:" { loc = $2 } END { gsub(/\r$/, "", loc); print loc }' \
                || true)"
            case "${redirect_location}" in
                */tag/*) tag="${redirect_location##*/}" ;;
                *)
                    release_json="$(wget -qO- \
                        "https://api.github.com/repos/${repository}/releases/latest")"
                    tag="$(printf '%s\n' "${release_json}" \
                        | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
                        | head -n 1)"
                    ;;
            esac
        fi
    fi
    validate_tag "${tag}" || fail "无效版本标签: ${tag}"
}

install_or_update() {
    require_commands chmod mv sha256sum tar
    select_downloader
    ensure_temp_dir
    resolve_platform
    resolve_tag

    asset="ipflare-${tag}-${platform}.tar.gz"
    release_base="https://github.com/${repository}/releases/download/${tag}"

    echo "正在下载 ${asset}..."
    download_file "${release_base}/${asset}" "${temp_dir}/${asset}"
    download_file "${release_base}/SHA256SUMS" "${temp_dir}/SHA256SUMS"
    verify_checksum "${temp_dir}/SHA256SUMS" "${temp_dir}/${asset}" "${asset}"

    tar -xzf "${temp_dir}/${asset}" -C "${temp_dir}"
    [ -f "${temp_dir}/ipflare" ] || fail "发布包中没有 ipflare"
    install -d -m 0700 "${config_dir}"
    # Atomically replace via rename to avoid ETXTBSY on BusyBox/Alpine.
    temp_binary="${config_dir}/.ipflare.tmp.$$"
    install -m 0755 "${temp_dir}/ipflare" "${temp_binary}"
    mv -f "${temp_binary}" "${binary_path}"
    temp_binary=""

    if [ ! -f "${config_path}" ]; then
        configure
    else
        chmod 0600 "${config_path}"
    fi

    write_service
    enable_and_restart_service

    echo "ipflare ${tag} 安装或更新完成。"
    echo "服务管理器: ${init_system}"
    if [ "${init_system}" = systemd ]; then
        echo "服务: ${systemd_service_name}"
    else
        echo "服务: ${openrc_service_name}"
    fi
    echo "配置: ${config_path}"
    echo "更新、重配或卸载时，请重新运行一键脚本。"
}

reconfigure() {
    [ -x "${binary_path}" ] || fail "尚未安装 ipflare"
    configure
    write_service
    enable_and_restart_service
    echo "配置已更新，服务已重启。"
}

uninstall_ipflare() {
    ensure_tty
    if ! confirm "确认卸载 ipflare" no; then
        echo "已取消。"
        return 1
    fi

    disable_and_stop_service
    rm -f "${systemd_service_path}" "${openrc_service_path}" "${binary_path}"
    reload_service_manager

    if [ -f "${config_path}" ]; then
        if confirm "同时删除 ${config_path}" no; then
            rm -f "${config_path}" "${config_backup_path}"
            rmdir "${config_dir}" 2>/dev/null || true
            echo "程序、服务和配置已删除。"
        else
            echo "程序和服务已删除，配置保留在 ${config_path}。"
        fi
    else
        echo "程序和服务已删除。"
    fi
}

usage() {
    cat <<'HELP'
用法: install.sh [命令]

命令:
  install     安装或重新安装
  update      更新到最新版本并重启
  configure   重新生成 config.json
  uninstall   卸载程序和服务
  help        显示帮助

不带命令重新运行一键脚本可打开管理菜单。

服务启停请直接使用系统服务管理器:
  systemd: systemctl start|stop|restart|status ipflare.service
  OpenRC:  rc-service ipflare start|stop|restart|status
HELP
}

select_action() {
    ensure_tty
    printf '\nipflare 安装管理\n' >&3
    printf '  版本: %s\n' "$(binary_version)" >&3
    printf '  服务: %s (%s)\n' "$(service_state)" "${init_system}" >&3
    printf '  配置: %s\n' "${config_path}" >&3
    printf '\n' >&3
    printf '  1) 更新\n' >&3
    printf '  2) 重新配置\n' >&3
    printf '  3) 卸载\n' >&3
    printf '  0) 退出\n' >&3
    while true; do
        printf '请选择 [0-3]: ' >&3
        IFS= read -r choice <&3 || fail "无法读取终端输入"
        case "${choice}" in
            1) action="update" ; return ;;
            2) action="configure" ; return ;;
            3) action="uninstall" ; return ;;
            0 | q | Q) action="exit" ; return ;;
            '') ;;
            *) printf '无效选项: %s\n' "${choice}" >&3 ;;
        esac
    done
}

# The menu returns after each action so several operations can be chained in
# one run. Uninstall and explicit exit end the loop.
menu_loop() {
    while true; do
        select_action
        case "${action}" in
            update) install_or_update ;;
            configure) reconfigure ;;
            uninstall)
                if uninstall_ipflare; then
                    return
                fi
                ;;
            exit) return ;;
        esac
    done
}

[ "$(uname -s)" = Linux ] || fail "安装脚本仅支持 Linux"
case "${1:-}" in
    help | --help | -h)
        usage
        exit 0
        ;;
esac

[ "$(id -u)" -eq 0 ] || fail "请使用 root 运行一键脚本"
[ "$#" -le 1 ] || fail "只接受一个命令；运行 install.sh help 查看帮助"
require_commands awk head id install mktemp rm rmdir sed stty tr uname
detect_init

action="${1:-}"
if [ -z "${action}" ]; then
    if [ -x "${binary_path}" ] || [ -f "${service_path}" ]; then
        menu_loop
        exit 0
    fi
    action="install"
fi

case "${action}" in
    install | update) install_or_update ;;
    configure) reconfigure ;;
    uninstall) uninstall_ipflare || true ;;
    *)
        usage
        fail "未知命令: ${action}"
        ;;
esac
