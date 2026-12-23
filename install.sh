#!/usr/bin/env bash
# 在 Debian/Ubuntu 上安装或升级生成器。不会修改正在使用的 Caddy、Tunnel 和旧定时任务。
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"

prefix=${DESTDIR:-}
bin="$prefix/usr/local/sbin/convert-sub"
conf="$prefix/etc/convert-sub"
state="$prefix/var/lib/convert-sub"
job="$prefix/etc/cron.d/convert-sub"
action=${1:-install}
if [[ $# -gt 0 ]]; then shift; fi

log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "$*" >&2; exit 1; }

if [[ -z $prefix ]]; then
    (( EUID == 0 )) || fail '请使用 sudo 执行安装脚本。'
    group=${WEB_GROUP:-caddy}
else
    [[ $prefix = /* && $prefix != / ]] || fail '打包目录必须是独立的绝对路径。'
    group=$(id -gn)
fi

case "$action" in
    install)
        [[ $# == 0 ]] || fail 'install 无需额外参数。'
        /usr/bin/python3 -I -c 'import yaml' || fail '请先安装 python3 和 python3-yaml。'
        getent group "$group" >/dev/null || fail '请先安装 Caddy，或指定现有的 WEB_GROUP。'
        install -d -m 700 "$conf"
        install -d -m 710 -g "$group" "$state"
        install -D -m 755 convert_sub.py "$bin.new"
        mv -f -- "$bin.new" "$bin"
        if [[ ! -e "$conf/config.yaml" ]]; then
            install -m 600 config.example.yaml "$conf/config.yaml"
        fi
        install -m 600 Caddyfile.example "$conf/Caddyfile.example"
        log "生成器已安装。请编辑 $conf/config.yaml，再运行 enable。"
        ;;
    enable)
        if (( $# != 0 )); then
            [[ $# == 2 && $1 == --adopt-from && -n $2 ]] || fail '用法：enable [--adopt-from 旧站点目录]'
        fi
        [[ -x "$bin" && -f "$conf/config.yaml" ]] || fail '请先运行 install。'
        [[ -n $prefix || -x /usr/sbin/cron ]] || fail '请先安装 cron。'
        "$bin" --config "$conf/config.yaml" --state "$state" "$@"
        # 构建失败时不会注册定时任务，且不会改写现有订阅。
        [[ -d $(dirname "$job") ]] || install -d -m 755 "$(dirname "$job")"
        printf '%s\n' '*/5 * * * * root /usr/local/sbin/convert-sub --refresh 2>&1 | /usr/bin/logger -t convert-sub' > "$job.new"
        chmod 644 "$job.new"
        mv -f -- "$job.new" "$job"
        log '订阅已准备好，定时配置已写入。请核实 cron 正在运行，并单独接入 Web 服务。'
        ;;
    pause)
        [[ $# == 0 ]] || fail 'pause 无需额外参数。'
        if [[ -f $job ]]; then
            mv -f -- "$job" "$conf/cron.paused"
        fi
        log '本项目定时配置已停用，当前发布内容保留。'
        ;;
    *)
        fail '用法：bash install.sh [install|enable|pause]'
        ;;
esac
