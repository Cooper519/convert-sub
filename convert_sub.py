#!/usr/bin/python3 -I
"""从本机转换器或私有节点清单构建 Mihomo 和 sing-box 订阅。仅用于 Linux。"""

import argparse
import copy
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid
from collections import Counter

import yaml


GROUP = "线路选择"
FILES = ("clash.yaml", "sing-box.json")
TYPES = {"vless", "hysteria2", "tuic", "ss", "shadowsocks"}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


class ConfigError(Exception):
    """仅允许不含节点、密钥和私有链接的固定错误信息进入日志。"""


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def log(message, error=False):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    print("[{}] {}".format(now, message), file=sys.stderr if error else sys.stdout)


class LocalOnly(urllib.request.HTTPRedirectHandler):
    """不让本机转换请求跟随重定向到其他地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConfigError("转换器返回了重定向")


def convert(legacy):
    """兼容已有的本机链接文件服务，禁用进程环境中的 HTTP 代理。"""
    source = legacy["source_url"]
    parsed = urllib.parse.urlsplit(source)
    require(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1")
            and not parsed.username and not parsed.password and not parsed.fragment,
            "旧源必须是本机回环 HTTP 地址")
    if legacy.get("source_dir"):
        # 链接目录名可能随上游重新生成。只接受唯一文件，不记录其名称。
        base = Path(legacy["source_dir"])
        candidates = [p for p in base.glob("*/*.txt") if p.is_file()]
        require(base.is_absolute() and len(candidates) == 1 and parsed.path.endswith("/")
                and not parsed.query, "旧源目录要求唯一的二级 txt 文件及以 / 结尾的回环地址")
        source += urllib.parse.quote(candidates[0].relative_to(base).as_posix())
    port = legacy.get("converter_port", 25500)
    require(type(port) is int and 0 < port <= 65535, "转换器端口无效")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), LocalOnly())

    def request(target):
        query = urllib.parse.urlencode({
            "url": source, "target": target, "list": "true" if target == "clash" else "false"
        })
        with opener.open("http://127.0.0.1:{}/sub?{}".format(port, query), timeout=15) as r:
            return r.read()

    clash = yaml.safe_load(request("clash"))["proxies"]
    box = [n for n in json.loads(request("singbox"))["outbounds"] if n["type"] in TYPES]
    require(len(clash) == len(box) == legacy["expected_count"] > 0,
            "转换结果与旧源预期数量不符，拒绝丢失节点")
    return clash, box


def native(node):
    """同一份客户端参数生成两种格式；不需要服务器端私钥。"""
    name, kind, server = node["name"], node["type"], node["server"]
    port, sni = node.get("port", 443), node["sni"]
    require(server and sni and type(port) is int and 0 < port < 65536, "节点地址或端口无效")
    require(not any(isinstance(v, str) and v.startswith("CHANGE_ME") for v in node.values()),
            "请先替换示例参数")
    c = {"name": name, "type": kind, "server": server, "port": port}
    tls = {"enabled": True, "server_name": sni}
    b = {"tag": name, "type": kind, "server": server, "server_port": port, "tls": tls}
    if kind == "vless":
        client_id = str(uuid.UUID(node["uuid"]))
        key, sid = node["public_key"], node["short_id"]
        require(re.fullmatch(r"[A-Za-z0-9_-]{43}", key)
                and re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", sid), "REALITY 公钥或短 ID 格式错误")
        c.update({"uuid": client_id, "tls": True, "servername": sni, "udp": True,
                  "client-fingerprint": "chrome", "flow": "xtls-rprx-vision",
                  "reality-opts": {"public-key": key, "short-id": sid}})
        tls.update({"utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": key, "short_id": sid}})
        b.update({"uuid": client_id, "flow": "xtls-rprx-vision", "packet_encoding": "xudp"})
    elif kind == "hysteria2":
        require(isinstance(node["password"], str) and node["password"], "缺少 Hy2 认证参数")
        c.update({"password": node["password"], "sni": sni, "alpn": ["h3"]})
        b["password"] = node["password"]
        tls["alpn"] = ["h3"]
        # 两个客户端的固定值含义不同，不能把证书指纹直接当作公钥摘要。
        if "certificate_fingerprint" in node or "public_key_pin" in node:
            require(re.fullmatch(r"[0-9A-Fa-f]{64}", node.get("certificate_fingerprint", ""))
                    and re.fullmatch(r"[A-Za-z0-9+/]{43}=", node.get("public_key_pin", "")),
                    "Hy2 需要同时提供两种客户端的固定值")
            c["fingerprint"] = node["certificate_fingerprint"]
            tls["certificate_public_key_sha256"] = [node["public_key_pin"]]
    else:
        raise ConfigError("原生节点只支持 VLESS-REALITY 与 Hysteria2")
    return c, b


def variant(nodes, spec, label):
    """只替换接入地址与显示名，沿用同一服务的认证、端口及 TLS 参数。"""
    matches = [n for n in nodes if n["server"] == spec["from"] and n["type"] == spec["type"]]
    require(spec["type"] in ("vless", "hysteria2") and len(matches) == 1,
            "IPv6 派生规则必须唯一匹配一个 VLESS 或 Hy2 节点")
    n = copy.deepcopy(matches[0])
    tls = n.get("tls") if isinstance(n.get("tls"), dict) else {}
    identity = n.get("servername") or n.get("sni") or tls.get("server_name")
    pin = n.get("fingerprint") or tls.get("certificate_public_key_sha256") or tls.get("certificate_sha256")
    require(identity or (spec["type"] == "hysteria2" and pin), "派生入口缺少显式 TLS 名称或固定值")
    n[label], n["server"] = spec["name"], str(ipaddress.IPv6Address(spec["address"]))
    return n


def endpoints(config):
    """合并数据源并比对两端的协议、地址和端口，避免单端漏项。"""
    clash, box = convert(config["legacy"]) if config.get("legacy") else ([], [])
    for node in config.get("nodes", []):
        c, b = native(node)
        clash.append(c)
        box.append(b)
    specs = config.get("ipv6_variants", [])
    clash = [variant(clash, s, "name") for s in specs] + clash
    box = [variant(box, s, "tag") for s in specs] + box
    require(clash and box, "没有可发布的节点")
    for nodes, label in ((clash, "name"), (box, "tag")):
        names = [n[label] for n in nodes]
        require(all(isinstance(v, str) and v.strip() for v in names)
                and len(set(names)) == len(names)
                and not set(names).intersection({GROUP, "direct", "DIRECT", "REJECT", "GLOBAL"}),
                "节点名称为空、重复或与内置名称冲突")

    def inventory(nodes, port):
        return Counter(("ss" if n["type"] == "shadowsocks" else n["type"],
                        n["server"], int(n[port])) for n in nodes)

    require(inventory(clash, "port") == inventory(box, "server_port"), "两份节点清单不一致")
    return clash, box


def render(clash, box):
    """保留原有客户端入口、组名、私网直连、TUN 与 DNS 语义。"""
    names = [n["name"] for n in clash]
    tags = [n["tag"] for n in box]
    cidrs = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    profile = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "ipv6": True, "log-level": "info",
        "proxies": clash, "proxy-groups": [{"name": GROUP, "type": "select", "proxies": names}],
        "rules": ["IP-CIDR,{},DIRECT,no-resolve".format(v) for v in cidrs] + ["MATCH," + GROUP],
    }
    sb = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "https", "tag": "dns", "server": "1.1.1.1",
                             "detour": GROUP}], "final": "dns"},
        "inbounds": [{"type": "tun", "tag": "tun-in",
                      "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                      "auto_route": True, "strict_route": True}],
        "outbounds": [{"type": "selector", "tag": GROUP, "outbounds": tags, "default": tags[0]}]
                     + box + [{"type": "direct", "tag": "direct"}],
        "route": {"auto_detect_interface": True, "final": GROUP,
                  "rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
                            {"ip_is_private": True, "outbound": "direct"}]},
    }
    return {FILES[0]: yaml.safe_dump(profile, allow_unicode=True, default_flow_style=False).encode(),
            FILES[1]: json.dumps(sb, ensure_ascii=False, indent=2).encode()}


def validate(config, files):
    """在隔离目录做内核语法检查；不把可能含地址的诊断原文写入日志。"""
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in files.items():
            (Path(tmp) / name).write_bytes(data)
        commands = [("sing-box", [config["sing_box"], "check", "-c", FILES[1]])]
        if config["mihomo"] is not None:
            commands.append(("Mihomo", [config["mihomo"], "-t", "-d", tmp, "-f", FILES[0]]))
        for title, args in commands:
            require(os.path.isabs(args[0]) and os.access(args[0], os.X_OK), title + " 校验器不可用")
            result = subprocess.run(args, cwd=tmp, timeout=30, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            require(result.returncode == 0, title + " 配置校验失败")


def existing_token(web):
    """只读旧目录名，不读取旧的节点文件或导入链接。"""
    choices = [p for p in web.iterdir() if TOKEN.fullmatch(p.name) and p.is_dir()]
    require(len(choices) == 1 and all((choices[0] / f).is_file() for f in FILES),
            "旧目录没有唯一且完整的订阅，拒绝重新生成地址")
    return choices[0].name


def version(state, slot):
    link = state / slot
    if not link.is_symlink():
        require(not link.exists(), "版本入口已被其他文件占用")
        return None
    target = os.readlink(str(link))
    require(re.fullmatch(r"versions/v-[a-z0-9_]{8,32}", target) and (state / target).is_dir()
            and not (state / target).is_symlink(), "版本指针无效")
    return state / target


def switch(state, slot, target):
    """只替换一个符号链接，两个客户端文件对外作为同一批次发布。"""
    with tempfile.TemporaryDirectory(dir=str(state)) as tmp:
        link = Path(tmp) / "next"
        link.symlink_to(target.relative_to(state))
        os.replace(str(link), str(state / slot))


def publish(state, current, site, token, files):
    """只允许 Web 服务所属组读取成品；导入地址与版本配置不在 Web 根目录内。"""
    urls = "".join("https://{}/{}/{}\n".format(site, token, f) for f in FILES).encode()
    if current and (current / "import-urls.txt").read_bytes() == urls and all(
            (current / "www" / token / k).read_bytes() == v for k, v in files.items()):
        return False
    previous = version(state, "previous")
    versions = state / "versions"
    versions.mkdir(exist_ok=True)
    gid = state.stat().st_gid

    def allow_web(path, mode):
        os.chown(str(path), -1, gid)
        path.chmod(mode)

    allow_web(versions, 0o710)
    release = Path(tempfile.mkdtemp(dir=str(versions), prefix="v-"))
    try:
        output = release / "www" / token
        output.mkdir(parents=True)
        (release / "import-urls.txt").write_bytes(urls)
        for name, data in files.items():
            path = output / name
            path.write_bytes(data)
            allow_web(path, 0o640)
        for directory in (output, output.parent, release):
            allow_web(directory, 0o710)
        if current:
            switch(state, "previous", current)
        switch(state, "current", release)
    except Exception:
        shutil.rmtree(str(release))
        raise
    if previous and previous != current:
        try:
            shutil.rmtree(str(previous))
        except OSError:
            log("发布成功，但未能清理更早的版本", error=True)
    return True


def run(args):
    state = args.state.absolute()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        current = version(state, "current")
        if args.refresh:
            require(current, "未找到上次发布的订阅，已停止定时刷新以免更换地址")
        if args.rollback:
            previous = version(state, "previous")
            require(previous and current and existing_token(previous / "www") == existing_token(current / "www"),
                    "没有可用的同地址历史版本")
            switch(state, "current", previous)
            switch(state, "previous", current)
            log("已切回上一个版本；恢复定时任务前请修正源配置")
            return
        require(args.config.stat().st_mode & 0o077 == 0, "私有配置必须仅属主可读，请设置权限 600")
        config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
        site = config["site"]
        require(re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", site)
                and not site.endswith(".invalid"), "请填写订阅域名，不要包含协议或路径")
        token = existing_token(current / "www") if current else None
        if args.adopt_from:
            old = existing_token(args.adopt_from)
            require(not token or token == old, "现有地址与待继承地址不一致")
            token = old
        clash, box = endpoints(config)
        files = render(clash, box)
        validate(config, files)
        if args.check:
            log("检查通过，{} 个节点；未发布".format(len(clash)))
        elif publish(state, current, site, token or secrets.token_urlsafe(32), files):
            log("已发布两个客户端配置，各 {} 个节点".format(len(clash)))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/convert-sub/config.yaml"))
    parser.add_argument("--state", type=Path, default=Path("/var/lib/convert-sub"))
    parser.add_argument("--adopt-from", type=Path, metavar="WWW", help="继承旧 Web 目录的订阅地址")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--check", action="store_true", help="生成并校验，不发布")
    actions.add_argument("--refresh", action="store_true", help="只更新已有订阅，不创建新地址")
    actions.add_argument("--rollback", action="store_true", help="切换至上一版，操作前请暂停定时任务")
    args = parser.parse_args()
    if args.rollback and args.adopt_from:
        parser.error("回滚时不能继承新地址")
    try:
        run(args)
    except Exception as exc:
        # 上游 HTTP、YAML 解析和文件异常可能含私密内容，只暴露错误类别。
        reason = str(exc) if isinstance(exc, ConfigError) else type(exc).__name__
        log("处理失败：" + reason, error=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
