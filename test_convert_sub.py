"""在临时目录内模拟本机转换服务，不读取真实订阅。"""

import copy
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import uuid

import yaml

import convert_sub as app


def sample(name, kind, server):
    node = dict(name=name, type=kind, server=server, sni="edge.example.org")
    if kind == "vless":
        node.update(uuid=str(uuid.uuid4()), public_key=secrets.token_urlsafe(32), short_id="0011")
    else:
        node.update(password=secrets.token_urlsafe(18))
    return node


class Delivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.conf = self.root / "config.yaml"
        self.state = self.root / "state"
        self.active = self.state / "current"
        self.config = {
            "site": "sub.example.org",
            "sing_box": os.environ.get("TEST_SING_BOX", "/bin/true"),
            "mihomo": os.environ.get("TEST_MIHOMO", "/bin/true"),
            "nodes": [sample("节点一", "vless", "192.0.2.1"),
                      sample("节点二", "hysteria2", "192.0.2.1")],
            "ipv6_variants": [
                {"from": "192.0.2.1", "address": "2001:db8::1", "type": kind, "name": "双栈 " + kind}
                for kind in ("vless", "hysteria2")],
        }

    def build(self, *args, success=True):
        self.conf.write_text(yaml.safe_dump(self.config), encoding="utf-8")
        self.conf.chmod(0o600)
        result = subprocess.run([sys.executable, app.__file__, "--config", str(self.conf),
                                 "--state", str(self.state), *args],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(result.returncode == 0, success, result.stdout)
        self.assertNotIn(self.config["nodes"][1]["password"], result.stdout)
        if self.active.exists():
            self.assertNotIn(app.existing_token(self.active / "www"), result.stdout)
        return result.stdout

    def test_migrate_refresh_rollback(self):
        old = self.root / "old"
        token = secrets.token_urlsafe(32)
        (old / token).mkdir(parents=True)
        for name in app.FILES:
            (old / token / name).write_bytes(b"old")
        self.build("--check", "--adopt-from", str(old))
        self.assertFalse(self.active.exists())
        self.build("--adopt-from", str(old))
        first = self.active.resolve()
        web = self.active / "www" / token
        self.assertEqual({p.name for p in web.iterdir()}, set(app.FILES))
        self.assertEqual((web / "clash.yaml").stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.active / "import-urls.txt").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.active / "import-urls.txt").read_text().splitlines(),
                         ["https://sub.example.org/{}/{}".format(token, f) for f in app.FILES])
        self.build()
        self.assertEqual(first, self.active.resolve())
        self.config["nodes"].append(sample("新增", "hysteria2", "198.51.100.1"))
        self.build()
        self.assertNotEqual(first, self.active.resolve())
        c = yaml.safe_load((web / "clash.yaml").read_bytes())
        b = json.loads((web / "sing-box.json").read_bytes())
        self.assertEqual(len(c["proxies"]), 5)
        self.assertEqual(c["proxy-groups"][0]["proxies"], b["outbounds"][0]["outbounds"])
        self.assertEqual(c["proxies"][0]["server"], "2001:db8::1")
        self.assertEqual(c["proxies"][1]["password"], self.config["nodes"][1]["password"])
        self.assertEqual(b["inbounds"][0]["type"], "tun")
        self.build("--rollback")
        self.assertEqual(first, self.active.resolve())
        self.assertEqual((old / token / "clash.yaml").read_bytes(), b"old")
        for k in range(3):
            self.config["nodes"][1]["port"] = 8000 + k
            self.build()
        self.assertEqual(len(list((self.state / "versions").iterdir())), 2)

    def test_invalid_adoption(self):
        self.build("--refresh", success=False)
        self.build("--adopt-from", str(self.root), success=False)
        self.assertFalse(self.active.exists())

    def test_failure_never_replaces_current(self):
        self.build()
        original = self.active.resolve()
        for validator in ("sing_box", "mihomo"):
            saved = self.config[validator]
            self.config[validator] = "/bin/false"
            self.config["nodes"][0]["name"] += "新"
            self.build(success=False)
            self.config[validator] = saved
        self.config["nodes"][1]["name"] = self.config["nodes"][0]["name"]
        self.build(success=False)
        self.assertEqual(original, self.active.resolve())

    def test_loopback_converter(self):
        # 模拟旧节点和独立的新节点同时存在，两种格式均须保留。
        old = [app.native(sample("旧线路 " + k, k, "198.51.100.3")) for k in ("vless", "hysteria2")]
        old_secret = secrets.token_urlsafe(18)
        old_id = str(uuid.uuid4())
        old += [
            ({"name": "旧线路 TUIC", "type": "tuic", "port": 8443, "server": "198.51.100.3",
              "uuid": old_id, "password": old_secret, "sni": "edge.example.org", "alpn": ["h3"]},
             {"tag": "旧线路 TUIC", "type": "tuic", "server_port": 8443, "server": "198.51.100.3",
              "uuid": old_id, "password": old_secret,
              "tls": {"enabled": True, "server_name": "edge.example.org", "alpn": ["h3"]}}),
            ({"name": "旧线路 SS", "type": "ss", "port": 1080, "server": "198.51.100.3",
              "cipher": "aes-256-gcm", "password": old_secret},
             {"tag": "旧线路 SS", "type": "shadowsocks", "server_port": 1080,
              "server": "198.51.100.3", "method": "aes-256-gcm", "password": old_secret}),
        ]
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                requests.append(query)
                payload = {"proxies": [c for c, _ in old]} if query["target"] == ["clash"] else {
                    "outbounds": [{"type": "direct"}] + [b for _, b in old]}
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode())

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as local:
            thread = threading.Thread(target=local.serve_forever, daemon=True)
            thread.start()
            try:
                url = "http://127.0.0.1:8088/s/{}/links.txt".format(secrets.token_urlsafe(16))
                self.config["legacy"] = dict(source_url=url, converter_port=local.server_port,
                                             expected_count=4)
                for variant in self.config["ipv6_variants"]:
                    variant["from"] = "198.51.100.3"
                self.assertNotIn(url, self.build())
                self.assertEqual([r["list"] for r in requests], [["true"], ["false"]])
                self.assertEqual(requests[0]["url"], [url])
                token = app.existing_token(self.active / "www")
                profile = yaml.safe_load((self.active / "www" / token / "clash.yaml").read_bytes())
                self.assertEqual(len(profile["proxies"]), 8)
                self.assertIn("旧线路 TUIC", profile["proxy-groups"][0]["proxies"])
                self.assertIn("旧线路 SS", profile["proxy-groups"][0]["proxies"])
                directory = self.root / "source"
                (directory / "nested path").mkdir(parents=True)
                (directory / "nested path" / "links.txt").touch()
                self.config["legacy"].update(source_dir=str(directory), source_url="http://127.0.0.1:8088/s/")
                self.build("--refresh")
                self.assertEqual(requests[-1]["url"], ["http://127.0.0.1:8088/s/nested%20path/links.txt"])
                self.config["legacy"]["expected_count"] = 2
                self.build(success=False)
            finally:
                local.shutdown()
                thread.join()

    def test_reject_nonlocal_source_and_ambiguous_derivation(self):
        with self.assertRaises(app.ConfigError):
            app.convert({"source_url": "https://example.org/"})
        self.config["nodes"].append(copy.deepcopy(self.config["nodes"][0]))
        with self.assertRaises(app.ConfigError):
            app.endpoints(self.config)


if __name__ == "__main__":
    unittest.main()
