# SPDX-License-Identifier: GPL-3.0-only
"""使用合成配置验证扫描、PHP 模型和隔离的 Nginx 语法检查。"""
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import deploy
from import_scan import scan

ADDRESS = "192.0.2.10"
LOOPBACK = str(ipaddress.IPv4Address(0x7F000001))
ORIGIN = "http://192.0.2.20:9000"
MAP = """map $http_upgrade $connection_upgrade {
    default upgrade;
    '' close;
}
"""
REDIRECT = """server {
    listen 80;
    server_name example.org;
    return 308 https://$host$request_uri;
}
"""


def proxy(location="", server="", endpoint="192.0.2.10:8080", upstream=ORIGIN):
    return f"""server {{
        listen {endpoint};
        server_name example.org;
        {server}
        location / {{
            proxy_pass {upstream};
            proxy_set_header Host $host;
            proxy_http_version 1.1;
            {location}
        }}
    }}
    """


def secure(ref):
    return proxy("""
        proxy_set_header X-Forwarded-Port 443;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_ssl_server_name on;
        proxy_ssl_name origin.example.org;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 5;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_read_timeout 5m;
        proxy_send_timeout 300000ms;
        """, f"""
        ssl_certificate /etc/ssl/certs/openmediavault-{ref}.crt;
        ssl_certificate_key /etc/ssl/private/openmediavault-{ref}.key;
        client_max_body_size 0;
        client_body_timeout 300;
        """, "192.0.2.10:8443 ssl", f"https://{LOOPBACK}:9443")


class ImportTests(unittest.TestCase):
    def accepted(self, text, **admin):
        result = scan(text, ADDRESS, **admin)
        self.assertEqual(result["blockers"], [])
        self.assertTrue(result["sites"])
        for site in result["sites"]:
            self.assertIs(site["enable"], False)
            self.assertNotIn("uuid", site)
        return result["sites"]

    def blocked(self, text):
        result = scan(text, ADDRESS)
        self.assertTrue(result["blockers"])
        for site in result["sites"]:
            self.assertIs(site["enable"], False)
        return result["sites"]

    def test_complete_disabled_record(self):
        text = proxy(server="client_max_body_size 65536K;")
        text = text.replace("example.org", "'EXAMPLE.ORG'").replace("$host", '"$host"')
        site, = self.accepted("\ufeff# server { 误导注释\r\n" + text)
        self.assertEqual(site, dict(
            enable=False, address=ADDRESS, port=8080, domain="example.org", upstream=ORIGIN,
            sslcertificateref="", redirect=False, redirectport=8081, websocket=False, upload=64,
            timeout=60, sources="", sharedadmin=False, publicport=0, upstreamsni="",
            denysources="", buffering=True, requestbuffering=True, redirect301=False,
            hsts=0, noaccesslog=False, connecttimeout=0, sendtimeout=0, inheritbody=True,
            omitconnection=False, dropunknown=False))

    def test_access_log_and_timeouts(self):
        site, = self.accepted(proxy("proxy_connect_timeout 1m; send_timeout 90s;", "access_log off;"))
        self.assertEqual((site["connecttimeout"], site["sendtimeout"]), (60, 90))
        self.assertTrue(site["noaccesslog"] and site["inheritbody"])
        self.blocked(proxy("access_log off;"))
        self.blocked(proxy(server="access_log /example;"))

    def test_per_port_access_and_aliases(self):
        a = proxy(server="deny 192.0.2.77; allow 192.0.2.0/24; allow 2001:db8::/32; deny all;")
        b = proxy("deny 198.51.100.0/24; allow all;", endpoint="192.0.2.10:8082")
        one, two = self.accepted(a + b)
        self.assertEqual(one["sources"], "192.0.2.0/24,2001:db8::/32")
        self.assertEqual(one["denysources"], "192.0.2.77/32")
        self.assertEqual(two["sources"], "")
        self.assertEqual(two["denysources"], "198.51.100.0/24")
        multi = a.replace("8080;", "8080; listen 192.0.2.10:8083;")
        multi = multi.replace("example.org;", "example.org a.example.org;")
        self.assertEqual(len(self.accepted(multi)), 4)
        self.blocked(multi.replace("$host", "$server_name"))
        self.blocked(a + a)

    def test_ipv6_and_upstream_names(self):
        text = proxy("proxy_read_timeout 60s;", endpoint="[2001:db8::1]:8080",
                     upstream="http://[2001:db8::2]:9000")
        result = scan(text, "2001:db8::1")
        self.assertFalse(result["blockers"])
        self.assertEqual(result["sites"][0]["upstream"], "http://[2001:db8::2]:9000")
        self.assertTrue(scan(text.replace("[2001:db8::1]:8080", "80"), "2001:db8::1")["blockers"])
        site, = self.accepted(proxy(upstream="http://ORIGIN.example.org"))
        self.assertEqual(site["upstream"], "http://origin.example.org")
        self.assertEqual(site["upstreamsni"], "")
        self.assertEqual(site["upload"], 1)

    def test_management_protocol_and_loops(self):
        self.assertTrue(self.accepted(proxy(endpoint="80"))[0]["sharedadmin"])
        self.assertTrue(self.accepted(proxy(endpoint="*:8080"), admin_http=8080)[0]["sharedadmin"])
        self.assertFalse(self.accepted(proxy(endpoint="192.0.2.10:443"), admin_https=0)[0]["sharedadmin"])
        self.blocked(proxy(endpoint="443"))
        self.blocked(proxy(endpoint="192.0.2.10:80"))
        self.blocked(proxy(endpoint="8080"))
        self.blocked(proxy(endpoint="192.0.2.10:8080 default_server"))
        self.blocked(proxy(endpoint="192.0.2.99:8080"))
        self.blocked(proxy(upstream=f"http://{LOOPBACK}:80"))
        self.blocked(proxy(upstream=f"http://{ADDRESS}:8080"))
        self.blocked(proxy(upstream="http://[::1]:443"))
        self.blocked(proxy(upstream="http://[::1]:8090") + proxy(endpoint="192.0.2.10:8090"))
        self.accepted(proxy(upstream=f"http://{LOOPBACK}:9000"))

    def test_partial_dual_stack_preview(self):
        text = proxy(server="listen [::]:8080;")
        site, = self.blocked(text)
        self.assertEqual(site["address"], ADDRESS)
        self.assertEqual(site["port"], 8080)
        self.assertFalse(self.blocked(proxy(endpoint="[::]:8080")))

    def test_refuse_changed_access(self):
        for rule in ("deny all;", "allow 192.0.2.10;", "allow 192.0.2.0/24; deny 192.0.2.10; deny all;",
                     "allow 192.0.2.1/24; deny all;", "deny all; allow all;", "allow unix:; deny all;",
                     "allow 192.0.2.10; allow all;", "deny 2001:db8::1/129;",
                     "".join(f"deny 192.0.2.{i};" for i in range(65))):
            with self.subTest(rule=rule):
                self.assertFalse(self.blocked(proxy(rule)))
        self.blocked(proxy("allow all;", "deny all;"))

    def test_unknown_behaviour_blocks_entire_file(self):
        for extra in ("include /etc/nginx/*.conf;", "auth_basic on;", "satisfy any;",
                      "limit_except GET { deny all; }", "if ($host) { return 403; }",
                      "location /private { deny all; }", "proxy_set_header Connection $connection_upgrade;",
                      "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                      "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade;",
                      "proxy_ignore_headers X-Accel-Expires;", "proxy_read_timeout 120s;",
                      "proxy_read_timeout 10; proxy_send_timeout 20;", "proxy_connect_timeout 1ms;",
                      "client_max_body_size 512k;", "client_max_body_size 65g;", "proxy_read_timeout 2h;"):
            with self.subTest(extra=extra):
                self.blocked(proxy(extra))
        self.blocked(proxy().replace("Host $host", "Host $http_host"))
        self.blocked(proxy().replace("proxy_set_header Host $host;", ""))
        self.blocked(proxy() + "server { listen 8082; return 403; }")
        self.blocked(proxy() + "upstream example.org { server 192.0.2.1; }")
        self.blocked(proxy().replace("example.org", "*.example.org"))
        self.blocked(proxy() + "include /etc/nginx/*.conf;")
        self.blocked(MAP + proxy())

    def test_no_raw_echo_or_external_access(self):
        marker = uuid.uuid4().hex
        sample = proxy(f'proxy_set_header Authorization "Bearer {marker} # ; {{ }}";')
        bad = "http://" + marker + "@" + "example.org"
        with patch("builtins.open", side_effect=AssertionError), \
                patch("socket.getaddrinfo", side_effect=AssertionError), \
                patch("subprocess.Popen", side_effect=AssertionError):
            for text in (sample, proxy(upstream=bad), proxy(upstream=f"{ORIGIN}/{marker}"),
                         proxy(upstream=f"{ORIGIN}?key={marker}"), proxy(upstream="http://$host"),
                         f"include /{marker};" + proxy(), f"{marker} {{", proxy(f"deny {marker};")):
                data = scan(text, ADDRESS)
                self.assertTrue(data["blockers"])
                self.assertNotIn(marker, str(data))
                for field in ("warnings", "blockers"):
                    self.assertNotIn(ADDRESS, str(data[field]))
                    self.assertNotIn("example.org", str(data[field]))

    def test_bounded_parser(self):
        for text in ("", "server {}", proxy() + "}", proxy() + "server {", proxy() + "foo",
                     proxy() + "x {" * 2000, proxy() + "'unterminated", proxy() + "#\x00",
                     proxy() + "#" * 1_048_576, proxy("x " + "a " * 33000 + ";"),
                     proxy().replace("$host", "$host#"), proxy().replace("$host", '"$host"xyz'),
                     proxy().replace("$host", "\\$host"), proxy(endpoint="192.0.2.10:65536")):
            self.blocked(text)
        for address in ("", "0.0.0.0", "::", "192.0.2.10\n", "2001:db8::1%1"):
            self.assertTrue(scan(proxy(), address)["blockers"])

    def test_tls_redirect_and_ambiguity(self):
        ref = str(uuid.uuid4())
        tls = secure(ref)
        site, = self.accepted(MAP + REDIRECT + tls)
        self.assertEqual(site["sslcertificateref"], ref)
        self.assertEqual(site["upstreamsni"], "origin.example.org")
        self.assertTrue(site["redirect"] and site["sharedadmin"] and site["websocket"])
        self.assertFalse(site["buffering"] or site["requestbuffering"])
        self.assertEqual((site["redirectport"], site["publicport"]), (80, 443))
        self.assertEqual((site["timeout"], site["upload"]), (300, 0))
        mixed = tls.replace("listen ", "listen 80; if ($scheme = http) { return 308 https://$host$request_uri; } listen ")
        self.assertEqual(self.accepted(MAP + mixed), [site])
        shared, = self.accepted(MAP + tls.replace("192.0.2.10:8443", "443"))
        self.assertTrue(shared["sharedadmin"])
        self.assertFalse(shared["redirect"])
        self.blocked(MAP + REDIRECT + tls.replace("location /", "deny 192.0.2.77; location /"))
        self.blocked(MAP + REDIRECT + tls + tls.replace("8443", "7443"))
        self.blocked(MAP + REDIRECT.replace("$host", "a.example.org") + tls)
        self.blocked(MAP + REDIRECT.replace("308", "302") + tls)
        custom, = self.accepted(MAP.replace("close", "''") + REDIRECT.replace("308", "301") + tls)
        self.assertTrue(custom["redirect301"] and custom["omitconnection"])
        self.blocked(MAP + REDIRECT.replace("$host", "$host:444") + tls)
        self.blocked(REDIRECT + tls)
        self.blocked(MAP + tls.replace("proxy_ssl_verify on;", "proxy_ssl_verify off;"))
        self.blocked(MAP + tls.replace("proxy_ssl_verify_depth 5;", ""))
        self.assertFalse(self.blocked(MAP + tls.replace("proxy_ssl_name origin.example.org;", "")))
        self.assertFalse(self.blocked(MAP + tls.replace(ref, str(uuid.uuid4()), 1)))
        self.assertFalse(self.blocked(MAP + tls.replace(".crt", ".pem")))

    def test_real_policy_and_isolated_nginx(self):
        ref = str(uuid.uuid4())
        source = MAP + secure(ref) + REDIRECT + proxy("deny 192.0.2.77; allow 192.0.2.0/24; deny all;")
        sites = self.accepted(source)
        rows = [dict(site, uuid=str(uuid.uuid4()), enable=True) for site in sites]
        proc = subprocess.run([os.getenv("PHP", "php"), "-n", "tests/plan.php"],
                              input=json.dumps(rows), capture_output=True, encoding="utf-8", check=True)
        plan = json.loads(proc.stdout)
        for original, normalized in zip(rows, plan["sites"], strict=True):
            self.assertEqual(original, {k: v for k, v in normalized.items() if k != "origin"})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(deploy, "STATE", root):
                rendered = deploy.render(plan, {ADDRESS}, lambda host: [host]).decode("utf-8")
            self.assertIn("proxy_ssl_name origin.example.org;", rendered)
            self.assertIn("proxy_set_header X-Forwarded-Port 443;", rendered)
            self.assertIn("return 308 https://example.org$request_uri;", rendered)
            self.assertIn("proxy_request_buffering off;", rendered)
            self.assertIn("192.0.2.77/32 1;", rendered)
            self.assertNotIn("listen 80 default_server", rendered)
            cert, key = root / "cert", root / "key"
            subprocess.run(["openssl", "req", "-config", "/dev/null", "-new", "-x509",
                            "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.org",
                            "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True)
            # nginx -t 也尝试绑定地址。仅为测试副本分配不同的临时回环端口。
            endpoints = {}
            with socket.socket() as first, socket.socket() as second, socket.socket() as third:
                for sock, old in zip((first, second, third), ("80", f"{ADDRESS}:8443", f"{ADDRESS}:8080")):
                    sock.bind((LOOPBACK, 0))
                    endpoints[old] = f"{LOOPBACK}:{sock.getsockname()[1]}"
            for config in (source, rendered):
                for old, new in endpoints.items():
                    config = config.replace(f"listen {old}", f"listen {new}")
                config = config.replace(f"/etc/ssl/certs/openmediavault-{ref}.crt", str(cert))
                config = config.replace(f"/etc/ssl/private/openmediavault-{ref}.key", str(key))
                config = config.replace("/etc/ssl/certs/ca-certificates.crt", str(cert))
                main = root / "nginx.conf"
                main.write_text(f"""pid {root}/pid;
                    error_log stderr;
                    events {{}}
                    http {{
                        access_log off;
                        client_body_temp_path body;
                        proxy_temp_path proxy;
                        fastcgi_temp_path fastcgi;
                        scgi_temp_path scgi;
                        uwsgi_temp_path uwsgi;
                        {config}
                    }}""", encoding="utf-8")
                result = subprocess.run([os.getenv("NGINX_BIN", "nginx"), "-t", "-e", "stderr",
                                         "-p", str(root), "-c", str(main)], capture_output=True, encoding="utf-8")
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
