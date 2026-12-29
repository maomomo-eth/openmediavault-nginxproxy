# SPDX-License-Identifier: GPL-3.0-only
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, "src")
import deploy

PHP = os.getenv("PHP", "php")
NGINX = os.getenv("NGINX_BIN", "nginx")
SITE = dict(uuid=str(uuid.uuid4()), enable=True, domain="example.org", port=8080,
            address="192.0.2.1", upstream="http://192.0.2.2:9000", redirect=False,
            redirectport=8081, sslcertificateref="", websocket=True,
            upload=8, timeout=60, sharedadmin=False, publicport=0, upstreamsni="",
            redirect301=False, hsts=0, noaccesslog=False, connecttimeout=15, sendtimeout=0,
            inheritbody=False, omitconnection=False, dropunknown=False,
            denysources="", buffering=True, requestbuffering=True, sources="192.0.2.0/24,2001:db8::/32")


def plan(*sites, reject=False):
    result = subprocess.run([PHP, "-n", "tests/plan.php"], input=json.dumps(sites),
                            capture_output=True, text=True, encoding="utf-8")
    if result.returncode != (3 if reject else 0):
        raise AssertionError(f"Unexpected policy result: {result.returncode} {result.stderr}")
    if not reject:
        return json.loads(result.stdout)


def render(*sites):
    return deploy.render(plan(*sites), {s["address"] for s in sites}, lambda host: ["192.0.2.2"])


class PolicyTests(unittest.TestCase):
    def test_legacy_site_defaults(self):
        legacy = {k: v for k, v in SITE.items()
                  if k not in {"sharedadmin", "publicport", "upstreamsni", "denysources",
                               "buffering", "requestbuffering", "redirect301", "noaccesslog",
                               "hsts", "connecttimeout", "sendtimeout", "inheritbody",
                               "omitconnection", "dropunknown"}}
        restored = plan(legacy)["sites"][0]
        for field, value in SITE.items():
            self.assertEqual(restored[field], value, field)

    def test_compatibility_bounds(self):
        for key, value in (("hsts", 1), ("connecttimeout", -1), ("sendtimeout", 3601),
                           ("noaccesslog", 1), ("dropunknown", "true"), ("omitconnection", 1),
                           ("inheritbody", 0), ("redirect301", 301)):
            plan(SITE | {key: value}, reject=True)
        plan(SITE | dict(sslcertificateref=str(uuid.uuid4()), hsts=31536001), reject=True)

    def test_model_and_form(self):
        def load(file):
            return yaml.safe_load(Path(file).read_text(encoding="utf-8-sig"))
        fields = load("src/workbench/component.d/nginxproxy-form.yaml")["data"]["config"]["fields"]
        fields = [field for field in fields if field["type"] not in ("divider", "hint")
                  and field.get("submitValue", True)]
        properties = load("src/conf.service.nginxproxy.site.json")["properties"]
        self.assertEqual(set(properties), set(SITE))
        self.assertEqual({field.get("name", "uuid") for field in fields}, set(SITE))
        for field in fields[1:]:
            self.assertEqual(field["value"], properties[field["name"]]["default"])
        columns = load("src/workbench/component.d/nginxproxy-sites.yaml")["data"]["config"]["columns"]
        self.assertTrue(all(col.get("flexGrow", 0) > 0 for col in columns))
        salt = load("src/salt/init.sls")["nginxproxy_apply"]["cmd.run"]
        # 使用固定命令，避免向 Salt 重复传入其内部设置的 python_shell。
        self.assertEqual(salt, [
            {"name": "/usr/bin/python3 -I /usr/share/openmediavault/nginxproxy/deploy.py apply"},
            {"runas": "root"},
            {"output_loglevel": "quiet"},
        ])

    def test_rejections(self):
        for name, cases in {
            "domain": ["*.example.org", "example.org\n", "$host.example.org", "example.org;"],
            "address": ["*", "::ffff:192.0.2.1", "192.0.2.1 ssl"],
            "port": [True, "80", 80, 443, 0, 65536],
            "upstream": ["https://192.0.2.1", "https://example.org:0", "http://example.org/a",
                         "file:///example.org", "http://example.org;return 200", "http://$host",
                         "http://@example.org", "http://example.org\n", "http://example.org:65536"],
            "sslcertificateref": ["../", "bad"], "upload": [-1, 65537],
            "timeout": [3601, 1.2], "enable": [1], "redirect": [True],
            "sources": [" ", "192.0.2.1/24", "192.0.2.1/33", "2001:db8::/129",
                        "192.0.2.0/24;return 200", "all", "192.0.2.1"],
            "extra": [""],
        }.items():
            for value in cases:
                with self.subTest(field=name, value=value):
                    plan(SITE | {name: value}, reject=True)

    def test_conflicts(self):
        plan(SITE, SITE | dict(domain="EXAMPLE.ORG"), reject=True)
        plan(SITE, SITE | dict(address="192.0.2.3"), reject=True)
        tls = SITE | dict(sslcertificateref=str(uuid.uuid4()), redirect=True)
        plan(tls | dict(redirectport=443), reject=True)
        plan(tls, SITE | dict(port=8081), reject=True)
        plan(tls, SITE | dict(domain="a.example.org"), reject=True)
        self.assertEqual(len(plan(SITE, SITE | dict(domain="a.example.org"))["listeners"]), 1)
        self.assertIsNone(render(SITE | dict(enable=False)))

    def test_isolation_and_tls(self):
        other = SITE | dict(port=8443, sources="", upstream="https://example.org",
                            sslcertificateref=str(uuid.uuid4()), redirect=True, websocket=False)
        config = render(SITE, other).decode("utf-8")
        self.assertIn("proxy_ssl_verify on;", config)
        self.assertIn("proxy_ssl_name example.org;", config)
        self.assertIn("return 308 https://example.org:8443$request_uri;", config)
        self.assertIn("Upgrade $http_upgrade", config)
        self.assertNotIn("allow_2", config)
        self.assertEqual(config.count("return 403"), 1)
        config = render(other | dict(sources=SITE["sources"])).decode("utf-8")
        self.assertEqual(config.count("return 403"), 2)

    def test_local(self):
        with self.assertRaises(deploy.Failure):
            deploy.render(plan(SITE | dict(upstream="https://example.org")),
                          {"192.0.2.1"}, lambda _: ["192.0.2.1"])
        with self.assertRaises(deploy.Failure):
            deploy.render(plan(SITE | dict(upstream="http://example.org:8080")),
                          {"192.0.2.1"}, lambda _: ["192.0.2.1"])

    def test_dns_isolation(self):
        other = SITE | dict(domain="other.example.org", upstream="https://missing.example.org")
        query = Mock(side_effect=[["192.0.2.2"], socket.gaierror()])
        data = deploy.render(plan(SITE, other, other | dict(port=8100)), {SITE["address"]}, query)
        self.assertEqual(query.call_count, 2)
        self.assertEqual(data.count(b"return 503;"), 2)
        self.assertEqual(data.count(b"proxy_pass "), 1)
        self.assertIn(b"proxy_pass http://192.0.2.2:9000;", data)
        with self.assertRaisesRegex(deploy.Failure, "Unsupported upstream"):
            deploy.render(plan(other), {SITE["address"]}, lambda _: ["0.0.0.0"])
        self.assertNotEqual(render(SITE), render(SITE))

    def test_resolver(self):
        with patch.object(deploy.subprocess, "run") as lookup:
            self.assertEqual(deploy.resolve("192.0.2.1"), ["192.0.2.1"])
            lookup.assert_not_called()
            lookup.return_value = Mock(returncode=0, stdout=b"192.0.2.1 STREAM example.org")
            self.assertEqual(deploy.resolve("example.org"), ["192.0.2.1"])
            lookup.return_value = Mock(returncode=1)
            with self.assertRaises(deploy.Failure):
                deploy.resolve("example.org")
            lookup.side_effect = subprocess.TimeoutExpired("getent", 5)
            self.assertEqual(deploy.resolve("example.org"), [])
            self.assertEqual(lookup.call_args.kwargs["timeout"], 5)

    def test_listener_address(self):
        plan(SITE | dict(address="0.0.0.0"), reject=True)
        plan(SITE | dict(address="::"), reject=True)
        with self.assertRaisesRegex(deploy.Failure, "local unicast"):
            deploy.render(plan(SITE), {"192.0.2.100"})

    def test_listeners(self):
        dump = '# listen 8080;\nserver {listen "[2001:db8::1]:8443" ssl; listen *:80;}\nlisten 9000-9002;'
        self.assertEqual(deploy.external_ports(dump, None), {80, 8443, 9000, 9001, 9002})
        self.assertEqual(deploy.external_ports("server { location / {return 204;} }", None), {80})


class Deployment(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=".work")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for name, path in [("STATE", self.root / "state"), ("LIVE", self.root / "sites.conf")]:
            override = patch.object(deploy, name, path)
            override.start()
            self.addCleanup(override.stop)
        deploy.STATE.mkdir(mode=0o700)
        self.reload = Mock()
        self.extra = ""

    def run_nginx(self, _, option):
        conf = self.root / "main"
        conf.write_text(f"""pid {self.root}/pid;
error_log stderr;
events {{}}
http {{
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
    {self.extra}
    include {self.root}/*.conf;
}}
""", encoding="utf-8")
        args = [NGINX, "-e", "stderr", "-p", str(self.root), "-c", str(conf)]
        if option == "start":
            return subprocess.Popen(args + ["-g", "daemon off;"], stderr=subprocess.DEVNULL)
        proc = subprocess.run(args + [option], capture_output=True, text=True, encoding="utf-8")
        if proc.returncode:
            raise deploy.Failure(proc.stderr)
        return proc.stdout

    def apply(self, data, ports=(8080,)):
        deploy.switch(data, set(ports), self.run_nginx, self.reload)

    def test_interrupted_install(self):
        pending = deploy.STATE / "pending.sha256"
        pending.write_bytes(deploy.digest(b"# managed"))
        deploy.LIVE.write_bytes(b"# unrelated")
        with self.assertRaisesRegex(deploy.Failure, "externally changed"):
            self.apply(None)
        self.assertEqual(deploy.LIVE.read_bytes(), b"# unrelated")
        deploy.LIVE.write_bytes(b"# managed")
        self.apply(None)
        self.assertFalse(pending.exists())
        self.assertFalse(deploy.LIVE.exists())

    def test_false_reload(self):
        pid = self.root / "pid"
        pid.write_bytes(b"123")
        deploy.LIVE.write_bytes(render(SITE))
        for workers in ({2, 3}, {3, 4}):
            with patch.object(deploy, "PID_FILE", pid), patch.object(deploy, "command"), \
                    patch.object(deploy, "service_running", return_value=True), \
                    patch.object(deploy, "master_identity", return_value=123), \
                    patch.object(deploy, "workers", side_effect=[{1, 2}, {1, 2}, workers]), \
                    patch.object(deploy.time, "monotonic", side_effect=[0, 1, 12]), \
                    patch.object(deploy, "probe_matches", return_value=False) as probe:
                with self.assertRaisesRegex(deploy.Failure, "could not be verified"):
                    deploy.reload_nginx()
                if 2 in workers:
                    probe.assert_not_called()
                else:
                    self.assertEqual(len(probe.call_args.args[0]), 32)

    def test_remove_stopped(self):
        with patch.object(deploy, "command", return_value="ActiveState=inactive\nMainPID=0\n"), \
                patch.object(deploy, "PID_FILE", self.root / "absent"), \
                patch.object(deploy, "live_nginx", return_value=False) as live, \
                patch.object(deploy, "reload_nginx") as reload:
            deploy.reload_on_remove()
            deploy.PID_FILE.touch()
            deploy.reload_on_remove()
            reload.assert_not_called()
            deploy.PID_FILE.write_bytes(b"123")
            deploy.reload_on_remove()
            reload.assert_not_called()
            live.return_value = True
            with self.assertRaises(deploy.Failure):
                deploy.reload_on_remove()

    def test_broken_old_config(self):
        broken = b"include /nonexistent/invalid-test.conf;"
        deploy.LIVE.write_bytes(broken)
        (deploy.STATE / "active.sha256").write_bytes(deploy.digest(broken))
        self.apply(b"# recovered\n", ())
        self.reload.assert_called_once()
        self.assertEqual(deploy.LIVE.read_bytes(), b"# recovered\n")

    def test_foreign(self):
        deploy.LIVE.write_bytes(b"# foreign")
        self.apply(None)
        with self.assertRaises(deploy.Failure):
            self.apply(render(SITE))
        self.assertEqual(deploy.read(deploy.LIVE), b"# foreign")
        deploy.LIVE.unlink()
        deploy.LIVE.symlink_to(self.root / "other")
        with self.assertRaises(deploy.Failure):
            self.apply(render(SITE))

    def test_conflict(self):
        self.extra = "server { listen 8080; }"
        with self.assertRaisesRegex(deploy.Failure, "conflicts"):
            self.apply(render(SITE))
        self.reload.assert_not_called()
        self.assertFalse(deploy.LIVE.exists())

    def test_rollback(self):
        old = render(SITE | dict(address=str(ipaddress.IPv4Address(0x7F000001))))
        self.apply(old)
        self.assertEqual(deploy.LIVE.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(deploy.Failure, "restored"):
            self.apply(b"invalid_directive;\n")
        self.assertEqual(deploy.read(deploy.LIVE), old)
        self.reload.side_effect = [deploy.Failure("reload"), None]
        with self.assertRaisesRegex(deploy.Failure, "restored"):
            self.apply(old.replace(b"60s;", b"70s;"))
        self.assertEqual(deploy.read(deploy.LIVE), old)
        self.assertEqual(deploy.read(deploy.STATE / "previous"), old)
        self.assertEqual(self.reload.call_count, 3)
        self.reload.side_effect = None
        self.apply(None, ())
        self.assertFalse(deploy.LIVE.exists())
        self.apply(None, ())
        self.assertEqual(self.reload.call_count, 4)

    def test_changed_and_failed_recovery(self):
        old = render(SITE | dict(address=str(ipaddress.IPv4Address(0x7F000001))))
        self.apply(old)
        deploy.LIVE.write_bytes(old + b"# edited\n")
        with self.assertRaisesRegex(deploy.Failure, "externally changed"):
            self.apply(None)
        self.assertTrue(deploy.LIVE.read_bytes().endswith(b"# edited\n"))
        deploy.LIVE.write_bytes(old)
        self.reload.side_effect = deploy.Failure("reload")
        with self.assertRaisesRegex(deploy.Failure, "Rollback verification failed"):
            self.apply(None)
        self.assertEqual(deploy.read(deploy.LIVE), old)
        self.assertEqual(deploy.read(deploy.STATE / "active.sha256"), deploy.digest(old))

    def certificate(self):
        # 仅在本次隔离测试的临时目录生成自签材料。
        crt, key = self.root / "public", self.root / "secret"
        subprocess.run(["openssl", "req", "-config", "/dev/null", "-new", "-x509",
                        "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.org",
                        "-addext", "subjectAltName=DNS:example.org",
                        "-keyout", str(key), "-out", str(crt)], capture_output=True, check=True)
        return crt, key

    def test_tls_syntax(self):
        crt, key = self.certificate()
        ref = str(uuid.uuid4())
        data = render(SITE | dict(address=str(ipaddress.IPv6Address(1)), upstream="https://example.org",
                                  sslcertificateref=ref, redirect=True)).decode("utf-8")
        data = data.replace(f"/etc/ssl/certs/openmediavault-{ref}.crt", str(crt))
        data = data.replace(f"/etc/ssl/private/openmediavault-{ref}.key", str(key))
        data = data.replace("/etc/ssl/certs/ca-certificates.crt", str(crt))
        self.apply(data.encode("utf-8"), (8080, 8081))

    def ports(self, count):
        # 传输仅限本机回环。先占用临时端口，确保合成站点相互独立。
        address = str(ipaddress.IPv4Address(0x7F000001))
        sockets = [socket.socket() for _ in range(count)]
        for sock in sockets:
            sock.bind((address, 0))
        ports = [sock.getsockname()[1] for sock in sockets]
        for sock in sockets:
            sock.close()
        return address, *ports

    def test_tls_compatibility(self):
        self.test_tls_requests(custom=True)

    def test_tls_requests(self, custom=False):
        address, good, bad, origin, redirect = self.ports(4)
        crt, key = self.certificate()
        ref = str(uuid.uuid4())
        self.extra = f"""server {{
            listen {address}:{origin} ssl;
            ssl_certificate {crt};
            ssl_certificate_key {key};
            return 204;
        }}"""
        site = SITE | dict(address=address, port=good, sources="", sslcertificateref=ref,
                           upstream=f"https://example.org:{origin}", redirect=True, redirectport=redirect)
        if custom:
            site.update(redirect301=True, noaccesslog=True, dropunknown=True, hsts=31536000,
                        connecttimeout=0, sendtimeout=120, inheritbody=True, omitconnection=True)
        wrong = site | dict(port=bad, redirect=False, upstream=f"https://a.example.org:{origin}")
        data = deploy.render(plan(site, wrong), {address}, lambda _: [address]).decode("utf-8")
        data = data.replace(f"/etc/ssl/certs/openmediavault-{ref}.crt", str(crt))
        data = data.replace(f"/etc/ssl/private/openmediavault-{ref}.key", str(key))
        data = data.replace("/etc/ssl/certs/ca-certificates.crt", str(crt))
        self.apply(data.encode("utf-8"), (good, bad, redirect))
        process = self.run_nginx("", "start")
        try:
            for _ in range(60):
                if (self.root / "pid").exists() and (self.root / "pid").stat().st_size:
                    break
                time.sleep(0.05)
            client = http.client.HTTPConnection(address, redirect, timeout=3)
            client.request("GET", "/path?q=1", headers={"Host": "example.org"})
            response = client.getresponse()
            self.assertEqual(response.status, 301 if custom else 308)
            self.assertEqual(response.getheader("Location"), f"https://example.org:{good}/path?q=1")
            client.close()
            if custom:
                with socket.create_connection((address, redirect), timeout=3) as conn:
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: unknown.example.org\r\n\r\n")
                    self.assertEqual(conn.recv(1), b"")
            context = ssl.create_default_context(cafile=str(crt))
            for port, status in [(good, 204), (bad, 502)]:
                with socket.create_connection((address, port), timeout=3) as raw:
                    with context.wrap_socket(raw, server_hostname="example.org") as conn:
                        conn.sendall(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
                        response = http.client.HTTPResponse(conn)
                        response.begin()
                        self.assertEqual(response.status, status)
                        if custom:
                            self.assertEqual(response.getheader("Strict-Transport-Security"), "max-age=31536000")
        finally:
            process.terminate()
            process.wait(timeout=5)

    def test_requests(self):
        address, one, two, origin = self.ports(3)
        self.extra = f"""server {{
            listen {address}:{origin};
            location / {{ return 204; }}
            location = /ws {{
                if ($http_connection != upgrade) {{ return 400; }}
                if ($http_upgrade != websocket) {{ return 400; }}
                add_header Upgrade websocket always;
                return 101;
            }}
        }}"""
        site = SITE | dict(address=address, port=one, upstream=f"http://{address}:{origin}")
        data = deploy.render(plan(site, site | dict(port=two, sources="")), {address})
        self.apply(data, (one, two))
        process = self.run_nginx("", "start")
        try:
            for _ in range(60):
                if (self.root / "pid").exists() and (self.root / "pid").stat().st_size:
                    break
                time.sleep(0.05)
            for port, host, status in [(one, "example.org", 403), (two, "example.org", 204),
                                       (two, "a.example.org", 421)]:
                client = http.client.HTTPConnection(address, port, timeout=3)
                try:
                    client.request("GET", "/", headers={"Host": host, "X-Forwarded-For": "192.0.2.1"})
                    self.assertEqual(client.getresponse().status, status)
                finally:
                    client.close()
            client = http.client.HTTPConnection(address, two, timeout=3)
            try:
                client.request("GET", "/ws", headers={"Host": "example.org",
                               "Upgrade": "websocket", "Connection": "Upgrade"})
                response = client.getresponse()
                self.assertEqual(response.status, 101)
                self.assertEqual(response.getheader("Upgrade"), "websocket")
                response.close()
            finally:
                client.close()
            # 用同一重载确认逻辑，仅将 systemctl 换成发给测试子进程的 HUP。
            def send_hup(*args):
                self.assertEqual(args, ("/usr/bin/systemctl", "reload", "nginx.service"))
                process.send_signal(signal.SIGHUP)

            with patch.object(deploy, "PID_FILE", self.root / "pid"), patch.object(
                    deploy, "command", send_hup), patch.object(deploy, "service_running", return_value=True):
                self.assertTrue(deploy.workers())
                broken = site | dict(sources="", port=two, upstream="https://missing.example.org")
                updated = deploy.render(plan(site | dict(sources=""), broken), {address},
                                        lambda h: [address] if h == address else [])
                self.assertFalse(deploy.probe_matches(b"stale"))
                deploy.switch(updated, {one, two}, self.run_nginx, deploy.reload_nginx)
                unavailable = http.client.HTTPConnection(address, two, timeout=3)
                try:
                    unavailable.request("GET", "/", headers={"Host": "example.org"})
                    self.assertEqual(unavailable.getresponse().status, 503)
                finally:
                    unavailable.close()
                client = http.client.HTTPConnection(address, one, timeout=3)
                try:
                    client.request("GET", "/", headers={"Host": "example.org"})
                    self.assertEqual(client.getresponse().status, 204)
                finally:
                    client.close()
                deploy.switch(None, set(), self.run_nginx, deploy.reload_nginx)
                self.assertTrue(deploy.probe_matches(None))
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
