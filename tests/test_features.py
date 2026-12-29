# SPDX-License-Identifier: GPL-3.0-only
"""离线检查 Workbench、站点模板及 Nginx 配置，不启动服务。"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

import yaml
from jinja2 import Environment, StrictUndefined

sys.path.insert(0, "src")
import deploy

WORKBENCH = Path("src/workbench")
MODEL = json.loads(Path("src/conf.service.nginxproxy.site.json").read_text(encoding="utf-8"))["properties"]


def site(**settings):
    defaults = {name: prop["default"] for name, prop in MODEL.items() if "default" in prop}
    return defaults | dict(uuid=str(uuid.uuid4()), enable=True, address="192.0.2.1",
                           domain="example.org", upstream="http://192.0.2.2:9000") | settings


def render(*sites, lookup=lambda host: [host]):
    result = subprocess.run([os.getenv("PHP", "php"), "-n", "tests/plan.php"],
                            input=json.dumps(sites), capture_output=True, encoding="utf-8", check=True)
    plan = json.loads(result.stdout)
    return deploy.render(plan, {s["address"] for s in sites}, lookup).decode("utf-8")


class WorkbenchTests(unittest.TestCase):
    def test_form(self):
        path = WORKBENCH / "component.d/nginxproxy-form.yaml"
        fields = yaml.safe_load(path.read_text(encoding="utf-8"))["data"]["config"]["fields"]
        groups = [f["title"] for f in fields if f["type"] == "divider"]
        self.assertEqual(len(groups), 5)
        self.assertEqual([f.get("name") for f in fields if not f.get("submitValue", True)], ["showAdvanced"])
        fields = [f for f in fields if f["type"] not in ("divider", "hint") and f.get("submitValue", True)]
        controls = {f.get("name", "uuid"): f for f in fields}
        self.assertCountEqual([f.get("name", "uuid") for f in fields], MODEL.keys())
        for name, control in controls.items():
            if name == "uuid":
                continue
            prop = MODEL[name]
            self.assertEqual(control["value"], prop["default"], name)
            if prop["type"] == "boolean":
                self.assertEqual(control["type"], "checkbox")
            elif prop["type"] == "integer":
                self.assertEqual(control["type"], "numberInput")
                self.assertEqual(control["validators"]["min"], prop["minimum"])
                self.assertEqual(control["validators"]["max"], prop["maximum"])
        self.assertIn("all IPv4 addresses", controls["sharedadmin"]["hint"])
        self.assertIn("one site per port", controls["domain"]["hint"])
        self.assertEqual(list(controls)[9:14], ["sslcertificateref", "redirect", "redirectport", "redirect301", "hsts"])
        for name in ("redirect", "hsts"):
            constraint = controls[name]["modifiers"][0]["constraint"]
            self.assertEqual(constraint["operator"], "and")
            self.assertEqual(constraint["arg0"], {"operator": "empty", "arg0": {"prop": "sslcertificateref"}})
            self.assertEqual(constraint["arg1"]["arg0"]["prop"], name)
        for name in list(controls)[16:]:
            modifier = controls[name]["modifiers"][0]
            self.assertEqual(modifier["type"], "visible")
            self.assertEqual(modifier["constraint"]["arg0"]["prop"], "showAdvanced")
        pattern = controls["upstreamsni"]["validators"]["requiredIf"]["arg1"]
        for url in ("https://192.0.2.1", "https://[2001:db8::1]:9443"):
            self.assertRegex(url, pattern)
        for url in ("http://192.0.2.1", "https://example.org", "https://1.example.org:443"):
            self.assertNotRegex(url, pattern)

    def test_list_scope_and_acl(self):
        path = WORKBENCH / "component.d/nginxproxy-sites.yaml"
        config = yaml.safe_load(path.read_text(encoding="utf-8"))["data"]["config"]
        self.assertTrue(config["remoteSearching"])
        self.assertEqual(config["store"]["proxy"]["get"]["method"], "getOverview")
        columns = [col for col in config["columns"] if not col.get("hidden")]
        self.assertEqual([c["prop"] for c in config["columns"] if c.get("hidden")],
                         ["redirectport", "publicport", "uuid"])
        props = [col["prop"] for col in columns]
        self.assertEqual(props, ["enable", "domain", "port", "protocol", "upstream", "sharedadmin", "sources"])
        self.assertIn("all IPv4", config["hints"][0]["text"])
        # 按视口为导航和边距预留 400 像素，检查默认可见列的宽度预算。
        minimum = dict(enable=78, domain=140, port=160, protocol=86, upstream=190, sharedadmin=104, sources=104)
        total = sum(col["flexGrow"] for col in columns)
        for viewport in (1280, 1366, 1600):
            for col in columns:
                width = (viewport - 400) * col["flexGrow"] / total
                self.assertGreaterEqual(width, minimum[col["prop"]], col["prop"])

        env = Environment(undefined=StrictUndefined)
        env.filters.update(translate=str, split=str.split)
        templates = {c["prop"]: env.from_string(c["cellTemplateConfig"]) for c in config["columns"]
                     if c.get("cellTemplateName") == "template"}

        def cell(prop, **values):
            row = site(**values)
            html = templates[prop].render(row).replace("<br>", " ")
            return " ".join(re.sub(r"<[^>]+>", "", html).split())

        self.assertEqual(cell("port", address="2001:db8::1"), "[2001:db8::1]:8080")
        self.assertEqual(cell("publicport"), "8080")
        self.assertEqual(cell("redirectport"), "—")
        self.assertEqual(cell("sources"), "Allow all")
        self.assertEqual(cell("sources", denysources="192.0.2.1/32"), "Deny only 1")
        self.assertEqual(cell("sources", sources="192.0.2.0/24,2001:db8::/32",
                              denysources="192.0.2.1/32"), "Allow 2 Deny 1")
        self.assertIn("503", cell("upstream", dnsfailed=True))
        self.assertNotIn("503", cell("upstream", dnsfailed=False))
        for main, redirect, expected in [(False, False, "No match"), (False, True, "Redirect 80"),
                                         (True, False, "Main port 443"), (True, True, "Both ports")]:
            self.assertEqual(cell("sharedadmin", sharedadmin=True, sharemain=main, shareredirect=redirect,
                                  port=443, redirectport=80), expected)
        toggles = [a for a in config["actions"] if a["execute"].get("request", {}).get("method") == "setEnabled"]
        self.assertEqual([a["execute"]["request"]["params"]["enable"] for a in toggles], [True, False])
        self.assertTrue(all("confirmationDialogConfig" in a for a in toggles))

    def test_translation_coverage(self):
        po = Path("src/zh_CN.po").read_text(encoding="utf-8")
        translations = dict(re.findall(r'^msgid "(.+)"\nmsgstr "(.+)"$', po, re.M))
        for path in WORKBENCH.rglob("*.yaml"):
            content = path.read_text(encoding="utf-8")
            messages = re.findall(r'_\("([^"]+)"\)', content) + re.findall(r"'([^']+)' \| translate", content)
            for message in messages:
                self.assertIn(message, translations, path)
                self.assertRegex(translations[message], r"[\u4e00-\u9fff]")


class TemplateTests(unittest.TestCase):
    def test_legacy_plan(self):
        # 模拟未增加字段的旧版 plan，在 StrictUndefined 下直接渲染。
        old = site(upstream="https://example.org")
        for name in ("sharedadmin", "publicport", "upstreamsni", "denysources", "buffering", "requestbuffering"):
            old.pop(name)
        old["origin"] = dict(ip="2001:db8::2", host="example.org", tls=True, port=443)
        listener = dict(address=old["address"], port=old["port"], tls=False)
        env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
        tpl = env.from_string(Path("src/site.conf.j2").read_text(encoding="utf-8"))
        conf = tpl.render(listeners=[listener], sites=[old], reserved=[80, 443],
                          probe="verify-", generation=uuid.uuid4().hex)
        for line in ("listen 192.0.2.1:8080 default_server;", "client_max_body_size 64m;",
                     "proxy_buffering on;", "proxy_request_buffering on;", "proxy_ssl_name example.org;",
                     "proxy_pass https://[2001:db8::2]:443;", "proxy_set_header X-Forwarded-Port $server_port;"):
            self.assertIn(line, conf)
        self.assertNotIn("return 403;", conf)

    def test_mixed_listeners(self):
        for port, redirect, shared, dedicated, protocol in (
            (443, 8081, "443 ssl", 8081, ""),
            (8443, 80, "80", 8443, " ssl"),
        ):
            with self.subTest(port=port):
                conf = render(site(sharedadmin=True, port=port, redirect=True, redirectport=redirect,
                                   sslcertificateref=str(uuid.uuid4())))
                self.assertIn(f"    listen {shared};\n    server_name example.org;", conf)
                self.assertIn(f"listen 192.0.2.1:{dedicated} default_server{protocol};", conf)
                self.assertIn(f"listen 192.0.2.1:{dedicated}{protocol};", conf)
                self.assertEqual(conf.count("default_server"), 1)

    def test_shared_http_and_dedicated_http(self):
        conf = render(site(port=80, sharedadmin=True), site(port=8080))
        self.assertIn("    listen 80;\n    server_name example.org;", conf)
        self.assertNotIn("listen 192.0.2.1:80;", conf)
        self.assertIn("listen 192.0.2.1:8080 default_server;", conf)
        self.assertIn("listen 192.0.2.1:8080;", conf)
        self.assertEqual(conf.count("default_server"), 1)

    def test_compatibility_options(self):
        a = site(noaccesslog=True, dropunknown=True, connecttimeout=0, sendtimeout=121,
                 inheritbody=True, websocket=True, omitconnection=True)
        conf = render(a)
        self.assertNotIn("proxy_connect_timeout", conf)
        self.assertNotIn("client_body_timeout", conf)
        self.assertIn("send_timeout 121s;", conf)
        self.assertIn("Connection $omv_np_optional_connection;", conf)
        self.assertEqual(conf.count("access_log off;"), 2)
        self.assertIn("return 444;", conf)
        b = site(domain="two.example.org", connecttimeout=10)
        for pair in ((a, b), (b, a)):
            conf = render(*pair)
            self.assertIn("proxy_connect_timeout 10s;", conf)
            self.assertEqual(conf.count("access_log off;"), 1)
            self.assertEqual(conf.count("return 444;"), 1)
        self.assertNotIn("return 444;", render(a | dict(port=80, sharedadmin=True)))

    def test_public_port(self):
        for public, suffix, forwarded in ((0, ":8443", "$server_port"), (443, "", "443"),
                                          (9443, ":9443", "9443")):
            with self.subTest(public=public):
                conf = render(site(port=8443, publicport=public, sslcertificateref=str(uuid.uuid4()),
                                   redirect=True))
                self.assertIn(f"return 308 https://example.org{suffix}$request_uri;", conf)
                self.assertIn(f"proxy_set_header X-Forwarded-Port {forwarded};", conf)

    def test_acl_and_dns_isolation(self):
        failed = site(port=8443, upstream="https://example.org", redirect=True,
                      sslcertificateref=str(uuid.uuid4()), sources="192.0.2.1/32",
                      denysources="192.0.2.0/24,2001:db8::/32")
        healthy = site(denysources="192.0.2.2/32")
        conf = render(failed, healthy, lookup=lambda host: [] if host == "example.org" else [host])
        self.assertIn("geo $remote_addr $omv_np_deny_1 {\n    default 0;\n    192.0.2.0/24 1;\n    2001:db8::/32 1;", conf)
        self.assertIn("geo $remote_addr $omv_np_allow_1 {\n    default 0;\n    192.0.2.1/32 1;", conf)
        self.assertEqual(conf.count("if ($omv_np_deny_1 = 1) { return 403; }\n"
                                    "    if ($omv_np_allow_1 = 0) { return 403; }"), 2)
        self.assertEqual(conf.count("if ($omv_np_deny_2 = 1) { return 403; }"), 1)
        self.assertNotIn("omv_np_allow_2", conf)
        self.assertLess(conf.index("if ($omv_np_deny_1"), conf.index("return 308"))
        self.assertEqual(conf.count("location @omv_np_verify"), 1)
        self.assertLess(conf.index("return 308"), conf.index("location @omv_np_verify"))
        self.assertLess(conf.index("location @omv_np_verify"), conf.index("location /"))
        self.assertNotIn("unix:", conf)
        self.assertIn(f"# upstream-dns-failed {failed['uuid']}\n        return 503;", conf)
        self.assertEqual(conf.count("proxy_pass "), 1)
        self.assertIn("proxy_pass http://192.0.2.2:9000;", conf)

    def test_independent_buffers(self):
        for response, request in ((True, False), (False, True)):
            conf = render(site(buffering=response, requestbuffering=request))
            self.assertIn(f"proxy_buffering {'on' if response else 'off'};", conf)
            self.assertIn(f"proxy_request_buffering {'on' if request else 'off'};", conf)

    def test_shared_nginx_syntax(self):
        # 测试证书、探针和 Nginx 临时目录均位于本次隔离目录。
        with tempfile.TemporaryDirectory(dir=".work") as tmp:
            root = Path(tmp).resolve()
            ref = str(uuid.uuid4())
            crt, key = root / "cert", root / "key"
            subprocess.run(["openssl", "req", "-config", "/dev/null", "-new", "-x509",
                            "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.org",
                            "-keyout", str(key), "-out", str(crt)], capture_output=True, check=True)
            with patch.object(deploy, "STATE", root):
                conf = render(site(sharedadmin=True, port=443, sslcertificateref=ref, redirect=True,
                                   redirectport=80, upstream="https://192.0.2.2", upstreamsni="example.org",
                                   upload=0, buffering=False, requestbuffering=False,
                                   denysources="192.0.2.0/24", sources="192.0.2.1/32"))
                generation = deploy.marker(conf.encode("utf-8"))
                self.assertIsNotNone(generation)
            self.assertNotIn("default_server", conf)
            marker = root / ("verify-" + generation.decode("ascii"))
            self.assertIn(f'        access_log "{marker}" combined if=0;\n', conf)
            for line in ("listen 443 ssl;", "listen 80;", "client_max_body_size 0;", "proxy_buffering off;",
                         "proxy_request_buffering off;", "proxy_ignore_headers X-Accel-Redirect X-Accel-Buffering;",
                         "proxy_pass https://192.0.2.2:443;", "proxy_ssl_name example.org;",
                         "proxy_ssl_server_name on;", "proxy_ssl_verify on;"):
                self.assertIn(line, conf)
            conf = conf.replace(f"/etc/ssl/certs/openmediavault-{ref}.crt", str(crt))
            conf = conf.replace(f"/etc/ssl/private/openmediavault-{ref}.key", str(key))
            conf = conf.replace("/etc/ssl/certs/ca-certificates.crt", str(crt))
            # nginx -t 也会尝试绑定端口，在确认原始监听行后改用非特权端口。
            conf = conf.replace("listen 80;", "listen 18080;").replace("listen 443 ssl;", "listen 18443 ssl;")
            main = root / "nginx.conf"
            main.write_text(f"""pid nginx.pid;
error_log stderr;
events {{}}
http {{
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
    server {{
        listen 18080 default_server;
        listen 18443 ssl default_server;
        server_name _;
        ssl_certificate {crt};
        ssl_certificate_key {key};
        return 204;
    }}
    {conf}
}}
""", encoding="utf-8")
            result = subprocess.run([os.getenv("NGINX_BIN", "nginx"), "-e", "stderr", "-p", str(root),
                                     "-c", str(main), "-t"], capture_output=True, encoding="utf-8")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("[warn]", result.stderr)
            self.assertEqual(list(root.glob("verify-*")), [marker])
            self.assertEqual(marker.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
