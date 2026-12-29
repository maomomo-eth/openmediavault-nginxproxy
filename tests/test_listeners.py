# SPDX-License-Identifier: GPL-3.0-only
"""独立检查 nginx -T 快照解析与管理端口共享，不启动服务。"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import listeners

NGINX = os.getenv("NGINX_BIN", "nginx")
WEBGUI = "/etc/nginx/sites-enabled/openmediavault-webgui"
LIVE = "/etc/nginx/conf.d/openmediavault-nginxproxy.conf"


def section(path, content):
    return f"# configuration file {path}:\n{content}\n"


def site(endpoint="80", name="example.org"):
    return f"server {{ listen {endpoint}; server_name {name}; }}\n"


def webgui(endpoint="80 default_server", name="openmediavault-webgui"):
    return section(WEBGUI, site(endpoint, name))


class Listeners(unittest.TestCase):
    def setUp(self):
        # 其他测试会重定向 deploy.LIVE，避免用例顺序影响文件归属。
        mock = patch.dict(sys.modules, deploy=SimpleNamespace(LIVE=Path(LIVE)))
        mock.start()
        self.addCleanup(mock.stop)

    def test_directives(self):
        dump = r"""
            # server { listen 9000; }
            server {
                set $v name#part; listen "8443" ssl; # listen 80;
                set $v 'x; # } listen 123;'; listen '9001';
                set $v x\;y; listen [2001:db8::1]:9002-9004;
                set $v "x\"#"; listen *:9005;
                return 200 ${v}#test; listen 9006;
            }
            upstream backend { server 192.0.2.1:9007; }
            map $host $v { listen 9008; default 0; }
            stream { server { listen 9010-9012; } }
            server { listen unix:/run/nginx.sock; }
        """
        self.assertEqual(listeners.external_ports(dump, None),
                         {8443, 9001, 9002, 9003, 9004, 9005, 9006, 9010, 9011, 9012})

    def test_implicit(self):
        for content in ("location / { return 204; }", "listen 192.0.2.1;",
                        "listen [2001:db8::1];", "listen example.org;"):
            with self.subTest(content=content):
                self.assertEqual(listeners.external_ports("server {" + content + "}", None), {80})

    def test_bad_listeners(self):
        for value in ("65536", "0", "6000-5999", "1-65536", "*:bad", "192.0.2.1:"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                listeners.external_ports(site(value), None)

    def test_managed_boundary(self):
        old = site("192.0.2.1:8080")
        managed = section(LIVE, old)
        other = section("/etc/nginx/conf.d/other.conf", site("8081"))
        self.assertEqual(listeners.external_ports(managed + other, old.encode()), {8081})
        self.assertEqual(listeners.external_ports(other + managed, old.encode()), {8081})
        for dump in (other, managed + managed, managed + "\n", managed[:-1],
                     section(LIVE, old + site("8081")), section(LIVE + ".bak", old)):
            with self.subTest(dump=dump), self.assertRaises(ValueError):
                listeners.external_ports(dump, old.encode())
        with self.assertRaises(ValueError):
            listeners.external_ports(managed, None)
        sys.modules["deploy"].LIVE = Path("/etc/nginx/conf.d/other.conf")
        self.assertEqual(listeners.external_ports(other, site("8081").encode()), set())

    def test_nested_includes(self):
        root = section("/etc/nginx/nginx.conf", "http { include sites-enabled/*; }")
        admin = section(WEBGUI, """server {
            listen 80 default_server;
            listen [::]:80 default_server ipv6only=on;
            listen 443 ssl default_server;
            listen [::]:443 ssl default_server;
            server_name openmediavault-webgui;
            include /etc/nginx/openmediavault-webgui.d/*.conf;
        }""")
        snippet = section("/etc/nginx/openmediavault-webgui.d/a.conf", "include snippets/alias;")
        alias = "/etc/nginx/snippets/alias"
        dump = root + admin + snippet + section(alias, 'server_name "a.example.org";')
        candidate = site() + site("443 ssl") + site("443 ssl", "b.example.org") + site("192.0.2.1:8080")
        listeners.validate(dump, None, candidate.encode(), {80, 443, 8080})
        for content in ("server_name EXAMPLE.ORG;", "listen 192.0.2.1:8080;",
                        "include snippets/alias;", "include snippets/missing;"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                listeners.validate(root + admin + snippet + section(alias, content), None,
                                   candidate.encode(), {80, 443, 8080})

    def test_inclusion_context(self):
        managed = section(LIVE, site())

        def dump(includes):
            return section("/etc/nginx/nginx.conf", "http {" + includes + "}") + managed + webgui()

        valid = "include conf.d/*.conf; include sites-enabled/*;"
        listeners.validate(dump(valid), site().encode(), site().encode(), {80})
        for includes in (valid + "include " + LIVE + ";", "include conf.d/*.conf;",
                         "include sites-enabled/*;", "server { " + valid + " }"):
            with self.subTest(includes=includes), self.assertRaises(ValueError):
                listeners.validate(dump(includes), site().encode(), site().encode(), {80})

    def test_reused_include(self):
        alias = "/etc/nginx/snippets/listener"
        dump = section("/etc/nginx/nginx.conf", f"""
            http {{
                server {{ include {alias}; server_name a.example.org; }}
                server {{ include {alias}; server_name example.org; }}
                include sites-enabled/*;
            }}""") + section(alias, "listen 80;") + webgui()
        self.assertEqual(listeners.external_ports(dump, None), {80})
        with self.assertRaises(ValueError):
            listeners.validate(dump, None, site().encode(), {80})

    def test_exclusive(self):
        candidate = site("192.0.2.1:8080").encode()
        listeners.validate(webgui(), None, candidate, {8080})
        for endpoint in ("8080", "192.0.2.2:8080", "[::]:8080", "*:8079-8081"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                listeners.validate(site(endpoint), None, candidate, {8080})
        with self.assertRaises(ValueError):
            listeners.validate(webgui(), None, site("192.0.2.1:80").encode(), {80})

    def test_shared_requires_webgui(self):
        for endpoint in ("80 default_server", "*:80 default_server", "0.0.0.0:80 default_server"):
            listeners.validate(webgui(endpoint), None, site().encode(), {80})
        listeners.validate(webgui("443 default_server ssl"), None, site("443 ssl").encode(), {443})
        for dump in ("", webgui("80"), webgui("80 ssl default_server"), webgui("81 default_server"),
                     webgui("[::]:80 default_server"), webgui("192.0.2.1:80 default_server"),
                     webgui("80 default_server proxy_protocol"), webgui("80-81 default_server"),
                     webgui().replace(WEBGUI, WEBGUI + ".bak"),
                     section(WEBGUI, "stream {" + site("80 default_server") + "}"),
                     section(WEBGUI, "server { server_name openmediavault-webgui; }")):
            with self.subTest(dump=dump), self.assertRaises(ValueError):
                listeners.validate(dump, None, site().encode(), {80})
        with self.assertRaises(ValueError):
            listeners.validate(webgui("443 default_server"), None, site("443 ssl").encode(), {443})

    def test_omv_deferred(self):
        candidate = site("10443 ssl").encode()
        for endpoint in ("*:10443 default_server ssl deferred", "10443 ssl deferred default_server"):
            listeners.validate(webgui(endpoint), None, candidate, {10443})
        for dump in (webgui("80 default_server deferred"),
                     webgui("80 default_server") + section("/another.conf", site("80 deferred", "a.example.org"))):
            with self.assertRaises(ValueError):
                listeners.validate(dump, None, site().encode(), {80})
        with self.assertRaises(ValueError):
            listeners.validate(webgui("*:10443 default_server ssl deferred proxy_protocol"),
                               None, candidate, {10443})

    def test_other_sites(self):
        def dump(endpoint, name="a.example.org"):
            return webgui() + section("/etc/nginx/sites-enabled/other", site(endpoint, name))
        listeners.validate(dump("80"), None, site().encode(), {80})
        listeners.validate(dump("81", "example.org"), None, site().encode(), {80})
        for endpoint in ("80 default_server", "80 proxy_protocol", "80 ssl", "192.0.2.1:80",
                         "[2001:db8::1]:80", "[::]:80 ipv6only=off", "example.org:80", "*:80-81"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                listeners.validate(dump(endpoint), None, site().encode(), {80})

    def test_host_overlap(self):
        candidate = site("80", "a.example.org").encode()
        for name in ("a.example.org", '"A.Example.Org."', "example.org a.example.org",
                     "*.example.org", ".example.org", "a.*", "~^a", "$hostname"):
            with self.subTest(name=name), self.assertRaises(ValueError) as caught:
                listeners.validate(webgui(name=name), None, candidate, {80})
            self.assertNotIn(name, str(caught.exception))
        for name in ("*.b.example.org", ".b.example.org", "b.*", "b.example.org"):
            listeners.validate(webgui(name=name), None, candidate, {80})

    def test_candidate(self):
        for invalid in (site("80 default_server"), site("80 ssl"), site("*:80"), site("80", "_"),
                        site("80", "*.example.org"), site() + site("80", "EXAMPLE.ORG"),
                        site() + site("192.0.2.1:80"), "server { server_name example.org; }"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                listeners.validate(webgui(), None, invalid.encode(), {80})
        for invalid in (site("*:80"), site("0.0.0.0:80"), site("[::]:80"), "server {}"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                listeners.validate("", None, invalid.encode(), {80})

    @unittest.skipUnless(shutil.which(NGINX), "需要本地 Nginx")
    def test_nginx_dump(self):
        # 只执行 -T，验证真实文件边界、相对路径、通配符和嵌套配置。
        with tempfile.TemporaryDirectory(dir=".work") as tmp:
            root = Path(tmp).resolve()
            main = root / "nginx.conf"
            admin = root / "openmediavault-webgui"
            live = root / "proxy.conf"
            main.write_text("""pid nginx.pid;
                error_log stderr;
                events {}
                http {
                    access_log off;
                    client_body_temp_path body;
                    proxy_temp_path proxy;
                    fastcgi_temp_path fastcgi;
                    scgi_temp_path scgi;
                    uwsgi_temp_path uwsgi;
                    include proxy.conf;
                    include openmediavault-webgui;
                }""", encoding="utf-8")
            admin.write_text("""server {
                listen 8080 default_server;
                listen [::]:8080 default_server;
                set $v test#fragment; include *.inc;
                location / { return 204; }
            }""", encoding="utf-8")
            (root / "names.inc").write_text("server_name a.example.org;", encoding="utf-8")
            live.write_bytes(site("8080").encode())
            sys.modules["deploy"].LIVE = live
            proc = subprocess.run([NGINX, "-e", "stderr", "-p", str(root), "-c", str(main), "-T"],
                                  capture_output=True, check=True)
            dump = proc.stdout.decode("utf-8")
            with patch.object(listeners, "WEBGUI", str(admin)):
                listeners.validate(dump, live.read_bytes(), live.read_bytes(), {8080})
                with self.assertRaises(ValueError):
                    listeners.validate(dump, live.read_bytes(), site("8080", "a.example.org").encode(), {8080})


if __name__ == "__main__":
    unittest.main(verbosity=2)
