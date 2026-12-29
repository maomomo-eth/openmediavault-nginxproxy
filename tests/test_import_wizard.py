# SPDX-License-Identifier: GPL-3.0-only
"""合成配置配合本地 nginx -t/-T，系统服务与用户确认均隔离。"""
import contextlib
from copy import deepcopy
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

sys.path.insert(0, "src")
import import_wizard as wizard
from import_wizard import deploy

ADDRESS = str(ipaddress.IPv4Address(0x7F000001))
CONFIG = """server {
    listen 192.0.2.10:8080;
    server_name example.org;
    client_max_body_size 64m;
    location / {
        proxy_pass http://192.0.2.20:9000;
        proxy_set_header Host $host;
        proxy_http_version 1.1;
    }
}
""".replace("192.0.2.10", ADDRESS)
PHP = os.getenv("PHP", "php")
NGINX = os.getenv("NGINX_BIN", "nginx")


class WizardTests(unittest.TestCase):
    def swap(self, obj, name, *args, **kwargs):
        override = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(override.stop)
        return override.start()

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=".work")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "example.conf"
        self.path.write_text(CONFIG, encoding="utf-8")
        self.path.chmod(0o644)
        self.main = self.root / "nginx"
        self.main.write_text(f"""pid {self.root}/pid;
error_log stderr;
events {{}}
http {{
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
    include {self.root}/*.conf;
}}
""", encoding="utf-8")
        self.swap(deploy, "STATE", self.root / "state")
        self.swap(deploy, "LIVE", self.root / "openmediavault-nginxproxy.conf")
        self.swap(deploy, "ROOT_UID", os.getuid())
        self.swap(wizard, "ROOT", os.getuid())
        trusted = wizard.trusted
        self.swap(wizard, "trusted", lambda p, private=False:
                  trusted(p, private) if p.is_relative_to(self.root) else None)
        self.swap(wizard, "addresses", return_value={ADDRESS})
        self.real_confirm = wizard.confirm
        self.confirm = self.swap(wizard, "confirm")
        self.swap(deploy, "service_running", return_value=True)
        self.reload = self.swap(deploy, "reload_nginx")
        self.command = self.swap(deploy, "command", side_effect=self.nginx)
        self.state = dict(rows=[], admin="unchanged", http=80, https=0)
        self.real_rpc = wizard.omv
        self.rpc = self.swap(wizard, "omv", side_effect=self.omv)
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))

    def nginx(self, command, option):
        self.assertEqual(command, deploy.NGINX)
        self.assertIn(option, ("-t", "-T"))
        result = subprocess.run([NGINX, "-e", "stderr", "-p", str(self.root),
                                 "-c", str(self.main), option], capture_output=True, timeout=10)
        if result.returncode:
            raise deploy.Failure(result.stderr.decode("utf-8"))
        return result.stdout.decode("utf-8")

    def omv(self, op="read", expected=None, site=None, folder=None):
        if op == "read":
            return deepcopy(self.state)
        wizard.unchanged(self.state == expected)
        rows = self.state["rows"]
        if op == "plan":
            return json.loads(subprocess.check_output([PHP, "-n", "tests/plan.php"],
                                                      input=json.dumps(rows).encode("utf-8")))
        if op == "delete":
            rows.remove(site)
            return True
        self.assertEqual(op, "set")
        if "uuid" not in site:
            self.assertFalse(site["enable"])
            site = dict(site, uuid=str(uuid.uuid4()))
            rows.append(site.copy())
        else:
            row = next(s for s in rows if s["uuid"] == site["uuid"])
            row.update(site)
        return site

    def invoke(self, action):
        wizard.run(action, self.path.name, ADDRESS)

    def test_preview_redaction_and_restrictions(self):
        self.invoke("preview")
        self.assertIn("8080", self.output.getvalue())
        for text in (ADDRESS, "example.org", "192.0.2.20", self.path.name, "proxy_pass"):
            self.assertNotIn(text, self.output.getvalue())
        self.command.assert_not_called()
        self.confirm.assert_not_called()
        self.assertFalse(deploy.STATE.exists())
        for name in ("../example.conf", "/example.conf", "a.conf\n", "-a.conf", "a;id.conf",
                     "a..b.conf", "openmediavault-webgui.conf", ".conf", "omv-app.conf"):
            with self.assertRaises(wizard.Refused):
                wizard.source_path(name)
        self.swap(wizard, "ROOT", os.geteuid() + 1)
        with self.assertRaisesRegex(wizard.Refused, "root"):
            self.invoke("disabled")

    def test_unsafe_files(self):
        link = self.root / "link.conf"
        link.symlink_to(self.path)
        with self.assertRaises(wizard.Refused):
            wizard.source(link)
        (self.root / "extra").hardlink_to(self.path)
        with self.assertRaises(wizard.Refused):
            wizard.source(self.path)
        other = self.root / "large"
        other.write_bytes(b"x" * (wizard.LIMIT + 1))
        with self.assertRaises(wizard.Refused):
            wizard.source(other)
        other.write_bytes(b"x")
        other.chmod(0o666)
        with self.assertRaises(wizard.Refused):
            wizard.source(other)
        self.root.chmod(0o777)
        with self.assertRaises(wizard.Changed):
            self.invoke("preview")

    def test_confirm_requires_terminal_and_exact_word(self):
        with patch.object(sys.stdin, "isatty", return_value=False), \
                patch("builtins.input", return_value="SWITCH") as prompt:
            with self.assertRaises(wizard.Refused):
                self.real_confirm("switch")
            prompt.assert_not_called()
        with patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", side_effect=["switch", "DISABLED", "SWITCH"]):
            for _ in range(2):
                with self.assertRaises(wizard.Refused):
                    self.real_confirm("switch")
            self.real_confirm("switch")

    def test_redacts_unrecognized_headers(self):
        marker = uuid.uuid4().hex
        self.path.write_text(CONFIG.replace("proxy_pass", f"proxy_set_header Authorization {marker}; proxy_pass"),
                             encoding="utf-8")
        with self.assertRaises(wizard.Refused):
            self.invoke("switch")
        self.assertNotIn(marker, self.output.getvalue())
        self.assertNotIn("Authorization", self.output.getvalue())
        self.confirm.assert_not_called()

    def test_blocked_file_only_imports_disabled(self):
        data = CONFIG + "server { listen 8082; return 204; }\n"
        self.path.write_text(data, encoding="utf-8")
        with self.assertRaisesRegex(wizard.Refused, "禁止切换"):
            self.invoke("switch")
        self.confirm.assert_not_called()
        self.invoke("disabled")
        self.assertFalse(self.state["rows"][0]["enable"])
        self.assertEqual(self.path.read_text(encoding="utf-8"), data)
        self.command.assert_not_called()
        self.reload.assert_not_called()
        self.assertFalse(wizard.journal().exists())
        with self.assertRaisesRegex(wizard.Refused, "没有可新增"):
            self.invoke("disabled")

    def test_changed_during_confirmation(self):
        self.confirm.side_effect = lambda _: self.path.write_text(CONFIG + "# edit\n", encoding="utf-8")
        with self.assertRaises(wizard.Changed):
            self.invoke("switch")
        self.assertEqual([], self.state["rows"])
        self.assertFalse(wizard.journal().exists())
        self.assertTrue(self.path.read_bytes().endswith(b"# edit\n"))

    def test_external_change_and_missing_include(self):
        self.confirm.side_effect = lambda _: self.main.write_bytes(self.main.read_bytes() + b"# edit\n")
        with self.assertRaises(wizard.Changed):
            self.invoke("switch")
        self.main.write_text(f"pid {self.root}/pid; events {{}}", encoding="utf-8")
        with self.assertRaises(wizard.Changed):
            self.invoke("switch")
        self.assertEqual([], self.state["rows"])

    def test_named_group_overrides_dns_in_nginx_dump(self):
        # 实际 Nginx 先载入命名组，组内地址和模拟 DNS 分别指向不同后端。
        config = CONFIG.replace("http://192.0.2.20:9000", '"http://Origin.example.org"')
        self.path.write_text(config, encoding="utf-8")
        group = self.root / "00-origin.conf"
        dns = Mock(return_value=["192.0.2.21"])
        render = deploy.render
        self.swap(deploy, "render", lambda plan, local: render(plan, local, dns))
        for name in ("origin.example.org", '"ORIGIN.EXAMPLE.ORG"', "'Origin.Example.org'"):
            with self.subTest(name=name):
                group.write_text("upstream # group\n" + name + " { server 192.0.2.20:9000; }\n",
                                 encoding="utf-8")
                with self.assertRaisesRegex(wizard.Refused, "命名上游组"):
                    self.invoke("switch")
                self.assertFalse(wizard.journal().exists())
                self.assertEqual(config, self.path.read_text(encoding="utf-8"))
        self.assertEqual([], self.state["rows"])
        self.assertNotIn("example.org", self.output.getvalue())
        self.confirm.assert_not_called()
        self.reload.assert_not_called()
        dns.assert_not_called()

        # 模拟旧向导留下的事务，证明误切换会改发至 DNS 后端，并且新检查不妨碍回退。
        with patch.object(wizard, "check_upstreams"):
            self.interrupt()
        dns.assert_called_once_with("origin.example.org")
        self.assertIn(b"proxy_pass http://192.0.2.21:80;", deploy.LIVE.read_bytes())
        wizard.run("recover")
        self.assertFalse(deploy.LIVE.exists())
        self.assertEqual(config, self.path.read_text(encoding="utf-8"))
        self.assertIn("server 192.0.2.20:9000;", self.nginx(deploy.NGINX, "-T"))

    def test_named_group_allows_unrelated_names_and_comments(self):
        (self.root / "00-origin.conf").write_text(
            "# upstream 192.0.2.20 { }\nupstream example.org { server 192.0.2.21:9000; }\n",
            encoding="utf-8")
        self.invoke("switch")
        self.assertIn(b"proxy_pass http://192.0.2.20:9000;", deploy.LIVE.read_bytes())

    def test_switch_and_backups(self):
        with self.assertRaisesRegex(wizard.Refused, "没有待恢复"):
            wizard.run("recover")
        self.invoke("switch")
        self.assertTrue(self.state["rows"][0]["enable"])
        self.assertFalse(self.path.exists())
        self.assertFalse(wizard.journal().exists())
        folder, = (deploy.STATE / "imports").iterdir()
        self.assertEqual(0o700, folder.stat().st_mode & 0o777)
        self.assertEqual(0o600, (folder / "source").stat().st_mode & 0o777)
        self.assertEqual((folder / "source").read_bytes(), CONFIG.encode("utf-8"))
        self.assertTrue((folder / "completed.json").exists())
        self.assertIn(b"server_name example.org", wizard.valid_live())
        self.reload.assert_called_once()

    def test_invalid_candidate_never_reloads_bad_configuration(self):
        render = deploy.render
        with patch.object(deploy, "render", lambda *args: render(*args) + b"invalid;\n"):
            with self.assertRaisesRegex(wizard.Refused, "已恢复"):
                self.invoke("switch")
        self.assertEqual([], self.state["rows"])
        self.assertEqual(self.path.read_bytes(), CONFIG.encode("utf-8"))
        self.assertFalse(deploy.LIVE.exists())
        self.assertFalse(wizard.journal().exists())
        self.reload.assert_called_once()

    def test_stopped_and_unmanaged(self):
        deploy.service_running.return_value = False
        with self.assertRaisesRegex(wizard.Refused, "正在运行"):
            self.invoke("switch")
        deploy.service_running.return_value = True
        deploy.LIVE.write_bytes(b"# foreign")
        with self.assertRaises(wizard.Changed):
            self.invoke("switch")
        self.assertEqual(deploy.LIVE.read_bytes(), b"# foreign")
        self.confirm.assert_not_called()

    def test_crash_after_moving_source(self):
        inode = self.path.stat().st_ino
        with patch.object(deploy, "switch", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.invoke("switch")
        self.assertFalse(self.path.exists())
        for action in ("apply", "remove"):
            with self.assertRaisesRegex(deploy.Failure, "import"):
                deploy.main(action)
        wizard.run("recover")
        self.assertEqual(self.path.stat().st_ino, inode)
        self.assertEqual([], self.state["rows"])
        self.assertFalse(wizard.journal().exists())

    def test_preserve_prior_rows_and_foreign_conf(self):
        original = wizard.scan(CONFIG, ADDRESS)["sites"][0]
        original.update(port=8087, uuid=str(uuid.uuid4()))
        self.state["rows"].append(original.copy())
        foreign = self.root / "foreign.conf"
        foreign.write_bytes(b"# unchanged\n")
        self.interrupt()
        foreign.write_bytes(b"# edited\n")
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.assertEqual(foreign.read_bytes(), b"# edited\n")
        foreign.write_bytes(b"# unchanged\n")
        wizard.run("recover")
        self.assertEqual(self.state["rows"], [original])

    def test_reload_failure_restores_old(self):
        old = b"# managed\n"
        deploy.STATE.mkdir(mode=0o700)
        deploy.replace(deploy.LIVE, old)
        deploy.replace(deploy.STATE / "active.sha256", deploy.digest(old))
        self.reload.side_effect = [deploy.Failure("reload"), None, None]
        with self.assertRaisesRegex(wizard.Refused, "已恢复"):
            self.invoke("switch")
        self.assertEqual([], self.state["rows"])
        self.assertEqual(CONFIG.encode("utf-8"), self.path.read_bytes())
        self.assertEqual(wizard.valid_live(), old)
        self.assertFalse(wizard.journal().exists())

    def test_no_rollback_reload_after_external_edit(self):
        original = self.main.read_bytes()
        def fail():
            self.main.write_bytes(original + b"# changed during reload\n")
            raise deploy.Failure("reload")
        self.reload.side_effect = fail
        with self.assertRaisesRegex(wizard.Refused, "保留现场"):
            self.invoke("switch")
        self.reload.assert_called_once()
        self.assertTrue(wizard.journal().exists())
        self.assertEqual(self.path.read_bytes(), CONFIG.encode("utf-8"))
        self.main.write_bytes(original)
        self.reload.side_effect = None
        wizard.run("recover")
        self.assertFalse(wizard.journal().exists())

    def test_partial_activation_failure(self):
        self.path.write_text(CONFIG + CONFIG.replace(":8080;", ":8081;"), encoding="utf-8")

        def fail(op="read", expected=None, site=None, folder=None):
            if op == "set" and site["enable"] and site["port"] == 8081:
                raise wizard.Refused("拒绝第二项")
            return self.omv(op, expected, site, folder)

        self.rpc.side_effect = fail
        with self.assertRaisesRegex(wizard.Refused, "已恢复"):
            self.invoke("switch")
        self.assertEqual([], self.state["rows"])
        self.assertTrue(self.path.exists())
        self.reload.assert_not_called()

    def interrupt(self):
        finish = wizard.finish
        with patch.object(wizard, "finish", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.invoke("switch")
        self.assertIs(wizard.finish, finish)
        self.assertTrue(wizard.journal().exists())
        self.assertFalse(self.path.exists())
        with self.assertRaisesRegex(wizard.Refused, "未完成"):
            self.invoke("disabled")

    def test_interrupted_and_retry(self):
        self.interrupt()
        wizard.run("recover")
        self.assertEqual([], self.state["rows"])
        self.assertFalse(wizard.journal().exists())
        self.assertFalse(deploy.LIVE.exists())
        self.assertEqual(self.path.read_bytes(), CONFIG.encode("utf-8"))

    def test_recover_binds_confirmation_to_pending_transaction(self):
        self.interrupt()
        pending = wizard.journal().read_bytes()
        def replace_transaction(_):
            tx = json.loads(pending.decode("utf-8"))
            tx["id"] = uuid.uuid4().hex
            deploy.replace(wizard.journal(), json.dumps(tx).encode("utf-8"))
        self.confirm.side_effect = replace_transaction
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.assertNotEqual(wizard.journal().read_bytes(), pending)
        self.assertTrue(deploy.LIVE.exists())
        self.reload.assert_called_once()

    def test_recover_checks_digest_after_syntax_test(self):
        self.interrupt()
        def change_after_check(command, option):
            out = self.nginx(command, option)
            if option == "-t":
                self.main.write_bytes(self.main.read_bytes() + b"# edit after syntax test\n")
            return out
        self.command.side_effect = change_after_check
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.reload.assert_called_once()
        self.assertTrue(wizard.journal().exists())

    def test_recovery_preserves_external_content(self):
        self.interrupt()
        self.path.write_bytes(b"# replacement")
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.assertEqual(self.path.read_bytes(), b"# replacement")
        self.assertTrue(wizard.journal().exists())
        self.assertTrue(deploy.LIVE.exists())

    def test_recovery_rejects_changed_backup_and_rows(self):
        self.interrupt()
        self.state["rows"][0]["port"] += 1
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.state["rows"][0]["port"] -= 1
        folder, = (deploy.STATE / "imports").iterdir()
        (folder / "source").write_bytes(b"# changed")
        with self.assertRaises(wizard.Changed):
            wizard.run("recover")
        self.assertTrue(wizard.journal().exists())
        self.assertEqual(len(self.state["rows"]), 1)

    def test_dirty_and_payload(self):
        with patch.object(subprocess, "run") as run:
            run.return_value.returncode = 4
            with self.assertRaisesRegex(wizard.Changed, "待应用"):
                self.real_rpc("set", {}, {"domain": "example.org"}, self.root)
            self.assertNotIn("example.org", str(run.call_args.args))
            self.assertIn(b"example.org", run.call_args.kwargs["input"])

    def test_isolated_cli(self):
        result = subprocess.run([sys.executable, "-I", "-B", "src/import_wizard.py", "--help"],
                                capture_output=True, check=True)
        self.assertIn("仅预览", result.stdout.decode("utf-8"))

    @unittest.skipUnless(Path(".work/api/usr/share/php/openmediavault/autoloader.inc").is_file()
                         and Path(".work/tools/usr/lib/php/20240924/sysvsem.so").is_file(),
                         "未提供可选的本地 OMV 框架及隔离 PHP 扩展")
    def test_native_rpc(self):
        api = Path(".work/api/usr/share").resolve()
        tools = Path(".work/tools/usr").resolve()
        models = self.root / "datamodels"
        models.mkdir()
        for model in ("rpc.common", "conf.webadmin", "conf.system.certificate.ssl"):
            shutil.copyfile(api / "openmediavault/datamodels" / (model + ".json"), models / (model + ".json"))
        shutil.copy("src/conf.service.nginxproxy.site.json", models)
        rpc = self.root / "engined/rpc"
        rpc.mkdir(parents=True)
        source = Path("src/rpc/nginxproxy.inc").read_text(encoding="utf-8")
        (rpc / "nginxproxy.inc").write_text(
            source.replace("/var/lib/openmediavault-nginxproxy/import.pending", str(wizard.journal())),
            encoding="utf-8")
        (self.root / "nginxproxy").mkdir()
        shutil.copy("src/Policy.php", self.root / "nginxproxy")
        xml = self.root / "test.xml"
        xml.write_text("""<config><services><other>keep</other><writecache><services/></writecache></services>
<webadmin><port>80</port><enablessl>0</enablessl><sslport>443</sslport>
<forcesslonly>0</forcesslonly><sslcertificateref/><timeout>5</timeout></webadmin></config>""",
                       encoding="utf-8")
        dirty = self.root / "global.json"
        dirty.write_bytes(b'["nginxproxy"]')
        args = [str(tools / "bin/php8.4"), "-n", "-d", f"open_basedir={Path.cwd()}",
                "-d", f"include_path={api}/php", "-d", "disable_functions=exec,posix_access",
                "-d", "error_reporting=8191", "-d", f"extension_dir={tools}/lib/php/20240924"]
        for ext in ("posix", "dom", "mbstring", "sysvsem", "ctype", "gettext", "simplexml", "xml", "iconv"):
            args.extend(["-d", "extension=" + ext])
        self.swap(wizard, "PHP", args + ["-r"])
        setup = r"""
function posix_access($name, $mode) { return false; }
function exec($cmd, &$output, &$status) {
    if (!str_contains($cmd, 'uuid')) exit(9);
    $status = 0;
    $output = ['%s'];
    return $output[0];
}
require_once 'openmediavault/autoloader.inc';
\OMV\Environment::set('OMV_CONFIGOBJECT_NEW_UUID', '%s');
\OMV\Environment::set('OMV_CONFIG_FILE', '%s');
\OMV\Environment::set('OMV_DATAMODELS_DIR', '%s');
\OMV\Environment::set('OMV_ENGINED_DIRTY_MODULES_FILE', '%s');
""" % (uuid.uuid4(), uuid.uuid4(), xml, models, dirty)
        self.swap(wizard, "BRIDGE", setup + wizard.BRIDGE.replace("/usr/share/openmediavault/", str(self.root) + "/"))
        self.rpc.side_effect = self.real_rpc
        with self.assertRaisesRegex(wizard.Changed, "待应用"):
            self.invoke("switch")
        dirty.write_bytes(b"[]")
        self.interrupt()
        self.assertEqual(len(wizard.omv()["rows"]), 1)
        self.assertTrue(wizard.omv()["rows"][0]["enable"])
        wizard.run("recover")
        self.assertEqual([], wizard.omv()["rows"])
        self.assertIn(b"<other>keep</other>", xml.read_bytes())
        self.assertEqual(b"[]", dirty.read_bytes())
        self.assertFalse(list(self.root.glob("test.xml.*")))

        # 已保存并写出 PHP 回执，Python 尚未记录 UUID 就异常退出。
        save = wizard.save
        def crash_on_receipt(tx):
            if tx["created"]:
                raise SystemExit
            save(tx)
        with patch.object(wizard, "save", crash_on_receipt):
            with self.assertRaises(SystemExit):
                self.invoke("disabled")
        self.assertFalse(wizard.omv()["rows"][0]["enable"])
        self.assertEqual([], json.loads(wizard.journal().read_text(encoding="utf-8"))["created"])
        wizard.run("recover")
        self.assertEqual([], wizard.omv()["rows"])
        self.assertEqual(b"[]", dirty.read_bytes())


if __name__ == "__main__":
    unittest.main()
