# SPDX-License-Identifier: GPL-3.0-only
"""在临时目录中模拟事务中断并验证隔离 Nginx 的重载、回滚和崩溃重启。"""
from contextlib import contextmanager, redirect_stderr
import io
import ipaddress
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import uuid

sys.path.insert(0, "src")
import deploy


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=".work")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.live = self.root / "proxy.conf"
        self.active = self.state / "active.sha256"
        self.pending = self.state / "pending.sha256"
        self.backup = self.state / "previous"
        self.pid = self.root / "pid"
        self.enterContext(patch.multiple(deploy, STATE=self.state, LIVE=self.live,
                                         ROOT_UID=os.getuid(), PID_FILE=self.pid))

    def run_check(self, _, option):
        data = deploy.read(self.live)
        if data == b"# invalid" and option == "-t":
            raise deploy.Failure("syntax")
        if data is not None:
            return f"# configuration file {self.live}:\n{data.decode('utf-8')}\n"
        return ""


class Recovery(Fixture):
    def interrupted(self, candidate):
        self.active.write_bytes(deploy.digest(b"# A"))
        self.backup.write_bytes(b"# A")
        self.pending.write_bytes(deploy.digest(candidate) or b"absent")
        if candidate is not None:
            self.live.write_bytes(candidate)

    def test_interrupted_then_invalid_keeps_confirmed_version(self):
        self.interrupted(b"# B")
        observed = []
        with self.assertRaisesRegex(deploy.Failure, "restored"):
            deploy.switch(b"# invalid", set(), self.run_check, lambda: observed.append(deploy.read(self.live)))
        self.assertEqual(observed, [b"# A"])
        self.assertEqual(self.live.read_bytes(), b"# A")
        self.assertEqual(self.active.read_bytes(), deploy.digest(b"# A"))
        self.assertEqual(self.backup.read_bytes(), b"# A")
        self.assertFalse(self.pending.exists())

    def test_process_killed_before_commit(self):
        with deploy.locked():
            deploy.switch(b"# A", set(), self.run_check, Mock())
        pid = os.fork()
        if not pid:
            try:
                with deploy.locked():
                    deploy.switch(b"# B", set(), self.run_check,
                                  lambda: os.kill(os.getpid(), signal.SIGKILL))
            finally:
                os._exit(2)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), -signal.SIGKILL)
        self.assertEqual(self.live.read_bytes(), b"# B")
        self.assertEqual(self.pending.read_bytes(), deploy.digest(b"# B"))
        self.assertEqual(self.active.read_bytes(), deploy.digest(b"# A"))
        with deploy.locked(), self.assertRaisesRegex(deploy.Failure, "restored"):
            deploy.switch(b"# invalid", set(), self.run_check, Mock())
        self.assertEqual(self.live.read_bytes(), b"# A")
        self.assertFalse(self.pending.exists())

    def test_recognized_and_foreign_staging_files(self):
        self.interrupted(b"# B")
        known, unknown = [self.root / (".nginxproxy-" + secrets.token_hex(16) + ".tmp")
                          for _ in range(2)]
        known.write_bytes(b"# A")
        unknown.write_bytes(b"# foreign")
        output = io.StringIO()
        with redirect_stderr(output), deploy.locked():
            self.assertFalse(known.exists())
            self.assertEqual(unknown.read_bytes(), b"# foreign")
        self.assertIn("unrecognized", output.getvalue())

    def test_failed_recovery_can_retry(self):
        self.interrupted(b"# B")
        with self.assertRaisesRegex(deploy.Failure, "reload"):
            deploy.recover(self.run_check, Mock(side_effect=deploy.Failure("reload")))
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.live.read_bytes(), b"# A")
        reload = Mock()
        deploy.recover(self.run_check, reload)
        reload.assert_called_once()
        self.assertFalse(self.pending.exists())

    def test_bad_backup_is_never_installed(self):
        self.interrupted(b"# B")
        self.backup.write_bytes(b"# unexpected")
        with self.assertRaisesRegex(deploy.Failure, "backup"):
            deploy.switch(None, set(), self.run_check, Mock())
        self.assertEqual(self.live.read_bytes(), b"# B")
        self.assertTrue(self.pending.exists())

    def test_removal_must_confirm_reload_even_after_unlink(self):
        self.interrupted(None)
        with self.assertRaises(deploy.Failure):
            deploy.switch(None, set(), self.run_check, Mock(side_effect=deploy.Failure("reload")))
        self.assertEqual(self.active.read_bytes(), deploy.digest(b"# A"))
        self.assertEqual(self.pending.read_bytes(), b"absent")
        reload = Mock()
        deploy.switch(None, set(), self.run_check, reload)
        reload.assert_called_once()
        self.assertFalse(self.live.exists() or self.pending.exists() or self.active.exists())
        self.assertEqual(self.backup.read_bytes(), b"# A")

    def test_commit_precedes_journal_cleanup(self):
        self.interrupted(b"# B")
        self.active.write_bytes(deploy.digest(b"# B"))
        reload = Mock()
        deploy.recover(self.run_check, reload)
        reload.assert_called_once()
        self.assertEqual(self.live.read_bytes(), b"# B")
        self.assertFalse(self.pending.exists())

    def test_external_writes_survive_checks_and_reload(self):
        for phase in ("before", "-t", "-T", "reload", "failure", "rollback"):
            with self.subTest(phase=phase):
                self.live.write_bytes(b"# A")
                self.active.write_bytes(deploy.digest(b"# A"))
                self.pending.unlink(missing_ok=True)

                def run(binary, option):
                    dump = self.run_check(binary, option)
                    stage = "before" if self.live.read_bytes() == b"# A" else option
                    if phase == stage:
                        self.live.write_bytes(b"# foreign")
                    return dump

                def reload():
                    if phase == "rollback" and self.live.read_bytes() == b"# B":
                        raise deploy.Failure("reload")
                    self.live.write_bytes(b"# foreign")
                    if phase == "failure":
                        raise deploy.Failure("reload")

                with self.assertRaises(deploy.Failure):
                    deploy.switch(b"# B", set(), run, reload)
                self.assertEqual(self.live.read_bytes(), b"# foreign")
                self.assertEqual(self.active.read_bytes(), deploy.digest(b"# A"))

    def test_race_at_exchange_and_delete(self):
        rename = deploy.rename
        for target in (b"# B", None):
            self.live.write_bytes(b"# A")

            def concurrent(source, destination, **options):
                if deploy.read(self.live) == b"# A":
                    self.live.write_bytes(b"# foreign")
                rename(source, destination, **options)

            with patch.object(deploy, "rename", concurrent), self.assertRaises(deploy.Failure):
                deploy.install(b"# A", target)
            self.assertEqual(self.live.read_bytes(), b"# foreign")

    def test_directory_sync_and_trusted_migration(self):
        self.state.chmod(0o755)
        with patch.object(deploy, "sync_dir", wraps=deploy.sync_dir) as sync:
            with deploy.locked():
                deploy.switch(b"# A", set(), self.run_check, Mock())
            self.assertIn(self.state, [call.args[0] for call in sync.call_args_list])
            self.assertIn(self.root, [call.args[0] for call in sync.call_args_list])
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.state.chmod(0o775)
        with self.assertRaises(deploy.Failure):
            deploy.prepare_directories()
        self.state.chmod(0o700)
        self.backup.symlink_to(self.live)
        with self.assertRaises(deploy.Failure):
            deploy.prepare_directories()

    def test_unfinished_import_blocks_entry_only(self):
        journal = self.state / "import.pending"
        journal.touch()
        with patch.object(deploy.os, "umask"):
            for action in ("apply", "remove"):
                with self.assertRaisesRegex(deploy.Failure, "import"):
                    deploy.main(action)
        with deploy.locked():
            deploy.switch(b"# A", set(), self.run_check, Mock())
        self.assertTrue(journal.exists())

    def test_stopped_and_unmanaged_service(self):
        self.pid.write_bytes(b"123")
        for state in ("inactive", "failed"):
            with patch.object(deploy, "command", return_value=f"ActiveState={state}\nMainPID=0\n") as command, \
                    patch.object(deploy, "live_nginx", return_value=False) as live:
                deploy.switch(b"# A", set(), self.run_check, deploy.reload_nginx)
                deploy.switch(None, set(), self.run_check, deploy.reload_on_remove)
                self.assertTrue(all(c.args[1] == "show" for c in command.call_args_list))
                self.pid.unlink(missing_ok=True)
                live.return_value = True
                with self.assertRaisesRegex(deploy.Failure, "outside"):
                    deploy.reload_nginx()

    def test_worker_replacement_must_stabilize(self):
        with patch.object(deploy, "service_running", return_value=True), \
                patch.object(deploy, "master_identity", return_value=1), \
                patch.object(deploy, "workers", side_effect=[set(), {1}, {1}, {2}, set(), {3}, {3}]), \
                patch.object(deploy.time, "sleep"), patch.object(deploy, "command") as command, \
                patch.object(deploy, "probe_matches", return_value=True) as probe:
            deploy.reload_nginx()
        command.assert_called_once()
        self.assertEqual(probe.call_count, 3)

    def test_legacy_socket_cleanup(self):
        path = self.state / "verify.sock"
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(path))
            sock.listen()
            self.assertFalse(deploy.legacy_probe(cleanup=True))
            self.assertTrue(path.is_socket())
        deploy.legacy_probe(cleanup=True)
        self.assertFalse(path.exists())
        path.symlink_to(self.live)
        with self.assertRaises(deploy.Failure):
            deploy.legacy_probe(cleanup=True)

    def test_purge_known_files_only(self):
        script = Path("debian/postrm").read_text(encoding="utf-8")
        code = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        code = code.replace("info.st_uid != 0", "info.st_uid != os.getuid()")
        for path in (self.backup, self.active, self.pending, self.state / ("verify-" + secrets.token_hex(16)),
                     self.state / (".nginxproxy-" + secrets.token_hex(16) + ".tmp")):
            path.touch()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(self.state / "verify.sock"))
        (self.state / "imports").mkdir()
        (self.state / "unknown").touch()
        output = io.StringIO()
        context = {}
        with patch.object(sys, "argv", ["-", str(self.state)]), redirect_stderr(output):
            exec(code, context)
        os.close(context["lock"])
        self.assertIn("retained", output.getvalue())
        self.assertEqual({p.name for p in self.state.iterdir()}, {"imports", "unknown"})


class NginxRecovery(Fixture):
    def setUp(self):
        super().setUp()
        address = str(ipaddress.IPv4Address(0x7F000001))
        with socket.socket() as sock:
            sock.bind((address, 0))
            self.port = sock.getsockname()[1]
        site = dict(address=address, domain="example.org", port=self.port, uuid=str(uuid.uuid4()),
                    sslcertificateref="", sources="", denysources="", redirect=False, upload=0,
                    timeout=60, websocket=False, origin=dict(host="192.0.2.1", port=9000, tls=False))
        plan = dict(sites=[site], reserved=[], listeners=[dict(address=address, port=self.port,
                                                               tls=False, shared=False)])
        self.candidate = deploy.render(plan, {address})
        self.conf = self.root / "main"
        self.conf.write_text(f"""pid {self.pid};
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
        self.args = [os.getenv("NGINX_BIN", "nginx"), "-e", "stderr", "-p", str(self.root),
                     "-c", str(self.conf)]

    def run_nginx(self, _, option):
        result = subprocess.run(self.args + [option], capture_output=True, encoding="utf-8", timeout=5)
        if result.returncode:
            raise deploy.Failure(result.stderr)
        return result.stdout

    @contextmanager
    def running(self, single=False):
        settings = "daemon off;" + (" master_process off;" if single else "")
        process = subprocess.Popen(self.args + ["-g", settings], stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if process.poll() is not None:
                    self.fail("isolated Nginx exited during startup")
                if deploy.read(self.pid) == f"{process.pid}\n".encode("ascii") and (single or deploy.workers()):
                    break
                time.sleep(0.03)
            else:
                self.fail("isolated Nginx startup timed out")
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)

    def test_sigkill_then_restart_same_config(self):
        self.assertNotIn(b"verify.sock", self.candidate)
        self.live.write_bytes(self.candidate)
        expected = deploy.marker(self.candidate)
        self.assertIsNotNone(expected)
        with self.running(single=True) as process:
            self.assertTrue(deploy.probe_matches(expected))
            process.kill()
            process.wait(timeout=5)
        # 不调用部署脚本做清理，直接使用持久化配置重新启动。
        with self.running():
            self.assertTrue(deploy.probe_matches(expected))
            self.assertFalse((self.state / "verify.sock").exists())

    def test_main_finishes_interrupted_deletion_before_model_read(self):
        for action, fail_model in (("apply", False), ("apply", True), ("remove", False)):
            with self.subTest(action=action, fail_model=fail_model):
                self.live.write_bytes(self.candidate)
                self.active.write_bytes(deploy.digest(self.candidate))
                self.backup.write_bytes(self.candidate)
                events = []
                with self.running() as process:
                    # 模拟文件已删、尚未重载就中断。不能再把 previous 写回去。
                    self.pending.write_bytes(b"absent")
                    self.live.unlink()

                    def run(args, **kwargs):
                        self.assertFalse(self.live.exists())
                        binary, option = args[:2]
                        if binary == deploy.NGINX:
                            events.append(option)
                            self.run_nginx(binary, option)
                        elif binary == "/usr/bin/systemctl":
                            if option == "show":
                                status = f"ActiveState=active\nMainPID={process.pid}\n"
                                return subprocess.CompletedProcess(args, 0, status.encode("ascii"))
                            self.assertEqual(option, "reload")
                            events.append(option)
                            process.send_signal(signal.SIGHUP)
                        elif binary == "/usr/bin/php8.4":
                            events.append("model")
                            self.assertFalse(self.active.exists() or self.pending.exists())
                            self.assertTrue(deploy.probe_matches(None))
                            return subprocess.CompletedProcess(args, int(fail_model), b'{"sites":[],"listeners":[]}')
                        else:
                            self.assertEqual(binary, "/usr/sbin/ip")
                            return subprocess.CompletedProcess(args, 0, b"[]")
                        return subprocess.CompletedProcess(args, 0, b"")

                    with patch.object(deploy, "subprocess", Mock(run=run)), patch.object(deploy.os, "umask"):
                        if fail_model:
                            with self.assertRaisesRegex(deploy.Failure, "php8.4"):
                                deploy.main(action)
                        else:
                            deploy.main(action)
                    self.assertEqual(events, ["-t", "reload"] + (["model"] if action == "apply" else []))
                    self.assertTrue(deploy.probe_matches(None))
                    self.assertFalse(self.live.exists() or self.active.exists() or self.pending.exists())
                    self.assertEqual(self.backup.read_bytes(), self.candidate)

    def test_legacy_upgrade_and_rollback_with_real_hup(self):
        old_id = secrets.token_hex(16)
        old = f"""server {{
    listen "unix:{self.state}/verify.sock";
    server_name localhost;
    default_type text/plain;
    return 200 "{old_id}";
}}
""".encode("utf-8")
        self.live.write_bytes(old)
        self.active.write_bytes(deploy.digest(old))
        with self.running() as process:
            def systemctl(*args):
                if args[1] == "show":
                    return f"ActiveState=active\nMainPID={process.pid}\n"
                self.assertEqual(args[1], "reload")
                process.send_signal(signal.SIGHUP)

            def failed_after_reload():
                deploy.reload_nginx()
                if self.live.read_bytes() == self.candidate:
                    raise deploy.Failure("interrupted after successful reload")

            with patch.object(deploy, "command", systemctl):
                with self.assertRaisesRegex(deploy.Failure, "restored"):
                    deploy.switch(self.candidate, {self.port}, self.run_nginx, failed_after_reload)
                self.assertTrue(deploy.probe_matches(old_id.encode("ascii")))
                deploy.switch(self.candidate, {self.port}, self.run_nginx, deploy.reload_nginx)
                self.assertTrue(deploy.probe_matches(deploy.marker(self.candidate)))
                self.assertFalse((self.state / "verify.sock").exists())
                deploy.switch(None, set(), self.run_nginx, deploy.reload_on_remove)
                self.assertTrue(deploy.probe_matches(None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
