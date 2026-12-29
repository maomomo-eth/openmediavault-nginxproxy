# SPDX-License-Identifier: GPL-3.0-only
"""隔离检查策略、管理预检，以及缺少新字段的 OMV 数据库。"""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import uuid
from xml.etree import ElementTree


PHP = os.environ.get("PHP", "php")
LEGACY = dict(uuid=str(uuid.uuid4()), enable=True, domain="example.org", port=8080,
              address="192.0.2.1", upstream="http://192.0.2.2:9000", redirect=False,
              redirectport=80, sslcertificateref="", websocket=True,
              upload=8, timeout=60, sources="")
TLS = LEGACY | dict(sslcertificateref=str(uuid.uuid4()), sharedadmin=True, port=443)
ADMIN = dict(port=80, enablessl=True, sslport=443)
LOOPBACK = str(ipaddress.IPv4Address(0x7F000003))


def plan(*sites, reject=False):
    result = subprocess.run([PHP, "-n", "tests/plan.php"], input=json.dumps(sites),
                            capture_output=True, encoding="utf-8", timeout=5)
    if result.returncode != (3 if reject else 0):
        raise AssertionError(result.stderr or result.stdout or "计划校验结果不符")
    if not reject:
        return json.loads(result.stdout)


class PolicyTests(unittest.TestCase):
    def test_fields(self):
        site = LEGACY | dict(publicport=65535, upload=0, buffering=False, requestbuffering=False,
                             denysources="192.0.2.0/24\n2001:0db8::/32,192.0.2.0/24")
        saved = plan(site)["sites"][0]
        self.assertEqual(saved["denysources"], "192.0.2.0/24,2001:db8::/32")
        self.assertEqual(saved["publicport"], 65535)
        self.assertFalse(saved["buffering"] or saved["requestbuffering"])
        for key, value in (("publicport", -1), ("publicport", 65536), ("publicport", True),
                           ("sharedadmin", 1), ("buffering", "false"), ("requestbuffering", None),
                           ("denysources", "192.0.2.1/24"), ("denysources", "::/0;return 200"),
                           ("denysources", "::/0," * 65), ("proxy_pass", ""), ("upload", False)):
            with self.subTest(key=key, value=value):
                plan(site | {key: value}, reject=True)

    def test_tls_names(self):
        for host in ("192.0.2.2", "[2001:db8::2]"):
            site = LEGACY | dict(upstream=f"https://{host}:8443")
            plan(site, reject=True)
            origin = plan(site | dict(upstreamsni="SNI.EXAMPLE.ORG"))["sites"][0]["origin"]
            self.assertEqual(origin, dict(host=host.strip("[]"), port=8443, tls=True, sni="sni.example.org"))
        for invalid in ("*.example.org", "192.0.2.1", "example.org;", "$host", "example.org\n", False):
            plan(site | dict(upstreamsni=invalid), reject=True)
        site = LEGACY | dict(upstream="https://EXAMPLE.ORG")
        self.assertEqual(plan(site)["sites"][0]["origin"]["sni"], "example.org")
        plan(LEGACY | dict(upstreamsni="example.org"), reject=True)

    def test_share_per_port(self):
        for main, redirect, shared in ((443, 80, [True, True]), (8443, 80, [False, True]),
                                       (443, 8081, [True, False]), (8443, 8081, [False, False])):
            listeners = plan(TLS | dict(port=main, redirect=True, redirectport=redirect))["listeners"]
            self.assertEqual([entry["shared"] for entry in listeners], shared)
            self.assertEqual([entry["tls"] for entry in listeners], [True, False])
            self.assertEqual([entry["address"] for entry in listeners], [TLS["address"]] * 2)
        for site in (TLS | dict(sharedadmin=False), TLS | dict(port=80), TLS | dict(address="2001:db8::1"),
                     LEGACY | dict(port=443, sharedadmin=True), TLS | dict(port=8443, redirect=True, redirectport=443),
                     TLS | dict(port=8443, redirect=True, sharedadmin=False)):
            plan(site, reject=True)

    def test_multiple_entries(self):
        other = TLS | dict(uuid=str(uuid.uuid4()), port=9443, denysources="192.0.2.0/24")
        self.assertEqual([s["denysources"] for s in plan(TLS, other)["sites"]], ["", "192.0.2.0/24"])
        plan(TLS | dict(redirect=True), other | dict(redirect=True), reject=True)
        plan(TLS, other | dict(port=443, domain="EXAMPLE.ORG"), reject=True)
        self.assertEqual(len(plan(TLS, other | dict(port=443, domain="a.example.org"))["listeners"]), 1)
        plan(TLS | dict(upstream="http://192.0.2.3"), other | dict(address="192.0.2.3"), reject=True)


# 模拟 OMV 在 nginx.predeploy 时看到的目标数据库、旧配置、NSS 和网卡。
GUARD = r"""
namespace OMV\Engine\Module { class ServiceAbstract {} }
namespace OMV\Engine\Notify { interface IListener {} }
namespace OMV\Config {
    class Database {
        static function getInstance() { return new self; }
        function getAssoc($name) { return $GLOBALS['case'][$name]; }
        function getBackend() { return $this; }
        function get($name) { return ['hostname' => 'omv', 'domainname' => 'example.org']; }
    }
}
namespace NginxProxy {
    function gethostname() { return 'system.example.org'; }
    function net_get_interfaces() {
        return [['unicast' => [['address' => '192.0.2.1'], ['address' => '2001:db8::1']]]];
    }
}
namespace Engined\Module {
    const LIVE = '/etc/nginx/conf.d/openmediavault-nginxproxy.conf';
    function marker($path) {
        assert(dirname($path) === '/var/lib/openmediavault-nginxproxy');
        return $GLOBALS['argv'][1] . '/state/' . basename($path);
    }
    function file_exists($path) {
        return $path === LIVE ? $GLOBALS['case']['live'] !== null : \file_exists(marker($path));
    }
    function is_file($path) { assert($path === LIVE); return file_exists($path); }
    function is_link($path) { return $path !== LIVE && \is_link(marker($path)); }
    function file_get_contents($path) {
        assert($path === LIVE);
        if ($GLOBALS['case']['late']) {
            touch($GLOBALS['argv'][1] . '/state/pending.sha256');
        }
        return "# Generated by openmediavault-nginxproxy\n" . $GLOBALS['case']['live'];
    }
    function proc_open($args, $descriptors, &$pipes) {
        assert(end($args) === 'example.org');
        $pipes[1] = fopen('php://memory', 'r+');
        foreach ($GLOBALS['case']['answers'] as $address) {
            fwrite($pipes[1], "$address STREAM example.org\n");
        }
        rewind($pipes[1]);
        return fopen('php://memory', 'r');
    }
    function proc_close($stream) { fclose($stream); return $GLOBALS['case']['answers'] ? 0 : 2; }
    require $argv[1] . '/engined/module/nginxproxy.inc';
    $case = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
    try {
        (new NginxProxy())->guardAdminPorts(0, '');
        echo 'ok';
    } catch (\RuntimeException $error) {
        echo $error->getMessage();
    }
}
"""


class AdminTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(dir=".work")
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name).resolve()
        (cls.root / "state").mkdir()
        for src, dst in (("Policy.php", "nginxproxy"), ("plan.php", "nginxproxy"),
                         ("module/nginxproxy.inc", "engined/module"), ("rpc/nginxproxy.inc", "engined/rpc")):
            (cls.root / dst).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path("src") / src, cls.root / dst / Path(src).name)

    def guard(self, *rows, live="", answers=(), admin=ADMIN, reject=None, late=False):
        case = {"conf.webadmin": admin, "conf.service.nginxproxy.site": rows,
                "live": live, "answers": answers, "late": late}
        command = [PHP, "-n", "-d", "disable_functions=proc_open", "-d", "zend.assertions=1",
                   "-r", GUARD, str(self.root)]
        result = subprocess.run(command, input=json.dumps(case), capture_output=True, encoding="utf-8", timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        if reject:
            self.assertIn(reject, result.stdout)
        else:
            self.assertEqual(result.stdout, "ok")

    def test_pending_blocks_admin_migration(self):
        # A 仍可被恢复，B 已在磁盘上且不再指向本机。单看 B 无法判断迁移是否安全。
        state = self.root / "state"
        admin = ADMIN | dict(port=9000)
        old = "proxy_pass http://192.0.2.1:9000;"
        new = "proxy_pass http://192.0.2.2:9000;"
        (state / "previous").write_text(old, encoding="utf-8")
        self.guard(LEGACY, live=new, admin=admin)
        for name in ("pending.sha256", "import.pending"):
            marker = state / name
            for kind in ("file", "link", "dangling"):
                with self.subTest(name=name, kind=kind):
                    if kind == "file":
                        marker.touch()
                    else:
                        marker.symlink_to("previous" if kind == "link" else "absent")
                    try:
                        self.guard(LEGACY, live=new, admin=admin, reject="单独恢复")
                        self.guard(live=None, admin=admin, reject=name)
                    finally:
                        marker.unlink()
        try:
            self.guard(LEGACY, live=new, admin=admin, late=True, reject="pending.sha256")
        finally:
            (state / "pending.sha256").unlink(missing_ok=True)
        self.guard(LEGACY, live=old, admin=admin, reject="已部署")
        self.guard(LEGACY, live=new, admin=admin)

    def test_saved_and_live_listeners(self):
        live = 'listen "unix:probe";\n    listen 443 ssl;\n    server_name example.org;'
        self.guard(TLS, live=live)
        self.guard(TLS | dict(sharedadmin=False), reject="已保存")
        for domain in ("OMV.example.org", "system.example.org"):
            self.guard(TLS | dict(domain=domain), reject="已保存")
            self.guard(live=live.replace("example.org", domain), reject="已部署")
        self.guard(TLS | dict(enable=False), live="listen 192.0.2.1:443 default_server ssl;", reject="已部署")
        self.guard(live="listen [2001:db8::1]:80;", reject="已部署")
        self.guard(live=live, admin=ADMIN | dict(sslport=9443), reject="撤销管理端口变更")
        self.guard(live=live, admin=ADMIN | dict(enablessl=False), reject="已部署")
        self.guard(live=live.replace(" ssl;", ";"), reject="已部署")
        self.guard(live="listen 192.0.2.1:8443 default_server ssl;")

    def test_local_targets_and_dns_changes(self):
        admin = ADMIN | dict(port=9000)
        for host in (LOOPBACK, "[::1]", "192.0.2.1", "[2001:0db8::1]"):
            upstream = f"http://{host}:9000"
            self.guard(LEGACY | dict(upstream=upstream), admin=admin, reject="已保存")
            self.guard(LEGACY, live=f"proxy_pass {upstream};", admin=admin, reject="已部署")
        site = LEGACY | dict(upstream="https://example.org")
        self.guard(site, answers=["192.0.2.2", "2001:db8::1"], reject="已保存")
        self.guard(site, answers=["192.0.2.2"], live="proxy_pass https://192.0.2.1:443;", reject="已部署")
        self.guard(site, live="proxy_pass https://[2001:db8::1]:443;", reject="已部署")
        self.guard(live="proxy_pass http://example.org;", answers=[LOOPBACK], reject="已部署")
        self.guard(site, answers=["192.0.2.2"], live="proxy_pass https://[2001:db8::2]:443;")
        self.guard(site, answers=[], live="proxy_pass http://192.0.2.1:9000;")

    def test_upgrade_with_omv(self):
        api = Path(".work/api/usr/share").resolve()
        extensions = Path(".work/tools/usr/lib/php/20240924").resolve()
        if not (api / "php/openmediavault/autoloader.inc").is_file() or not extensions.is_dir():
            self.skipTest("需要本地 OMV 8 公开框架和 PHP 8.4 扩展")
        models = self.root / "datamodels"
        models.mkdir()
        shutil.copy("src/conf.service.nginxproxy.site.json", models)
        for model in ("rpc.common", "conf.webadmin", "conf.system.certificate.ssl"):
            shutil.copy(api / "openmediavault/datamodels" / (model + ".json"), models)
        # 两条旧记录同时与待应用的新管理端口冲突，仍能逐条修改和停用。
        xml = ElementTree.fromstring("""<config><services/><webadmin><port>8080</port></webadmin>
            <system><network><dns><hostname>omv</hostname><domainname>example.org</domainname>
            </dns></network></system></config>""")
        second = LEGACY | dict(uuid=str(uuid.uuid4()), domain="a.example.org")
        for site in (LEGACY, second):
            node = ElementTree.SubElement(xml.find("services"), "nginxproxysite")
            for name, value in site.items():
                ElementTree.SubElement(node, name).text = str(int(value) if isinstance(value, bool) else value)
        (self.root / "db").mkdir()
        ElementTree.ElementTree(xml).write(self.root / "db/config.xml", encoding="utf-8")
        command = [PHP, "-n", "-d", f"open_basedir={self.root}:{api}", "-d", f"include_path={api}/php",
                   "-d", "disable_functions=exec,posix_access,proc_open", "-d", "zend.assertions=1",
                   "-d", "error_reporting=8191", "-d", f"extension_dir={extensions}"]
        for extension in ("posix", "dom", "mbstring", "ctype", "gettext", "simplexml", "xml", "iconv"):
            command.extend(["-d", f"extension={extension}"])
        result = subprocess.run(command + ["-r", RPC, str(self.root), str(uuid.uuid4())],
                                input=json.dumps([LEGACY, second]), capture_output=True, encoding="utf-8", timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertEqual(result.stdout, "ok")


RPC = r"""
namespace NginxProxy {
    function gethostname() { return 'system.example.org'; }
}
namespace Engined\Rpc {
    function journalPath($path) {
        assert($path === '/var/lib/openmediavault-nginxproxy/import.pending');
        assert(isset($GLOBALS['locks'][crc32(\NginxProxy\Policy::MODEL)]));
        return $GLOBALS['dir'] . '/import.pending';
    }
    function file_exists($path) { return \file_exists(journalPath($path)); }
    function is_link($path) { return \is_link(journalPath($path)); }
}
namespace {
    use OMV\Environment as Env;
    function posix_access($file, $mode) { return false; }
    function sem_get($key) { return $key; }
    function sem_acquire($key) {
        assert(!isset($GLOBALS['locks'][$key]));
        return $GLOBALS['locks'][$key] = true;
    }
    function sem_release($key) { unset($GLOBALS['locks'][$key]); return true; }
    require 'openmediavault/autoloader.inc';
    $dir = $argv[1];
    Env::set('OMV_CONFIGOBJECT_NEW_UUID', $argv[2]);
    Env::set('OMV_CONFIG_FILE', "$dir/db/config.xml");
    Env::set('OMV_DATAMODELS_DIR', "$dir/datamodels");
    Env::set('OMV_ENGINED_DIRTY_MODULES_FILE', "$dir/dirty.json");
    require "$dir/engined/rpc/nginxproxy.inc";
    \OMV\DataModel\Manager::getInstance()->load();
    $rpc = new \Engined\Rpc\NginxProxy();
    $rpc->initialize();
    $role = ['role' => OMV_ROLE_ADMINISTRATOR];
    [$first, $second] = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
    $list = $rpc->getList(['start' => 0, 'limit' => 10], $role);
    assert($list['total'] === 2 && $list['data'][0]['buffering'] === true);
    $id = ['uuid' => $first['uuid']];
    $legacy = $rpc->get($id, $role);
    assert($legacy['sharedadmin'] === false && $legacy['requestbuffering'] === true);
    assert($legacy['publicport'] === 0 && $legacy['denysources'] === '' && $legacy['upstreamsni'] === '');
    try {
        $rpc->set(['sharedadmin' => true, 'domain' => 'OMV.example.org'] + $first, $role);
        throw new RuntimeException('Expected reserved name');
    } catch (InvalidArgumentException $e) {
        assert(str_contains($e->getMessage(), 'OMV server name'));
    }
    assert($legacy['connecttimeout'] === 15 && $legacy['sendtimeout'] === 0 && $legacy['hsts'] === 0);
    $changes = ['redirect301' => true, 'hsts' => 0, 'noaccesslog' => true, 'dropunknown' => true,
        'connecttimeout' => 0, 'sendtimeout' => 101, 'omitconnection' => true, 'inheritbody' => true,
        'sharedadmin' => true, 'requestbuffering' => false, 'publicport' => 80,
        'buffering' => false, 'denysources' => '192.0.2.0/24', 'upstreamsni' => 'example.org'];
    $first['upstream'] = 'https://192.0.2.2:9000';
    $saved = $rpc->set($changes + $first, $role);
    $rpc->set(['enable' => false] + $second, $role);
    $first['upload'] = 0;
    assert($rpc->set($first, $role) == $changes + $first);
    assert($rpc->get($id, $role) == $changes + $first);
    ob_start();
    require "$dir/nginxproxy/plan.php";
    $plan = json_decode(ob_get_clean(), true, 32, JSON_THROW_ON_ERROR);
    assert(count($plan['sites']) === 1 && $plan['listeners'][0]['shared'] === true);
    assert($plan['sites'][0]['origin']['sni'] === 'example.org');
    $pending = "$dir/import.pending";
    touch($pending);
    foreach (['set' => $first, 'delete' => $id] as $method => $params) {
        try {
            $rpc->$method($params, $role);
            throw new RuntimeException('Expected import guard');
        } catch (RuntimeException $e) {
            assert(str_contains($e->getMessage(), '未完成的导入'));
        }
        assert($rpc->get($id, $role) == $changes + $first);
    }
    unlink($pending);
    assert($rpc->set($first, $role) == $changes + $first);
    touch($pending);
    define('OMV_NGINXPROXY_IMPORT_LOCAL', true);
    assert($rpc->set($first, $role) == $changes + $first);
    assert($rpc->delete($id, $role));
    echo 'ok';
}
"""


if __name__ == "__main__":
    unittest.main()
