<?php
// SPDX-License-Identifier: GPL-3.0-only
// 本测试必须使用隔离的 PHP CLI 及公开框架副本。
declare(strict_types=1);
if (function_exists('exec') || !ini_get('open_basedir') || function_exists('posix_access')) {
    exit(2);
}
if (!function_exists("exec")) {
    function exec($cmd, &$out, &$status) {
        if (!str_contains($cmd, 'uuid')) {
            throw new RuntimeException('Unexpected execution');
        }
        static $count = 0;
        $out = [implode('-', ['12345678', '1234', '4321', '8123', sprintf('%012d', ++$count)])];
        $status = 0;
        return $out[0];
    }
}
if (!function_exists("posix_access")) {
    function posix_access($file, $mode) {
        return false;
    }
}
require_once 'openmediavault/autoloader.inc';
use OMV\Environment as Env;
use OMV\Config\Database;
use NginxProxy\Policy;

$dir = realpath($argv[1]);
$root = $dir . '/usr/share/openmediavault';
$xml = "$dir/test.xml";
$sentinel = implode('-', ['00000000', '0000', '4000', '8000', str_repeat('0', 12)]);
Env::set('OMV_CONFIGOBJECT_NEW_UUID', $sentinel);
Env::set('OMV_CONFIG_FILE', $xml);
Env::set('OMV_DATAMODELS_DIR', "$root/datamodels");
Env::set('OMV_ENGINED_DIRTY_MODULES_FILE', "$dir/dirty.json");
$ref = implode('-', ['12345678', '1234', '4321', '8123', str_repeat('9', 12)]);
file_put_contents($xml, "<config><services><other>keep</other><writecache><services/></writecache></services>
    <system><network><dns><hostname>test</hostname><domainname>example.org</domainname></dns></network><certificates><sslcertificate><uuid>$ref</uuid></sslcertificate></certificates></system>
    <webadmin><port>80</port><enablessl>0</enablessl><sslport>443</sslport>
    <forcesslonly>0</forcesslonly><sslcertificateref/><timeout>5</timeout></webadmin></config>");
require_once "$root/engined/rpc/nginxproxy.inc";
require_once "$root/engined/module/nginxproxy.inc";
\OMV\DataModel\Manager::getInstance()->load();
$rpc = new \Engined\Rpc\NginxProxy();
$rpc->initialize();
$module = new \Engined\Module\NginxProxy();
$module->bindListeners(\OMV\Engine\Notify\Dispatcher::getInstance());
$admin = ['role' => OMV_ROLE_ADMINISTRATOR];
foreach (['get', 'getCopy', 'set', 'setEnabled', 'delete', 'getList', 'getOverview'] as $method) {
    assert($rpc->hasMethod($method));
    try {
        $rpc->$method([], ['role' => OMV_ROLE_USER]);
        throw new RuntimeException('Missing role check');
    } catch (\OMV\HttpErrorException $e) {
        assert(str_contains($e->getMessage(), 'role'));
    }
}
$site = [
    'uuid' => $sentinel, 'address' => '192.0.2.5', 'domain' => 'example.org',
    'port' => 8888, 'enable' => true, 'redirect' => false, 'redirectport' => 8080,
    'upstream' => 'https://example.org', 'sources' => '', 'websocket' => true,
    'upload' => 10, 'timeout' => 90, 'sslcertificateref' => ''
];
try {
    $rpc->set(['sslcertificateref' => $sentinel] + $site, $admin);
    throw new RuntimeException('Missing certificate check');
} catch (\OMV\AssertException $e) {
}
$site['sslcertificateref'] = $ref;
touch("$dir/import.pending");
try {
    $rpc->set($site, $admin);
    throw new LogicException('Missing import lock');
} catch (RuntimeException $e) {
    assert(Database::getInstance()->getAssoc(Policy::MODEL) === []);
} finally {
    unlink("$dir/import.pending");
}
$saved = $rpc->set($site, $admin);
$db = Database::getInstance();
$cert = $db->get('conf.system.certificate.ssl', $ref);
assert($db->isReferenced($cert));
assert($saved['uuid'] !== $sentinel);
assert(!$db->getBackend()->exists('/config/services/writecache/services/nginxproxysite'));
assert(!$saved['sharedadmin'] && $saved['upstreamsni'] === '' && $saved['denysources'] === '');
assert($saved['publicport'] === 0 && $saved['buffering'] && $saved['requestbuffering']);
$updates = ['redirect301' => true, 'hsts' => 86400, 'noaccesslog' => true, 'sendtimeout' => 59,
    'connecttimeout' => 0, 'inheritbody' => true, 'omitconnection' => true, 'dropunknown' => true,
    'publicport' => 443, 'upload' => 0, 'requestbuffering' => false,
    'buffering' => false, 'upstream' => 'https://192.0.2.10', 'upstreamsni' => 'example.org',
    'denysources' => '192.0.2.16/32'];
$edited = $rpc->set($updates + $saved, $admin);
assert($edited == $updates + $saved);
assert($rpc->get(['uuid' => $saved['uuid']], $admin) == $edited);
assert($rpc->set($saved, $admin) == $saved);
assert($module->isDirty());
file_put_contents("$dir/dirty.json", '[]');
$module->certificateChanged(OMV_NOTIFY_MODIFY, '', ['uuid' => $ref]);
assert($module->isDirty());
$id = ['uuid' => $saved['uuid']];
assert($rpc->get($id, $admin) == $saved);
$list = $rpc->getList(['start' => 0, 'limit' => 10], $admin);
assert($list['total'] === 1);
$query = ['start' => 0, 'limit' => 10, 'search' => $saved['uuid']];
$copy = $rpc->getCopy($id, $admin);
assert($copy === ['uuid' => $sentinel, 'enable' => false] + $saved);
assert(count($db->getAssoc(Policy::MODEL)) === 1);
$new = $rpc->set($copy, $admin);
assert($new['uuid'] !== $saved['uuid'] && !$new['enable']);
try {
    $rpc->setEnabled(['uuid' => $new['uuid'], 'enable' => true], $admin);
    throw new LogicException('Expected listener conflict');
} catch (InvalidArgumentException $e) {
    assert(str_contains($e->getMessage(), '端口 8888'));
}
$rpc->delete(['uuid' => $new['uuid']], $admin);
foreach ([['enable' => 1], ['enable' => true, 'port' => 80]] as $bad) {
    try {
        $rpc->setEnabled($id + $bad, $admin);
        throw new LogicException('Expected invalid toggle');
    } catch (InvalidArgumentException $e) {
    }
}
touch("$dir/import.pending");
try {
    $rpc->setEnabled($id + ['enable' => false], $admin);
    throw new LogicException('Expected import lock');
} catch (RuntimeException $e) {
    assert(str_contains($e->getMessage(), '未完成的导入'));
} finally {
    unlink("$dir/import.pending");
}
assert($rpc->get($id, $admin) == $saved);
$shared = $rpc->set(['sharedadmin' => true, 'redirect' => true, 'redirectport' => 80] + $edited, $admin);
file_put_contents("$dir/dirty.json", '[]');
assert($rpc->setEnabled($id + ['enable' => false], $admin) == ['enable' => false] + $shared);
assert($module->isDirty());
assert($rpc->setEnabled($id + ['enable' => true], $admin) == $shared);
$overview = $rpc->getOverview($query, $admin);
assert($overview['total'] === 1);
$row = $overview['data'][0];
assert($row['protocol'] === 'HTTPS' && !$row['sharemain'] && $row['shareredirect'] && !$row['dnsfailed']);
$config = "  # upstream-dns-failed {$new['uuid']}\n  # upstream-dns-failed {$saved['uuid']}\n";
file_put_contents("$dir/site.conf", $config);
file_put_contents("$dir/active.sha256", hash('sha256', $config));
assert($rpc->getOverview($query, $admin)['data'][0]['dnsfailed']);
touch("$dir/pending.sha256");
assert(!$rpc->getOverview($query, $admin)['data'][0]['dnsfailed']);
unlink("$dir/pending.sha256");
file_put_contents("$dir/site.conf", $config . "# changed\n");
assert(!$rpc->getOverview($query, $admin)['data'][0]['dnsfailed']);
assert($rpc->getList($query, $admin)['data'][0] == $shared);
foreach ([
    [['sslcertificateref' => ''], 'HSTS'],
    [['sslcertificateref' => '', 'hsts' => 0], '关闭 HTTPS 跳转'],
    [['redirectport' => 8888], '不能与监听端口相同'],
    [['upstreamsni' => ''], '上游 TLS 域名'],
    [['upstream' => 'http://example.org'], 'HTTP 上游'],
    [['sources' => '192.0.2.0/24,192.0.2.10/24'], '允许来源网段第 2 项'],
    [['denysources' => '192.0.2.1/32,192.0.2.999/32'], '拒绝来源网段第 2 项'],
    [['denysources' => str_repeat('::/0,', 65)], '拒绝来源网段 最多 64 项']
] as [$change, $expected]) {
    try {
        $rpc->set($change + $shared, $admin);
        throw new LogicException("Expected rejection: $expected");
    } catch (InvalidArgumentException $e) {
        assert(str_contains($e->getMessage(), $expected), $e->getMessage());
    }
}
$http = $rpc->set(['sslcertificateref' => '', 'hsts' => 0, 'redirect' => false] + $shared, $admin);
assert($http['redirectport'] === 80 && $http['redirect301'] && $http['omitconnection']);
assert($rpc->getOverview($query, $admin)['data'][0]['protocol'] === 'HTTP');
$rpc->set($saved, $admin);
ob_start();
require "$root/nginxproxy/plan.php";
$plan = json_decode(ob_get_clean(), true, 16, JSON_THROW_ON_ERROR);
unset($lock);
assert($plan['sites'][0]['port'] === 8888);
assert(count(Policy::plan($list['data'], Database::getInstance()->getAssoc('conf.webadmin'))['sites']) === 1);
$saved['enable'] = false;
$rpc->set($saved, $admin);
assert($rpc->get($id, $admin)['enable'] === false);
$rpc->delete($id, $admin);
assert(Database::getInstance()->getAssoc(Policy::MODEL) === []);
assert(!$db->isReferenced($cert));
require "$dir/purge.php";
assert($db->getAssoc(Policy::MODEL) === []);
$rpc->set($site, $admin);
$rpc->set(['port' => 8889] + $site, $admin);
assert(count($db->getAssoc(Policy::MODEL)) === 2);
require "$dir/purge.php";
assert($db->getAssoc(Policy::MODEL) === []);
assert(!$db->isReferenced($cert));
assert($db->getBackend()->get('/config/services/other') === 'keep');
assert(Database::getInstance()->getAssoc('conf.webadmin')['port'] === 80);
echo "OMV RPC OK\n";
