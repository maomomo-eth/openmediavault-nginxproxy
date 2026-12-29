<?php
// SPDX-License-Identifier: GPL-3.0-only
declare(strict_types=1);

namespace Engined\Rpc;

use NginxProxy\Policy;
use OMV\Config\ConfigObject;
use OMV\Config\Database;

require_once __DIR__ . '/../../nginxproxy/Policy.php';

final class NginxProxy extends \OMV\Rpc\ServiceAbstract
{
    public function getName()
    {
        return 'NginxProxy';
    }

    public function initialize()
    {
        foreach (['getList', 'getOverview', 'get', 'getCopy', 'set', 'setEnabled', 'delete'] as $method) {
            $this->registerMethod($method);
        }
    }

    private function authorize($context): void
    {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
    }

    private function lockForWrite(): \OMV\Mutex
    {
        $lock = new \OMV\Mutex(Policy::MODEL);
        // 等锁期间导入状态可能改变。只有向导核验事务后的本地 CLI 可继续写入。
        $pending = '/var/lib/openmediavault-nginxproxy/import.pending';
        clearstatcache(true, $pending);
        if ((file_exists($pending) || is_link($pending))
            && !(PHP_SAPI === 'cli' && defined('OMV_NGINXPROXY_IMPORT_LOCAL')
                && \OMV_NGINXPROXY_IMPORT_LOCAL === true)) {
            throw new \RuntimeException('Nginx Proxy: 存在未完成的导入，请等待导入完成或先恢复导入事务。');
        }
        return $lock;
    }

    public function getList($params, $context)
    {
        $this->authorize($context);
        $this->validateMethodParams($params, 'rpc.common.getlist');
        $rows = array_map(Policy::defaults(...), Database::getInstance()->getAssoc(Policy::MODEL));
        return $this->applyFilter($rows,
            $params['start'], $params['limit'], $params['sortfield'] ?? null,
            $params['sortdir'] ?? null, $params['search'] ?? null);
    }

    public function get($params, $context)
    {
        $this->authorize($context);
        $this->validateMethodParams($params, 'rpc.common.objectuuid');
        return Policy::defaults(Database::getInstance()->getAssoc(Policy::MODEL, $params['uuid']));
    }

    // 只读取最后一次提交的部署标记，不发起网络探测，也不返回配置文本。
    private function dnsFailures(): array
    {
        $state = '/var/lib/openmediavault-nginxproxy';
        $live = '/etc/nginx/conf.d/openmediavault-nginxproxy.conf';
        $stamp = "$state/active.sha256";
        if (!is_file($stamp) || !is_file($live) || \is_link($stamp) || \is_link($live)
            || \file_exists("$state/pending.sha256")) {
            return [];
        }
        $digest = @file_get_contents($stamp, false, null, 0, 65);
        $stream = @fopen($live, 'rb');
        if ($stream === false) {
            return [];
        }
        // 按行计算摘要，避免大型站点配置占用整个引擎进程的内存。
        $hash = hash_init('sha256');
        $failed = [];
        while (($line = fgets($stream, 8192)) !== false) {
            hash_update($hash, $line);
            if (preg_match('/^[ \t]*# upstream-dns-failed ([a-f0-9-]{36})$/', $line, $match)) {
                $failed[$match[1]] = true;
            }
        }
        fclose($stream);
        return $digest === hash_final($hash) ? $failed : [];
    }

    // 展示字段与模型分离，原有 getList 客户端可继续使用完整记录编辑。
    public function getOverview($params, $context)
    {
        $list = $this->getList($params, $context);
        $ports = Policy::adminPorts(Database::getInstance()->getAssoc('conf.webadmin'));
        $failures = $this->dnsFailures();
        foreach ($list['data'] as &$row) {
            $row['dnsfailed'] = isset($failures[$row['uuid']]);
            $tls = $row['sslcertificateref'] !== '';
            $row['protocol'] = $tls ? 'HTTPS' : 'HTTP';
            $row['sharemain'] = $row['sharedadmin'] && isset($ports[$row['port']])
                && $ports[$row['port']] === $tls;
            $row['shareredirect'] = $row['sharedadmin'] && $row['redirect']
                && ($ports[$row['redirectport']] ?? null) === false;
        }
        return $list;
    }

    public function getCopy($params, $context)
    {
        $copy = $this->get($params, $context);
        $copy['uuid'] = \OMV\Environment::get('OMV_CONFIGOBJECT_NEW_UUID');
        $copy['enable'] = false;
        return $copy;
    }

    public function set($params, $context)
    {
        $this->authorize($context);
        return $this->saveSite($params);
    }

    public function setEnabled($params, $context)
    {
        $this->authorize($context);
        if (!is_bool($params['enable'] ?? null) || count($params) !== 2) {
            throw new \InvalidArgumentException('Expected UUID and enable flag / 请指定站点和启用状态。');
        }
        $this->validateMethodParams(['uuid' => $params['uuid'] ?? null], 'rpc.common.objectuuid');
        return $this->saveSite($params, true);
    }

    private function saveSite(array $params, bool $toggle = false): array
    {
        $lock = $this->lockForWrite();
        $db = Database::getInstance();
        $rows = $db->getAssoc(Policy::MODEL);
        $saved = [];
        foreach ($rows as $row) {
            if ($row['uuid'] === ($params['uuid'] ?? null)) {
                $saved = $row;
                break;
            }
        }
        if ($toggle) {
            // 在持锁后读取的最新配置上切换状态，避免覆盖并发编辑或新建站点。
            $db->assertExists(Policy::MODEL, $params['uuid']);
            $params += $saved;
        }
        $site = Policy::site($params, $saved);
        $object = new ConfigObject(Policy::MODEL);
        $object->setAssoc($site);
        if (!$object->isNew()) {
            $db->assertExists(Policy::MODEL, $site['uuid']);
        }
        if ($site['sslcertificateref'] !== '') {
            $db->assertExists('conf.system.certificate.ssl', $site['sslcertificateref']);
        }
        Policy::checkSave($site, $rows, Policy::management($db));
        $db->set($object);
        unset($lock);
        $this->setModuleDirty('nginxproxy');
        return Policy::defaults($object->getAssoc());
    }

    public function delete($params, $context)
    {
        $this->authorize($context);
        $this->validateMethodParams($params, 'rpc.common.objectuuid');
        $lock = $this->lockForWrite();
        $db = Database::getInstance();
        $db->delete($db->get(Policy::MODEL, $params['uuid']));
        unset($lock);
        $this->setModuleDirty('nginxproxy');
        return true;
    }
}
