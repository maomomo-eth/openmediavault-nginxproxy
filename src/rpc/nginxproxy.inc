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
        foreach (['getList', 'get', 'set', 'delete'] as $method) {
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

    public function set($params, $context)
    {
        $this->authorize($context);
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
