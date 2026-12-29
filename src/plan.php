<?php
// SPDX-License-Identifier: GPL-3.0-only
declare(strict_types=1);

use NginxProxy\Policy;
use OMV\Config\Database;

require_once 'openmediavault/autoloader.inc';
require_once __DIR__ . '/Policy.php';
\OMV\DataModel\Manager::getInstance()->load();
// OMV 应用时已锁定数据库。此处只读，不等持有站点锁且正等待数据库写锁的 RPC。
$db = Database::getInstance();
echo json_encode(Policy::plan($db->getAssoc(Policy::MODEL), Policy::management($db)), JSON_THROW_ON_ERROR);
