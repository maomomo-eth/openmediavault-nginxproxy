<?php
// SPDX-License-Identifier: GPL-3.0-only
declare(strict_types=1);
require_once __DIR__ . '/../src/Policy.php';
use NginxProxy\Policy;

try {
    $request = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
    foreach ($request as $site) {
        Policy::site($site);
    }
    echo json_encode(Policy::plan($request, [
        'port' => 80, 'sslport' => 443, 'enablessl' => true
    ]), JSON_THROW_ON_ERROR);
} catch (InvalidArgumentException $e) {
    exit(3);
}
