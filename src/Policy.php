<?php
// SPDX-License-Identifier: GPL-3.0-only
declare(strict_types=1);

namespace NginxProxy;

final class Policy
{
    public const MODEL = 'conf.service.nginxproxy.site';
    public const UUID = '/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/D';
    private const REQUIRED = [
        'uuid', 'enable', 'address', 'port', 'domain', 'upstream',
        'sslcertificateref', 'redirect', 'redirectport', 'websocket',
        'upload', 'timeout', 'sources'
    ];
    private const DEFAULTS = [
        'sharedadmin' => false, 'publicport' => 0, 'upstreamsni' => '',
        'denysources' => '', 'buffering' => true, 'requestbuffering' => true,
        'redirect301' => false, 'hsts' => 0, 'noaccesslog' => false,
        'connecttimeout' => 15, 'sendtimeout' => 0, 'inheritbody' => false,
        'omitconnection' => false, 'dropunknown' => false
    ];

    // 旧库缺少的字段按原行为补齐。旧客户端编辑时保留已有 ACL 等选项。
    public static function defaults(array $data, array $saved = []): array
    {
        return $data + array_intersect_key($saved, self::DEFAULTS) + self::DEFAULTS;
    }

    private static function check(bool $valid, string $field): void
    {
        if (!$valid) {
            throw new \InvalidArgumentException("Invalid or conflicting proxy setting / 配置无效或冲突 ($field)");
        }
    }

    private static function host(string $host, string $field = 'Site domain / 站点域名须为完整域名，如 example.org'): string
    {
        self::check(strlen($host) <= 253 && str_contains($host, '.')
            && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false
            && preg_match('/\.[a-zA-Z][a-zA-Z0-9-]*\z/', $host) === 1, $field);
        return strtolower($host);
    }

    private static function ip(string $address, string $field = 'IP'): string
    {
        self::check(filter_var($address, FILTER_VALIDATE_IP) !== false, $field);
        $ip = inet_ntop(inet_pton($address));
        self::check(!str_starts_with($ip, '::ffff:'), "$field: IPv4-mapped IPv6");
        return $ip;
    }

    private static function networks(string $text, string $field): string
    {
        if ($text === '') {
            return '';
        }
        self::check(strlen($text) <= 4096, "$field 最多 4096 字节");
        $items = preg_split('/[,\r\n]+/', trim($text, " \t\r\n,"));
        self::check(count($items) <= 64, "$field 最多 64 项");
        $result = [];
        foreach ($items as $index => $item) {
            $where = $field . '第 ' . ($index + 1) . ' 项';
            self::check(preg_match('~\A([a-fA-F0-9.:]+)/(0|[1-9][0-9]{0,2})\z~', trim($item, " \t"), $m) === 1,
                "$where 请填写 CIDR，如 192.0.2.0/24");
            $ip = self::ip($m[1], "$where IP 地址无效");
            $bytes = inet_pton($ip);
            $prefix = (int)$m[2];
            self::check($prefix <= strlen($bytes) * 8, "$where CIDR 前缀长度超出范围");
            for ($i = 0; $i < strlen($bytes); $i++) {
                $bits = max(0, min(8, $prefix - 8 * $i));
                self::check((ord($bytes[$i]) & (255 >> $bits)) === 0,
                    "$where 主机位须为零，请使用网络地址，单台主机用 /32 或 /128");
            }
            $result[] = "$ip/$prefix";
        }
        return implode(',', array_unique($result));
    }

    // 已部署的 proxy_pass 只保留解析后的地址，证书验证名在单独指令中。
    public static function endpoint(string $url): array
    {
        self::check(strlen($url) <= 300 && preg_match(
            '~\A(https?)://(\[[a-fA-F0-9:]+\]|[a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?\z~', $url, $m
        ) === 1, 'Upstream origin / 上游地址须以 http:// 或 https:// 开头，不含路径、参数或用户信息');
        $host = trim($m[2], '[]');
        $tls = $m[1] === 'https';
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $host = self::ip($host);
            self::check(!in_array($host, ['0.0.0.0', '::'], true), 'upstream IP');
        } else {
            $host = self::host($host, 'Upstream host / 请在上游地址中填写完整域名或 IP 地址');
        }
        $port = isset($m[3]) ? (int)$m[3] : ($tls ? 443 : 80);
        self::check($port <= 65535, 'upstream port');
        return compact('host', 'port', 'tls');
    }

    public static function origin(string $url, string $sni = ''): array
    {
        $origin = self::endpoint($url);
        self::check($origin['tls'] || $sni === '', 'SNI / HTTP 上游请清空上游 TLS 域名');
        if ($origin['tls']) {
            // 只有域名可作为 HTTPS 验证名，IP 上游必须明确提供。
            self::check($sni !== '' || !filter_var($origin['host'], FILTER_VALIDATE_IP),
                'SNI required / HTTPS 上游使用 IP 地址时，请填写证书对应的上游 TLS 域名（SNI）');
            $sni = self::host($sni !== '' ? $sni : $origin['host'], 'SNI / 上游 TLS 域名须为完整域名');
        }
        return $origin + ['sni' => $sni];
    }

    public static function site(array $data, array $saved = []): array
    {
        $data = self::defaults($data, $saved);
        self::check(!array_diff(self::REQUIRED, array_keys($data))
            && !array_diff(array_keys($data), self::REQUIRED, array_keys(self::DEFAULTS)), 'fields');
        foreach (['enable', 'redirect', 'websocket', 'sharedadmin', 'buffering', 'requestbuffering',
            'redirect301', 'noaccesslog', 'inheritbody', 'omitconnection', 'dropunknown'] as $name) {
            self::check(is_bool($data[$name]), $name);
        }
        foreach (['port' => 65535, 'redirectport' => 65535, 'publicport' => 65535,
            'upload' => 65536, 'timeout' => 3600, 'hsts' => 31536000,
            'connecttimeout' => 3600, 'sendtimeout' => 3600] as $name => $max) {
            $min = in_array($name, ['upload', 'publicport', 'connecttimeout', 'sendtimeout', 'hsts'], true) ? 0 : 1;
            self::check(is_int($data[$name]) && $data[$name] >= $min && $data[$name] <= $max, $name);
        }
        foreach (['uuid', 'domain', 'upstream', 'address', 'sources', 'sslcertificateref',
            'upstreamsni', 'denysources'] as $name) {
            self::check(is_string($data[$name]), $name);
        }
        self::check(preg_match(self::UUID, $data['uuid']) === 1, 'uuid');
        $data['domain'] = self::host($data['domain']);
        $data['address'] = self::ip($data['address'], 'Listen IP / 请填写监听 IP 地址');
        self::check(!in_array($data['address'], ['0.0.0.0', '::'], true), 'Listen IP / 监听 IP 不能使用通配地址');
        $data['sources'] = self::networks($data['sources'], 'Allow / 允许来源网段');
        $data['denysources'] = self::networks($data['denysources'], 'Deny / 拒绝来源网段');
        $data['upstreamsni'] = strtolower($data['upstreamsni']);
        self::origin($data['upstream'], $data['upstreamsni']);
        $ref = $data['sslcertificateref'];
        self::check($ref === '' || preg_match(self::UUID, $ref) === 1, 'sslcertificateref');
        self::check(!$data['hsts'] || $ref !== '', 'HSTS requires HTTPS / 请选择入站 HTTPS 证书或将 HSTS 设为 0');
        self::check(!$data['redirect'] || $ref !== '', 'Redirect requires HTTPS / 请选择入站 HTTPS 证书或关闭 HTTPS 跳转');
        self::check(!$data['redirect'] || $data['redirectport'] !== $data['port'],
            'Redirect port / HTTP 跳转端口不能与监听端口相同');
        return $data;
    }

    public static function management(\OMV\Config\Database $db): array
    {
        $admin = $db->getAssoc('conf.webadmin');
        $dns = $db->getBackend()->get('/config/system/network/dns');
        $admin['hostname'] = $dns['hostname'] ?? '';
        $admin['domainname'] = $dns['domainname'] ?? '';
        $admin['systemname'] = gethostname() ?: '';
        return $admin;
    }

    public static function adminPorts(array $admin): array
    {
        $ports = [(int)$admin['port'] => false];
        if ($admin['enablessl']) {
            self::check(!isset($ports[(int)$admin['sslport']]), 'OMV HTTP / HTTPS');
            $ports[(int)$admin['sslport']] = true;
        }
        return $ports;
    }

    public static function checkAdminName(string $domain, array $admin): void
    {
        $names = ['openmediavault-webgui', 'localhost', $admin['systemname'] ?? '',
            $admin['hostname'] ?? '', $admin['fqdn'] ?? ''];
        foreach ([$admin['hostname'] ?? '', $admin['systemname'] ?? ''] as $host) {
            if ($host !== '' && !str_contains($host, '.') && !empty($admin['domainname'])) {
                $names[] = $host . '.' . $admin['domainname'];
            }
        }
        foreach ($names as $name) {
            self::check(strtolower(rtrim($name, '.')) !== strtolower($domain), 'OMV server name / 共享端口时请使用与 OMV 不同的域名');
        }
    }

    public static function localAddresses(): array
    {
        $interfaces = net_get_interfaces();
        self::check($interfaces !== false && $interfaces !== [], 'local interfaces');
        $local = [];
        foreach ($interfaces as $interface) {
            foreach ($interface['unicast'] ?? [] as $info) {
                if (isset($info['address'])) {
                    $local[] = self::ip(explode('%', $info['address'], 2)[0]);
                }
            }
        }
        self::check($local !== [], 'local addresses');
        return $local;
    }

    public static function checkRemote(string $address, array $local): void
    {
        $ip = self::ip($address);
        self::check(!str_starts_with($ip, '127.') && !in_array($ip, ['::1', '::', '0.0.0.0'], true)
            && !in_array($ip, $local, true), 'local management port');
    }

    private static function sitePorts(array $site): array
    {
        $ports = [$site['port'] => $site['sslcertificateref'] !== ''];
        if ($site['redirect']) {
            $ports[$site['redirectport']] = false;
        }
        return $ports;
    }

    // 只检查本次编辑涉及的冲突，允许逐条修复管理端口变更影响的多条记录。
    public static function checkSave(array $site, array $rows, array $admin): void
    {
        if (!$site['enable']) {
            return;
        }
        $plan = self::plan([$site], $admin);
        $origin = $plan['sites'][0]['origin'];
        if (in_array($origin['port'], $plan['reserved'], true) && filter_var($origin['host'], FILTER_VALIDATE_IP)) {
            self::checkRemote($origin['host'], self::localAddresses());
        }
        $ports = self::sitePorts($site);
        foreach ($rows as $row) {
            if (!$row['enable'] || $row['uuid'] === $site['uuid']) {
                continue;
            }
            foreach (array_intersect_key(self::sitePorts($row), $ports) as $port => $tls) {
                self::check($ports[$port] === $tls && $row['address'] === $site['address'],
                    "Listener conflict / 端口 $port 已使用其他监听地址或协议");
                self::check(strtolower($row['domain']) !== $site['domain'],
                    "Duplicate site / 该域名在端口 $port 上已有站点或跳转入口");
            }
        }
    }

    // 部署时始终检查全部启用的条目。每个端口独立判断能否共享。
    public static function plan(array $sites, array $admin): array
    {
        $management = self::adminPorts($admin);
        $listeners = [];
        $active = [];
        foreach ($sites as $row) {
            if ($row['enable'] === false) {
                continue;
            }
            $s = self::site($row);
            $s['origin'] = self::origin($s['upstream'], $s['upstreamsni']);
            foreach (self::sitePorts($s) as $port => $tls) {
                $address = $s['address'];
                $shared = isset($management[$port]);
                if ($shared) {
                    self::check($s['sharedadmin'], "OMV port / 端口 $port 已用于 OMV 管理，请换用独立端口或明确允许共享");
                    self::check($management[$port] === $tls && !str_contains($address, ':'),
                        "OMV shared IPv4 / 共享端口 $port 需要本机 IPv4 地址且协议须与 OMV 一致");
                    self::checkAdminName($s['domain'], $admin);
                }
                $listeners[$port] ??= compact('port', 'address', 'tls', 'shared') + [
                    'hosts' => [], 'dropunknown' => false, 'noaccesslog' => true
                ];
                $entry = &$listeners[$port];
                self::check($entry['address'] === $address && $entry['tls'] === $tls
                    && !isset($entry['hosts'][$s['domain']]), 'listen / domain');
                $entry['hosts'][$s['domain']] = true;
                // 独立端口只有一个默认站点。仅全部关闭访问日志时才关闭默认站点的日志。
                $entry['noaccesslog'] = $entry['noaccesslog'] && $s['noaccesslog'];
                $entry['dropunknown'] = $entry['dropunknown'] || $s['dropunknown'];
                unset($entry);
            }
            $active[] = $s;
        }
        $addresses = array_column($listeners, 'address');
        foreach ($active as $site) {
            $origin = $site['origin'];
            if (isset($management[$origin['port']]) && filter_var($origin['host'], FILTER_VALIDATE_IP)) {
                self::checkRemote($origin['host'], $addresses);
            }
        }
        return ['sites' => $active, 'listeners' => array_values($listeners), 'reserved' => array_keys($management)];
    }
}
