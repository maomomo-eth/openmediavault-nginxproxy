# SPDX-License-Identifier: GPL-3.0-only
"""只扫描传入的独立 Nginx 配置。不会读取引用文件、解析 DNS 或执行命令。"""
import ipaddress
import re
from typing import NamedTuple


class _Directive(NamedTuple):
    name: str
    args: list
    body: list | None


class _Skip(Exception):
    """没有可安全保存的预览。异常内容只能使用固定提示。"""


# 只接受独立的引号参数。遇到转义、拼接、变量花括号等歧义时拒绝整个文件。
_TOKEN = re.compile(
    r'''[ \r\n\t]+|\#[^\n]*|[{};]|"[^"\\\r\n]*"|'[^'\\\r\n]*'|[^ \r\n\t{};'"\\#]+'''
)


def _parse(text):
    if len(text) > 1_048_576 or "\0" in text:
        raise ValueError
    nodes = []
    stack = []
    words = []
    pos = count = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            raise ValueError
        pos = match.end()
        word = match.group()
        if word[0] in " \t\r\n#":
            continue
        count += 1
        if count > 32768 or len(word) > 4096:
            raise ValueError
        if word == "}":
            if words or not stack:
                raise ValueError
            nodes = stack.pop()
        elif word in (";", "{"):
            if not words or len(stack) > 8:
                raise ValueError
            body = [] if word == "{" else None
            nodes.append(_Directive(words[0], words[1:], body))
            words = []
            if body is not None:
                stack.append(nodes)
                nodes = body
        else:
            if pos < len(text) and text[pos] not in " \t\r\n;{":
                raise ValueError
            if word[0] in ("'", '"'):
                word = word[1:-1]
            if word.endswith("$") and text[pos:pos + 1] == "{":
                raise ValueError
            words.append(word)
    if words or stack:
        raise ValueError
    return nodes


def _port(value):
    if not re.fullmatch(r"[1-9][0-9]{0,4}", value) or int(value) > 65535:
        raise _Skip("端口无效。")
    return int(value)


def _uses_server_name(nodes):
    return any(any("$server_name" in arg for arg in args) or (body and _uses_server_name(body))
               for _, args, body in nodes)


def _domain(value):
    labels = value.split(".")
    if (len(value) > 253 or len(labels) < 2 or not re.match("[A-Za-z]", labels[-1])
            or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                       for part in labels)):
        raise _Skip("仅支持完整的精确域名。")
    return value.lower()


def _ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise _Skip("地址无效。") from None
    if ("%" in value or getattr(ip, "ipv4_mapped", None) or ip.is_unspecified
            or ip.is_multicast or ip.is_link_local):
        raise _Skip("地址类型不受支持。")
    return ip


def _origin(url):
    match = re.fullmatch(
        r"(https?)://(\[[a-fA-F0-9:]+\]|[A-Za-z0-9.-]+)(?::([1-9][0-9]{0,4}))?", url)
    if not match or len(url) > 300:
        raise _Skip("上游必须是单一源地址，不能包含路径、凭据或变量。")
    scheme, name, port = match.groups()
    tls = scheme == "https"
    if name.startswith("["):
        ip = _ip(name[1:-1])
        name = f"[{ip}]"
    elif re.fullmatch("[0-9.]+", name):
        ip = _ip(name)
    else:
        name = _domain(name)
        ip = None
    normalized = f"{scheme}://{name}" + (f":{port}" if port else "")
    return normalized, ip, _port(port) if port else (443 if tls else 80)


def _certificate(options):
    match = re.fullmatch(
        r"/etc/ssl/certs/openmediavault-([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\.crt",
        options.get("ssl_certificate", ""))
    if not match or options.get("ssl_certificate_key") != (
            f"/etc/ssl/private/openmediavault-{match[1]}.key"):
        raise _Skip("HTTPS 入口需要配对的 OMV 证书及私钥引用。")
    return match[1]


def _upload(value):
    match = re.fullmatch(r"([0-9]{1,12})([kKmMgG]?)", value)
    if match:
        unit = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[match[2].lower()]
        mib, remainder = divmod(int(match[1]) * unit, 1024 ** 2)
        if not remainder and mib <= 65536:
            return mib
    raise _Skip("上传限制无法以允许的整数 MiB 表示。")


def _seconds(value):
    match = re.fullmatch(r"([0-9]{1,8})(ms|s|m|h)?", value)
    if match:
        ms = int(match[1]) * {None: 1000, "ms": 1, "s": 1000, "m": 60000, "h": 3600000}[match[2]]
        if 1000 <= ms <= 3600000 and ms % 1000 == 0:
            return ms // 1000
    raise _Skip("超时必须能换算为允许的整数秒。")


def _acl(rules):
    # Nginx 按第一条命中规则处理。插件只能表达优先拒绝、随后允许的列表。
    allow, deny = [], []
    final = None
    for kind, value in rules:
        if final or (kind == "deny" and allow and value != "all"):
            raise _Skip("来源规则顺序不能安全转换为优先拒绝。")
        if value == "all":
            final = kind
            continue
        if not re.fullmatch(r"[a-fA-F0-9.:]+(?:/(?:0|[1-9][0-9]{0,2}))?", value):
            raise _Skip("来源规则仅支持地址或 CIDR。")
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError:
            raise _Skip("来源网络不是规范的地址或 CIDR。") from None
        if getattr(net.network_address, "ipv4_mapped", None):
            raise _Skip("来源网络类型不受支持。")
        entries = allow if kind == "allow" else deny
        if str(net) not in entries:
            entries.append(str(net))
        if len(entries) > 64:
            raise _Skip("来源规则超出数量限制。")
    if bool(allow) != (final == "deny"):
        raise _Skip("白名单必须以拒绝其余来源结束，不能转换为空白名单。")
    return ",".join(allow), ",".join(deny)


_TIMEOUTS = ("proxy_read_timeout", "proxy_send_timeout", "client_body_timeout")
_OPTIONS = {
    *_TIMEOUTS, "send_timeout", "client_max_body_size", "proxy_http_version", "proxy_connect_timeout",
    "proxy_request_buffering", "proxy_buffering", "proxy_ssl_server_name", "proxy_ssl_name",
    "proxy_ssl_verify", "proxy_ssl_verify_depth", "proxy_ssl_trusted_certificate",
}


class _Scan:
    def __init__(self, address, http, https):
        self.address = address
        self.http = http
        self.https = https
        self.sites = []
        self.redirects = []
        self.ports = {}
        self.maps = set()
        self.omit_connection = set()
        self.used_maps = set()
        self.warnings = []
        self.blockers = []

    def warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    def block(self, message):
        if message not in self.blockers:
            self.blockers.append(message)

    def listener(self, args):
        if not args:
            raise _Skip("缺少监听参数。")
        match = re.fullmatch(r"(?:(\*|[0-9.]+|\[[0-9a-fA-F:]+\]):)?([0-9]+)", args[0])
        if not match:
            raise _Skip("仅支持独立的地址和监听端口。")
        bind, number = match.groups()
        port = _port(number)
        tls = "ssl" in args[1:]
        if args[1:] not in ([], ["ssl"]):
            self.block("监听包含额外参数或默认站点设置。")
        wildcard = bind in (None, "*", "0.0.0.0")
        if not wildcard and _ip(bind.strip("[]")) != self.address:
            raise _Skip("原监听地址与所选本机地址不一致。")
        shared = port == (self.https if tls else self.http)
        if port == (self.http if tls else self.https):
            raise _Skip("监听协议与管理端口冲突。")
        if shared:
            if self.address.version != 4:
                raise _Skip("共享管理端口需要本机 IPv4 地址。")
            if not wildcard:
                self.block("共享管理端口会把指定地址扩大为全部 IPv4 地址。")
            self.warn("共享管理端口会监听所有 IPv4 地址，须核查管理站点名称和端口。")
        elif wildcard:
            if self.address.version != 4:
                raise _Skip("原通配监听仅适用于 IPv4 地址。")
            self.block("独占端口将通配监听收窄到所选地址，须核对其他入口。")
        return port, tls, shared

    def options(self, nodes, server):
        values, headers, acl = {}, {}, []
        for name, args, body in nodes:
            if body is not None:
                self.block("存在额外配置块，无法保留全部行为。")
            elif name in ("allow", "deny"):
                if len(args) != 1:
                    raise _Skip("来源规则参数无效。")
                acl.append((name, args[0]))
            elif name == "proxy_set_header" and len(args) == 2:
                key = args[0].lower()
                if not args[0].isascii() or key in headers:
                    self.block("请求头无效或重复。")
                headers[key] = args[1]
            elif server and name == "access_log" and args == ["off"] and "access_log" not in values:
                values["access_log"] = "off"
            elif name == "proxy_ignore_headers" and args:
                if name in values:
                    self.block("上游响应头处理指令重复。")
                values[name] = args
            elif (name in _OPTIONS or (server and name in ("ssl_certificate", "ssl_certificate_key"))
                  or (not server and name == "proxy_pass")) and len(args) == 1:
                if name in values:
                    raise _Skip("存在重复指令。")
                values[name] = args[0]
            else:
                self.block("存在无法等效转换的指令或参数。")
        return values, headers, acl

    def headers(self, headers, domain, tls):
        expected = {
            "host": ("$host", "$server_name", domain),
            "x-real-ip": ("$remote_addr",),
            "x-forwarded-for": ("$remote_addr",),
            "x-forwarded-host": ("$host", "$server_name", domain),
            "x-forwarded-proto": ("$scheme", "https" if tls else "http"),
            "forwarded": ("",),
        }
        if "host" not in headers:
            self.block("未显式保留站点 Host，默认上游 Host 可能不同。")
        for key, value in headers.items():
            if key in ("upgrade", "connection", "x-forwarded-port"):
                continue
            if value not in expected.get(key, ()):
                self.block("自定义 Host、转发链或请求头无法等效保留。")
        forwarded = headers.get("x-forwarded-port", "$server_port")
        public = 0 if forwarded == "$server_port" else _port(forwarded)
        upgrade = headers.get("upgrade", "")
        connection = headers.get("connection", "close")
        websocket = upgrade == "$http_upgrade"
        if websocket and connection in self.maps:
            self.used_maps.add(connection)
        elif websocket and connection.lower() == "upgrade":
            self.block("固定的连接升级头将改为按请求动态切换。")
        elif upgrade or connection.lower() != "close":
            self.block("升级连接头不完整或使用了未确认的映射。")
        return public, websocket

    def proxy(self, values, headers, acl, domain, tls):
        url, ip, _ = _origin(values.get("proxy_pass", ""))
        sni = ""
        if url.startswith("https://"):
            sni = values.get("proxy_ssl_name", "")
            if not sni and "proxy_ssl_name" in values:
                raise _Skip("上游证书验证域名不能为空。")
            if sni in ("$host", "$server_name"):
                sni = domain
            if sni:
                sni = _domain(sni)
            if ip and not sni:
                raise _Skip("HTTPS 地址上游缺少独立的证书验证域名。")
            if (values.get("proxy_ssl_server_name") != "on" or values.get("proxy_ssl_verify") != "on"
                    or values.get("proxy_ssl_trusted_certificate") != "/etc/ssl/certs/ca-certificates.crt"
                    or values.get("proxy_ssl_verify_depth") != "5"):
                self.block("上游将强制使用 SNI 和系统证书校验，须核对原有信任设置。")
        elif any(key.startswith("proxy_ssl_") for key in values):
            self.block("明文上游包含额外的 TLS 配置。")
        if not ip:
            self.warn("域名上游仅采用部署时解析的首个地址，须核对解析及回环。")
        timeouts = [_seconds(values[key]) for key in _TIMEOUTS if key in values]
        if len(set(timeouts)) > 1:
            self.block("原上传与读写超时不一致。")
        if timeouts and timeouts[0] != 60 and not all(k in values for k in _TIMEOUTS[:2]):
            self.block("代理读写超时未完整指定。")
        connect = _seconds(values["proxy_connect_timeout"]) if "proxy_connect_timeout" in values else 0
        send = _seconds(values["send_timeout"]) if "send_timeout" in values else 0
        ignored = ["X-Accel-Redirect"]
        if values.get("proxy_buffering") == "off":
            ignored.append("X-Accel-Buffering")
            self.warn("禁用响应缓冲时将同时忽略上游的缓冲控制头。")
        if values.get("proxy_ignore_headers", ignored) != ignored:
            self.block("上游响应头处理方式无法保留。")
        if values.get("proxy_http_version", "1.1") != "1.1":
            self.block("代理仅支持 HTTP 1.1。")
        for key in ("proxy_request_buffering", "proxy_buffering"):
            if values.get(key, "on") not in ("on", "off"):
                raise _Skip("缓冲设置无效。")
        sources, denysources = acl
        public, websocket = self.headers(headers, domain, tls)
        return dict(upstream=url, upstreamsni=sni, publicport=public, websocket=websocket,
                    sources=sources, denysources=denysources, timeout=timeouts[0] if timeouts else 60,
                    redirect301=False, hsts=0, dropunknown=False, noaccesslog="access_log" in values,
                    connecttimeout=connect, sendtimeout=send, inheritbody="client_body_timeout" not in values,
                    omitconnection=headers.get("connection") in self.omit_connection,
                    upload=_upload(values.get("client_max_body_size", "1m")),
                    buffering=values.get("proxy_buffering", "on") == "on",
                    requestbuffering=values.get("proxy_request_buffering", "on") == "on")

    def redirect(self, args, domain, port, shared):
        if len(args) != 2 or args[0] not in ("301", "302", "307", "308"):
            raise _Skip("仅支持保留原请求路径的 HTTPS 跳转。")
        match = re.fullmatch(
            r"https://(\$host|\$server_name|[A-Za-z0-9.-]+)(?::([0-9]+))?\$request_uri", args[1])
        if not match or match[1].lower() not in ("$host", "$server_name", domain):
            raise _Skip("跳转目标或路径无法保留。")
        if args[0] not in ("301", "308"):
            self.block("跳转状态码会变为 308。")
        self.redirects.append((domain, port, shared, _port(match[2] or "443"), args[0] == "301"))

    def server(self, nodes):
        names = []
        listeners = []
        options = []
        location = redirect = conditional = None
        for node in nodes:
            name, args, body = node
            if name == "server_name" and body is None and args:
                names.extend(_domain(arg) for arg in args)
            elif name == "listen" and body is None:
                # 同一站点常同时声明 IPv4 和 IPv6，保留可表达的入口供停用预览。
                try:
                    listeners.append(self.listener(args))
                except _Skip as error:
                    self.block(str(error))
            elif name == "location" and args == ["/"] and body is not None and location is None:
                location = body
            elif name == "return" and body is None and redirect is None:
                redirect = args
            elif (name == "if" and args == ["($scheme", "=", "http)"] and body and len(body) == 1
                  and body[0].name == "return" and body[0].body is None and conditional is None):
                conditional = body[0].args
            else:
                options.append(node)
        if not names or not listeners:
            raise _Skip("必须显式指定监听端口和精确域名。")
        if len(names) * len(listeners) + len(self.sites) + len(self.redirects) > 256:
            raise _Skip("站点或入口数量超出扫描限制。")
        if len(names) > 1 and _uses_server_name(nodes):
            self.block("多个域名使用主站名称变量，拆分后可能改变目标。")
        if location and len(location) == 1 and location[0].name == "return" and location[0].body is None:
            if redirect is not None:
                raise _Skip("跳转配置重复。")
            redirect, location = location[0].args, None
        if redirect is not None:
            if options or location is not None or conditional is not None:
                self.block("跳转站点还包含其他行为。")
            if any(tls for _, tls, _ in listeners):
                raise _Skip("不支持将 HTTPS 入口转换为跳转入口。")
        else:
            if location is None:
                raise _Skip("缺少根路径代理。")
            base, headers, acl = self.options(options, True)
            overrides, local_headers, local_acl = self.options(location, False)
            if acl and local_acl:
                self.block("路径覆盖了站点的来源规则，须人工核查。")
            if headers and local_headers:
                self.block("路径覆盖了站点的代理请求头，须人工核查。")
            values = base | overrides
            sources = _acl(local_acl or acl)
            headers = local_headers or headers
            if conditional is not None and {tls for _, tls, _ in listeners} != {False, True}:
                self.block("条件跳转需要同时配置明文和 HTTPS 入口。")
            if not any(tls for _, tls, _ in listeners) and any(k.startswith("ssl_") for k in base):
                self.block("明文站点包含证书配置。")

        for domain in names:
            for port, tls, shared in listeners:
                protocol, hosts = self.ports.setdefault(port, (tls, set()))
                if protocol != tls or domain in hosts:
                    raise _Skip("同端口存在协议冲突或重复域名。")
                hosts.add(domain)
                if redirect is not None or (conditional is not None and not tls):
                    self.redirect(redirect if redirect is not None else conditional, domain, port, shared)
                    continue
                cert = _certificate(values) if tls else ""
                if tls:
                    self.warn("证书引用须在 OMV 中存在，并覆盖入口域名。")
                fields = self.proxy(values, headers, sources, domain, tls)
                self.sites.append(dict(
                    enable=False, address=str(self.address), port=port, domain=domain,
                    sharedadmin=shared, sslcertificateref=cert, redirect=False, redirectport=8081,
                    **fields))

    def finish(self):
        if self.maps != self.used_maps:
            self.block("存在未被代理使用的连接升级映射。")
        for domain, port, shared, target, use301 in self.redirects:
            matches = [site for site in self.sites if site["domain"] == domain and site["sslcertificateref"]
                       and (site["publicport"] or site["port"]) == target]
            if len(matches) != 1 or matches[0]["redirect"]:
                self.block("跳转无法唯一对应到同域名的 HTTPS 入口及公开端口。")
                continue
            site = matches[0]
            if site["sources"] or site["denysources"]:
                self.block("跳转入口也将应用代理来源规则，须核查原访问范围。")
            if site["noaccesslog"]:
                self.block("跳转与代理入口的日志策略须人工核对。")
            site.update(redirect=True, redirectport=port, redirect301=use301,
                        sharedadmin=shared or site["sharedadmin"])
        reserved = set(self.ports) | {self.http, self.https}
        for site in self.sites:
            _, ip, port = _origin(site["upstream"])
            if ip and (ip.is_loopback or ip == self.address) and port in reserved:
                self.block("本机上游指向管理端口或代理入口。")
        if not self.sites:
            self.block("没有可安全保存的代理站点。")
        else:
            self.warn("请核查全局继承设置、默认站点、上传限制和转发头。插件使用 HTTP 1.1，覆盖转发头并禁用上游内部跳转。")
        return dict(sites=self.sites, warnings=self.warnings, blockers=self.blockers)

    def run(self, nodes):
        servers = []
        for name, args, body in nodes:
            if name == "server" and not args and body is not None:
                servers.append(body)
            elif (name == "map" and len(args) == 2 and args[0] == "$http_upgrade"
                  and args[1] in ("$connection_upgrade", "$omv_np_connection")
                  and args[1] not in self.maps and body is not None and len(body) == 2
                  and _Directive("default", ["upgrade"], None) in body
                  and any(_Directive("", [value], None) in body for value in ("close", ""))):
                self.maps.add(args[1])
                if _Directive("", [""], None) in body:
                    self.omit_connection.add(args[1])
                self.warn("文件内的连接升级映射将由插件替代，须确认其他文件未引用该映射。")
            else:
                self.block("存在其他顶层指令或配置块。")
        for server in servers:
            try:
                self.server(server)
            except _Skip as error:
                self.block(str(error))
        return self.finish()


def scan(text: str, local_address: str, admin_http: int = 80, admin_https: int = 443) -> dict:
    """返回停用的站点预览及固定提示。只要有 blockers 就禁止自动切换。"""
    try:
        if not isinstance(text, str) or not isinstance(local_address, str):
            raise ValueError
        if (type(admin_http) is not int or not 1 <= admin_http <= 65535
                or type(admin_https) is not int or not 0 <= admin_https <= 65535
                or admin_http == admin_https):
            raise ValueError
        scanner = _Scan(_ip(local_address), admin_http, admin_https)
        return scanner.run(_parse(text.removeprefix("\ufeff")))
    except (ValueError, _Skip):
        return dict(sites=[], warnings=[], blockers=["配置语法、大小或本机监听参数不受支持。"])
