# SPDX-License-Identifier: GPL-3.0-only
"""仅根据 nginx -T 的快照检查监听和虚拟主机，不读取 include 指向的文件。"""
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
import re
import sys

LIVE = "/etc/nginx/conf.d/openmediavault-nginxproxy.conf"
WEBGUI = "/etc/nginx/sites-enabled/openmediavault-webgui"
CONFLICT = "Listener conflicts with existing Nginx configuration"
AMBIGUOUS = "Ambiguous Nginx configuration"


def _sections(dump, managed):
    deploy = sys.modules.get("deploy", sys.modules["__main__"])
    live = str(getattr(deploy, "LIVE", LIVE))
    # -T 依次输出文件头、文件原文和一个额外换行。不能仅凭前缀跳过托管段。
    pieces = re.split(r"^# configuration file (/[^\n]+):\n", dump, flags=re.M)
    files = {"": pieces[0]} if pieces[0] or len(pieces) == 1 else {}
    for path, content in zip(pieces[1::2], pieces[2::2]):
        if path in files:
            raise ValueError(AMBIGUOUS)
        files[path] = content
    if managed is not None:
        if files.get(live) != managed.decode("utf-8") + "\n":
            raise ValueError("Plugin configuration not included exactly once")
        files[live] = None
    elif live in files:
        raise ValueError(AMBIGUOUS)
    return files


def _directives(text):
    # Nginx 仅在词首识别注释和引号。词内的 #、转义分隔符和 $ 变量均须保留。
    args = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif ch in ";{}":
            if (ch == "}" and args) or (ch != "}" and not args):
                raise ValueError(AMBIGUOUS)
            yield args, ch
            args = []
            i += 1
        else:
            quote = ch if ch in "\"'" else None
            if quote:
                i += 1
            word = []
            while i < len(text):
                ch = text[i]
                if quote and ch == quote:
                    i += 1
                    break
                if not quote and (ch in " \t\r\n;" or (ch == "{" and text[i - 1] != "$")):
                    break
                if ch == "\\":
                    i += 1
                    if i == len(text):
                        raise ValueError(AMBIGUOUS)
                    escaped = text[i]
                    ch = {"n": "\n", "t": "\t", "r": "\r"}.get(
                        escaped, escaped if escaped in "\"'\\" else "\\" + escaped)
                word.append(ch)
                i += 1
            else:
                raise ValueError(AMBIGUOUS)
            args.append("".join(word))
    if args:
        raise ValueError(AMBIGUOUS)


@dataclass
class _Server:
    source: str | None
    listens: list = field(default_factory=list)
    names: list = field(default_factory=list)


def _includes(files, pattern):
    # 相对路径以主配置的目录为基准。通配符不得跨目录，也不能隐式匹配隐藏文件。
    if not pattern.startswith("/"):
        pattern = next(iter(files)).rpartition("/")[0] + "/" + pattern
    if not any(c in pattern for c in "*?["):
        if pattern not in files:
            raise ValueError(AMBIGUOUS)
        return [pattern]
    if "\\" in pattern or "[[" in pattern:
        raise ValueError(AMBIGUOUS)
    parts = pattern.split("/")
    return [path for path in files if path.count("/") == len(parts) - 1 and
            all((not name.startswith(".") or part.startswith(".")) and fnmatchcase(name, part)
                for name, part in zip(path.split("/"), parts))]


def _servers(files):
    servers = []
    visited = set()
    active = set()
    has_http = False

    def visit(path, context="", server=None):
        nonlocal has_http
        # -T 对多次引用的同一文件只输出一份。每个引用都须按其实际上下文检查。
        if path in active or len(active) >= 64:
            raise ValueError(AMBIGUOUS)
        if files[path] is None:
            if path in visited or context not in ("", "http"):
                raise ValueError(AMBIGUOUS)
            visited.add(path)
            return
        active.add(path)
        visited.add(path)
        stack = []
        for args, end in _directives(files[path]):
            if end == "}":
                if not stack:
                    raise ValueError(AMBIGUOUS)
                context, server = stack.pop()
            elif end == "{":
                stack.append((context, server))
                if args == ["http"]:
                    has_http = True
                elif args == ["server"]:
                    server = _Server(path if context in ("", "http") else None)
                    servers.append(server)
                context = args[0]
            elif args[0] == "include":
                if len(args) != 2:
                    raise ValueError(AMBIGUOUS)
                for included in _includes(files, args[1]):
                    visit(included, context, server)
            elif args[0] == "listen" and context in ("", "http", "server"):
                if len(args) < 2:
                    raise ValueError(AMBIGUOUS)
                owner = server
                if owner is None:
                    owner = _Server(None)
                    servers.append(owner)
                owner.listens.append((path, args[1], args[2:]))
            elif args[0] == "server_name" and server is not None and context == "server":
                server.names.extend(args[1:])
        if stack:
            raise ValueError(AMBIGUOUS)
        active.remove(path)

    for path in files:
        if path not in visited:
            # 单独的配置片段也可用于端口检查。完整 -T 中的文件必须能从主配置访问。
            if has_http:
                raise ValueError(AMBIGUOUS)
            visit(path)
    return servers


def _ports(value):
    if not value:
        raise ValueError(AMBIGUOUS)
    if value.startswith("unix:"):
        return range(0)
    if value.endswith("]") or (":" not in value and not re.fullmatch(r"[0-9-]+", value)):
        return range(80, 81)
    port = value.rsplit(":", 1)[-1]
    if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", port):
        raise ValueError(AMBIGUOUS)
    first, _, last = port.partition("-")
    first, last = int(first), int(last or first)
    if not 1 <= first <= last <= 65535:
        raise ValueError(AMBIGUOUS)
    return range(first, last + 1)


def _listeners(files):
    for server in _servers(files):
        # 省略 listen 的 HTTP server 隐式占用 80，只有 unix 监听时则不占用 TCP。
        for path, value, options in server.listens or [(None, "80", [])]:
            ports = _ports(value)
            if ports:
                yield server, path, value, options, ports


def external_ports(dump: str, managed: bytes | None) -> set[int]:
    return {port for *_, ports in _listeners(_sections(dump, managed)) for port in ports}


def _overlaps(name, hosts):
    name = name.lower().rstrip(".")
    if name.startswith("~") or "$" in name:
        return True
    if name.startswith("*."):
        return any(host.endswith(name[1:]) for host in hosts)
    if name.startswith("."):
        return name[1:] in hosts or any(host.endswith(name) for host in hosts)
    if name.endswith(".*"):
        return any(host.startswith(name[:-1]) for host in hosts)
    return "*" in name or name in hosts


def _check_shared(port, tls, hosts, external):
    defaults = set()
    for server, path, value, options, ports in external:
        if port not in ports:
            continue
        # 指定地址会优先于通配监听，且双栈 IPv6 套接字可能另行接收 IPv4 请求。
        allowed = {"default_server", "ssl", "http2"}
        if value in (str(port), f"*:{port}", f"0.0.0.0:{port}"):
            family = 4
        elif value == f"[::]:{port}":
            family = 6
            allowed.add("ipv6only=on")
        else:
            raise ValueError(CONFLICT)
        # OMV 8 的管理 TLS 默认监听使用 deferred，非管理站点仍按白名单验证。
        if tls and path == server.source == WEBGUI and "default_server" in options:
            allowed.add("deferred")
        if (server.source is None or ("ssl" in options) != tls or set(options) - allowed
                or any(_overlaps(name, hosts) for name in server.names)):
            raise ValueError(CONFLICT)
        if "default_server" in options:
            if server.source != WEBGUI or path != WEBGUI or family in defaults:
                raise ValueError(CONFLICT)
            defaults.add(family)
    if 4 not in defaults:
        raise ValueError(CONFLICT)


def validate(dump: str, managed: bytes | None, candidate: bytes, ports: set[int]) -> None:
    external = list(_listeners(_sections(dump, managed)))
    shared = {}
    exclusive = set()
    for server, path, value, options, numbers in _listeners({"": candidate.decode("utf-8")}):
        # 仅模板生成的显式无地址 listen PORT [ssl] 可共享，隐式 80 不具备此资格。
        if path is None or server.source is None:
            raise ValueError(CONFLICT)
        if not value.isdecimal():
            address, _, number = value.rpartition(":")
            if address in ("", "*", "0.0.0.0", "[::]") or number != str(numbers.start):
                raise ValueError(CONFLICT)
            exclusive.update(numbers)
            continue
        port = numbers.start
        tls, hosts = shared.setdefault(port, ("ssl" in options, set()))
        if (port not in ports or value != str(port)
                or options != (["ssl"] if tls else []) or len(server.names) != 1
                or not re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z][a-zA-Z0-9-]*", server.names[0])
                or server.names[0].lower() in hosts):
            raise ValueError(CONFLICT)
        hosts.add(server.names[0].lower())
    exclusive.update(ports - shared.keys())
    if exclusive & shared.keys() or any(exclusive.intersection(numbers) for *_, numbers in external):
        raise ValueError(CONFLICT)
    for port, (tls, hosts) in shared.items():
        _check_shared(port, tls, hosts, external)
