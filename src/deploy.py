# SPDX-License-Identifier: GPL-3.0-only
"""读取模型，串行检查、切换和回退配置。"""
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import syslog
import time

from jinja2 import Environment, StrictUndefined

BASE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
import listeners

LIVE = Path("/etc/nginx/conf.d/openmediavault-nginxproxy.conf")
STATE = Path("/var/lib/openmediavault-nginxproxy")
NGINX = "/usr/sbin/nginx"
PID_FILE = Path("/run/nginx.pid")
ROOT_UID = 0


class Failure(Exception):
    pass


def command(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=40, check=False)
    if result.returncode:
        raise Failure("Command failed: " + Path(args[0]).name + " " + args[1])
    return result.stdout.decode("utf-8")


def resolve(host):
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    # 使用系统 NSS，单个慢查询有上限。工具自身异常仍中止应用。
    try:
        result = subprocess.run(["/usr/bin/getent", "-A", "ahosts", host],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        return []
    if result.returncode == 2:
        return []
    if result.returncode:
        raise Failure("System name lookup failed")
    return [line.split()[0].decode("ascii") for line in result.stdout.splitlines()
            if len(line.split()) >= 2 and line.split()[1] == b"STREAM"]


def render(plan, local, lookup=resolve):
    if not plan["sites"]:
        return None
    for listener in plan["listeners"]:
        ip = ipaddress.ip_address(listener["address"])
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or str(ip) not in local:
            raise Failure("Listener must use a local unicast address")
    reserved = set(plan["reserved"]) | {item["port"] for item in plan["listeners"]}
    cache = {}
    for site in plan["sites"]:
        origin = site["origin"]
        # 固定解析结果，避免检查后由 Nginx 再解析到不同地址。
        host = origin["host"]
        if host not in cache:
            try:
                cache[host] = lookup(host)
            except socket.gaierror:
                cache[host] = []
        answers = cache[host]
        if not answers:
            origin["ip"] = None
            continue
        ip = ipaddress.ip_address(answers[0])
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or getattr(ip, "ipv4_mapped", None):
            raise Failure("Unsupported upstream address")
        if (ip.is_loopback or str(ip) in local) and origin["port"] in reserved:
            raise Failure("Local management port or proxy loop")
        origin["ip"] = str(ip)
    template = (BASE / "site.conf.j2").read_text(encoding="utf-8")
    env = Environment(undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True,
                      keep_trailing_newline=True)
    return env.from_string(template).render(**plan, probe=STATE / "verify-",
                                            generation=secrets.token_hex(16)).encode("utf-8")


def external_ports(dump, managed):
    try:
        return listeners.external_ports(dump, managed)
    except ValueError as error:
        raise Failure(str(error)) from error


def validate(dump, managed, candidate, ports):
    try:
        listeners.validate(dump, managed, candidate, ports)
    except ValueError as error:
        raise Failure(str(error)) from error


def read(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Failure("Unexpected path type")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise Failure("File externally changed during read")
        result = stream.read()
        current = path.lstat()
        if not os.path.samestat(info, current) or info.st_ctime_ns != current.st_ctime_ns:
            raise Failure("File externally changed during read")
        return result


def live_nginx():
    # PID 文件可能过期或缺失。独立启动的主进程或尚未退出的 worker 也不得跳过。
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            if comm.read_bytes().strip() == b"nginx":
                status = comm.with_name("stat").read_bytes().rsplit(b") ", 1)[1]
                if not status.startswith(b"Z "):
                    return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def service_running():
    status = command("/usr/bin/systemctl", "show", "-p", "ActiveState,MainPID", "nginx.service")
    unit = dict(line.split("=", 1) for line in status.splitlines() if "=" in line)
    pid = unit.get("MainPID")
    if unit.get("ActiveState") in {"inactive", "failed"} and pid == "0":
        if live_nginx():
            raise Failure("Nginx still running outside active system service")
        return False
    if unit.get("ActiveState") != "active" or not pid or not pid.isdecimal() or int(pid) <= 1:
        raise Failure("Nginx service state is uncertain")
    if (read(PID_FILE) or b"").strip() != pid.encode("ascii"):
        raise Failure("Nginx master PID mismatch")
    return True


def master_identity():
    pid = int(PID_FILE.read_bytes().strip())
    proc = Path(f"/proc/{pid}")
    if pid <= 1 or not (proc / "cmdline").read_bytes().startswith(b"nginx: master process "):
        raise Failure("Unexpected Nginx master")
    start = (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()[19]
    return pid, start


def workers():
    parent = int(PID_FILE.read_bytes().strip())
    children = Path(f"/proc/{parent}/task/{parent}/children").read_bytes()
    result = set()
    for child in map(int, children.split()):
        try:
            title = Path(f"/proc/{child}/cmdline").read_bytes()
            if title.startswith(b"nginx: worker process\x00"):
                result.add(child)
        except (FileNotFoundError, ProcessLookupError):
            # 读取进程列表和命令行之间，正在退出的 worker 可能已被回收。
            continue
    return result


def legacy_probe(expected=None, cleanup=False):
    path = STATE / "verify.sock"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return expected is None
    if not stat.S_ISSOCK(info.st_mode):
        raise Failure("Unsafe legacy socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(0.4)
        try:
            client.connect(str(path))
        except FileNotFoundError:
            return expected is None
        except ConnectionRefusedError:
            if cleanup and os.path.samestat(info, path.lstat()):
                path.unlink()
                sync_dir(STATE)
            return expected is None
        if expected is None:
            return False
        client.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        with http.client.HTTPResponse(client) as response:
            response.begin()
            return response.status == 200 and response.read(33) == expected


def marker(data):
    pattern = rb'access_log "' + re.escape(os.fsencode(STATE / "verify-")) + rb'([a-f0-9]{32})" combined if=0;'
    match = re.search(pattern, data or b"")
    return match[1] if match else None


def probe_matches(expected):
    # 只有成功切换配置的主进程才会持有这一代的空日志文件，nginx -t 的进程不计。
    pid = int(PID_FILE.read_bytes().strip())
    active = set()
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = Path(os.readlink(entry))
        except FileNotFoundError:
            continue
        if target.parent == STATE and re.fullmatch(r"verify-[0-9a-f]{32}(?: \(deleted\))?", target.name):
            active.add(os.fsencode(target.name[7:]))
    if expected and marker(read(LIVE)) is None:
        return not active and legacy_probe(expected)
    return active == ({expected} if expected else set()) and legacy_probe()


def reload_nginx():
    if not service_running():
        return
    data = read(LIVE)
    expected = marker(data)
    if expected is None:
        match = re.search(rb'^    return 200 "([a-f0-9]{32})";$', data or b"", re.M)
        expected = match[1] if match else None
    master = master_identity()
    previous = workers()
    deadline = time.monotonic() + 10
    while not previous or workers() != previous:
        if time.monotonic() >= deadline:
            raise Failure("Nginx workers are not stable")
        time.sleep(0.1)
        previous = workers()
    if master_identity() != master:
        raise Failure("Nginx master changed before reload")
    command("/usr/bin/systemctl", "reload", "nginx.service")
    stable = None
    while time.monotonic() < deadline:
        time.sleep(0.1)
        if master_identity() != master:
            raise Failure("Nginx master changed during reload")
        current = workers()
        if current and current.isdisjoint(previous):
            try:
                if probe_matches(expected):
                    if current == stable and master_identity() == master:
                        return
                    stable = current
                    continue
            except (OSError, http.client.HTTPException):
                pass
        stable = None
    raise Failure("Nginx reload could not be verified")


def reload_on_remove():
    if service_running():
        reload_nginx()


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def digest(data):
    return hashlib.sha256(data).hexdigest().encode("ascii") if data is not None else None


def staged(folder, data):
    tmp = folder / (".nginxproxy-" + secrets.token_hex(16) + ".tmp")
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return tmp


def replace(path, data):
    # 状态文件只在持有部署锁时更新。目录也需落盘，保证断电后的提交顺序。
    if data is None:
        path.unlink(missing_ok=True)
    else:
        os.replace(staged(path.parent, data), path)
    sync_dir(path.parent)


def check_live(expected):
    if read(LIVE) != expected:
        raise Failure("Unmanaged or externally changed file")


def rename(source, target, exchange=False):
    # Debian Linux 的 RENAME_NOREPLACE / RENAME_EXCHANGE，保留同时写入的外部文件。
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    if renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 2 if exchange else 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def install(expected, data):
    check_live(expected)
    if expected == data:
        return
    if data is None:
        tmp = LIVE.parent / (".nginxproxy-" + secrets.token_hex(16) + ".tmp")
        rename(LIVE, tmp)
    else:
        tmp = staged(LIVE.parent, data)
        try:
            rename(tmp, LIVE, exchange=expected is not None)
        except OSError as error:
            if read(tmp) == data:
                tmp.unlink()
            raise Failure("Unable to atomically install configuration") from error
    if expected is not None:
        try:
            check_live(data)
            if read(tmp) != expected:
                raise Failure("Configuration externally changed during switch")
        except BaseException:
            # 不丢弃原子交换得到的未知内容。若目标又变化，保留双方供人工核对。
            check_live(data)
            rename(tmp, LIVE, exchange=data is not None)
            if data is not None and read(tmp) == data:
                tmp.unlink()
            sync_dir(LIVE.parent)
            raise
        tmp.unlink()
    sync_dir(LIVE.parent)
    check_live(data)


def verify(data, run, reload_service):
    check_live(data)
    run(NGINX, "-t")
    check_live(data)
    if reload_service is not None:
        reload_service()
        check_live(data)


def recover(run=command, reload_service=reload_nginx):
    """持部署锁调用。active 是提交点，pending 只证明候选文件归属。"""
    pending = STATE / "pending.sha256"
    target = read(pending)
    if target is None:
        return
    if target != b"absent" and not re.fullmatch(b"[0-9a-f]{64}", target):
        raise Failure("Invalid pending digest")
    stamp = STATE / "active.sha256"
    active = read(stamp)
    current = read(LIVE)
    if current is None and target == b"absent":
        # 删除已落盘，所有入口都先确认重载。即使随后读取模型失败也不能重开旧入口。
        verify(None, run, reload_service)
        replace(stamp, None)
        replace(pending, None)
        return
    if digest(current) != active:
        if (digest(current) or b"absent") != target:
            raise Failure("Interrupted update; configuration externally changed")
        old = read(STATE / "previous") if active is not None else None
        if digest(old) != active:
            raise Failure("Interrupted update; rollback backup missing or changed")
    else:
        # 可能在切换前、回滚中，或已提交但尚未清除 pending。
        old = current
    install(current, old)
    verify(old, run, reload_service)
    replace(pending, None)


def switch(candidate, ports, run=command, reload_service=reload_nginx):
    stamp = STATE / "active.sha256"
    pending = STATE / "pending.sha256"
    if (reload_service in (reload_nginx, reload_on_remove)
            and (candidate is not None or stamp.exists() or pending.exists())):
        # 切换前排除独立运行的进程，重载前再次核对服务状态。
        service_running()
    legacy_probe(cleanup=True)
    recover(run, reload_service)
    active = read(stamp)
    if candidate is None and active is None:
        # 安装前就存在的同名站点不属于插件，卸载不得触碰。
        return
    old = read(LIVE)
    if active != digest(old):
        raise Failure("Unmanaged or externally changed file")
    if candidate is not None:
        try:
            dump = run(NGINX, "-T")
        except Failure:
            if old is None:
                raise
            # 旧站点可能引用已失效的证书。新文件仍须通过语法、包含和冲突检查。
            dump = None
        check_live(old)
        if dump is not None:
            validate(dump, old, candidate, ports)
    replace(STATE / "previous", old)
    replace(pending, digest(candidate) or b"absent")
    # 交换时若发现其他写入者，不应把对方创建的文件当成自己的候选文件回退。
    install(old, candidate)
    attempted = False
    try:
        verify(candidate, run, None)
        if candidate is not None:
            validate(run(NGINX, "-T"), candidate, candidate, ports)
        check_live(candidate)
        attempted = True
        reload_service()
        check_live(candidate)
    except BaseException as error:
        # 不能在检查、重载或回退期间覆盖管理员的新版本。
        check_live(candidate)
        try:
            install(candidate, old)
            verify(old, run, reload_service if attempted else None)
            replace(pending, None)
        except BaseException:
            raise Failure("Rollback verification failed; inspect Nginx locally") from None
        raise Failure("Apply failed; previous configuration restored") from error
    replace(stamp, digest(candidate))
    replace(pending, None)


def prepare_directories():
    if not STATE.exists():
        STATE.mkdir(mode=0o700, exist_ok=True)
        sync_dir(STATE.parent)
    for folder in (STATE, LIVE.parent):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != ROOT_UID or info.st_mode & 0o022:
            raise Failure("Unsafe configuration directory")
    # 早期版本以 0755 创建目录，仅对 root 所有、非组/其他可写的真目录收紧权限。
    if STATE.stat().st_mode & 0o077:
        STATE.chmod(0o700)
        sync_dir(STATE)
    for name in ("lock", "previous", "pending.sha256", "active.sha256"):
        path = STATE / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != ROOT_UID or info.st_mode & 0o022):
            raise Failure("Unsafe state file")


def cleanup_staging():
    # 交换后中断可能留下原文件，只有能由本次事务或已提交备份证明归属的才删除。
    known = {read(STATE / "active.sha256"), read(STATE / "pending.sha256"),
             digest(read(STATE / "previous"))} - {None}
    changed = False
    for path in LIVE.parent.glob(".nginxproxy-*.tmp"):
        if not re.fullmatch(r"\.nginxproxy-[0-9a-f]{32}\.tmp", path.name):
            continue
        info = path.lstat()
        if (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == ROOT_UID
                and digest(read(path)) in known and os.path.samestat(info, path.lstat())):
            path.unlink()
            changed = True
        else:
            print("nginxproxy: retained unrecognized staging file in", LIVE.parent, file=sys.stderr)
    if changed:
        sync_dir(LIVE.parent)


def cleanup():
    # 未提交时保留两代标记和备份，供下次恢复核对。
    if read(STATE / "pending.sha256") is not None:
        return
    active = read(STATE / "active.sha256")
    data = read(LIVE) if active is not None else None
    if digest(data) != active:
        return
    keep = marker(data)
    for path in STATE.iterdir():
        if re.fullmatch(r"verify-[0-9a-f]{32}", path.name) and os.fsencode(path.name[7:]) != keep:
            if read(path) == b"":
                path.unlink()
        if re.fullmatch(r"\.nginxproxy-[0-9a-f]{32}\.tmp", path.name):
            read(path)
            path.unlink()
    sync_dir(STATE)


@contextmanager
def locked():
    prepare_directories()
    fd = os.open(STATE / "lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not os.path.samestat(os.fstat(fd), (STATE / "lock").lstat()):
            raise Failure("Deployment lock changed")
        legacy_probe(cleanup=True)
        cleanup_staging()
        try:
            yield
        finally:
            cleanup()


def main(action):
    os.umask(0o077)
    with locked():
        # 导入向导在同一把锁内直接使用 switch，只有外部入口需要阻止重入。
        if os.path.lexists(STATE / "import.pending"):
            raise Failure("Interrupted import; recover the import before deployment or removal")
        if action == "remove":
            switch(None, set(), reload_service=reload_on_remove)
        elif action == "apply":
            if (STATE / "pending.sha256").exists():
                service_running()
                recover()
            plan = json.loads(command("/usr/bin/php8.4", "-c", "/etc/openmediavault", "-d", "display_errors=stderr",
                                      str(BASE / "plan.php")))
            interfaces = json.loads(command("/usr/sbin/ip", "-j", "address"))
            local = {a["local"] for entry in interfaces for a in entry["addr_info"]}
            candidate = render(plan, local)
            switch(candidate, {item["port"] for item in plan["listeners"]})
            for site in plan["sites"]:
                if site["origin"]["ip"] is None:
                    syslog.syslog(syslog.LOG_WARNING, "nginxproxy: upstream DNS unavailable, "
                                  f"serving 503 for site {site['uuid']}")
        else:
            raise Failure("Expected apply or remove")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Failure as error:
        sys.exit(str(error))
    except Exception:
        sys.exit("Proxy deployment failed; check model, DNS, permissions and service status")
