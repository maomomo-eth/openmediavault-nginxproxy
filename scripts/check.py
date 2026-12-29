# SPDX-License-Identifier: GPL-3.0-only
"""对源码和原样解包结果执行隐私筛查、模式与白名单检查。"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from build import ARTIFACT, FILES, LICENSE_HASH, LICENSE_ID, RELEASE_EPOCH, VERSION

MAINTAINER = "maomomo.eth <maomomo.eth@gmail.com>"
PUBLIC_LINES = {
    "debian/control": f"Maintainer: {MAINTAINER}",
    "README.md": f"维护邮箱为 {MAINTAINER.split()[1]}。",
    "scripts/check.py": f'MAINTAINER = "{MAINTAINER}"',
}

RISKS = re.compile(
    r"/(?:home|Users|root)/[^\s]+|(?:[a-z]:\\Users\\)|"
    r"[\w.+-]+@[\w.-]+\.[a-z]{2,}|"
    r"(?<![\w.])(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"\b(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}|"
    r"\b[\w.-]+\.(?:lan|local|internal|home|corp)\b|"
    r"(?<![a-z])(?:fd|fc)[a-f0-9]{2}:[\da-f:]+|"
    r"\b[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}\b|"
    r"-----BEGIN [A-Z ]+-----|(?:ghp_|github_pat_|sk-)[\w-]{18,}|"
    r"\b(?:token|secret|password|api_key)\s*[:=]\s*['\"][\w-]{8,}|"
    r"\b(?:ssh-rsa|ssh-ed25519)\s+\S{32,}|"
    r"https?://[^/\s]+@|^.*\[(?:notice|emerg|alert|crit)\] \d+#",
    re.I | re.M,
)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def scan(path, source):
    check(path.is_file() and not path.is_symlink(), str(path))
    text = path.read_text(encoding="utf-8-sig")
    check("\0" not in text and path.suffix not in {".key", ".log", ".pem", ".crt"}, str(path))
    for spdx in re.findall(r"SPDX-License-Identifier: ([-.a-zA-Z0-9+]+)", text):
        check(spdx == LICENSE_ID, f"License mismatch in {path.name}")
    for i, line in enumerate(text.splitlines(), 1):
        if line == PUBLIC_LINES.get(source):
            continue
        check(not RISKS.search(line), f"Inspect {path.name} line {i}")


def verify():
    if Path(".git").exists():
        names = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]
        ).decode("utf-8").strip("\0").split("\0")
    else:
        # 发布的源码归档不含 Git 元数据，只略过构建和测试生成的目录。
        names = [str(p) for p in Path(".").rglob("*")
                 if p.parts[0] not in (".work", "dist", "build")
                 and "__pycache__" not in p.parts and (p.is_file() or p.is_symlink())]
    for name in names:
        scan(Path(name), name)
    for name in ("src/zh_CN.po", "README.md", "docs/AUDIT.md", "tests/omv.sh"):
        check(VERSION in Path(name).read_text(encoding="utf-8"), f"Stale version: {name}")
    for name in ("src/import_wizard.py", "src/import_scan.py", "src/listeners.py", "src/deploy.py"):
        check(name in FILES, f"Missing runtime module: {name}")
    with tempfile.TemporaryDirectory(dir="dist") as tmp:
        root = Path(tmp) / "extract"
        subprocess.run(["dpkg-deb", "--raw-extract", ARTIFACT, root], check=True)
        files = list(root.rglob("*"))
        check(not any(f.is_symlink() for f in files), "symlink")
        check({str(f.relative_to(root)) for f in files if f.is_file()} == set(FILES.values()), "manifest")
        for source, target in FILES.items():
            path = root / target
            scan(path, source)
            check(path.read_bytes() == Path(source).read_bytes(), target)
            if target.endswith(".sls"):
                check(path.stat().st_mtime == RELEASE_EPOCH, "Salt state mtime")
            if target.endswith("/LICENSE"):
                check(hashlib.sha256(path.read_bytes()).hexdigest() == LICENSE_HASH, target)
            mode = 0o755 if target in ("DEBIAN/prerm", "DEBIAN/postrm") else 0o644
            check(path.stat().st_mode & 0o7777 == mode, target)
            if mode == 0o755:
                subprocess.run(["sh", "-n", path], check=True)
            if path.suffix in (".php", ".inc"):
                subprocess.run([os.getenv("PHP", "php"), "-n", "-l", path], check=True, capture_output=True)
        for field, expected in [("Version", VERSION), ("Architecture", "all"),
                                ("License", ""), ("Maintainer", MAINTAINER)]:
            value = subprocess.check_output(["dpkg-deb", "-f", ARTIFACT, field]).decode("utf-8").strip()
            check(value == expected, field)
        rows = subprocess.check_output(["dpkg-deb", "-c", ARTIFACT]).decode("utf-8").splitlines()
        check(all(row.split()[1] == "root/root" for row in rows), "ownership")
    print(f"OK: {len(names)} source files, {len(FILES)} package files including control")


if __name__ == "__main__":
    verify()
