# SPDX-License-Identifier: GPL-3.0-only
"""只复制显式列出的普通文件，构建无本机身份信息的二进制包。"""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

PACKAGE = "openmediavault-nginxproxy"
VERSION = "8.1.2"
# 每次发布更新此时间。Salt 的 roots 文件服务根据 mtime 判断是否复用状态文件。
RELEASE_EPOCH = 1798566000
OMV = "usr/share/openmediavault"
DOC = f"usr/share/doc/{PACKAGE}"
FILES = {
    "debian/control": "DEBIAN/control",
    "debian/triggers": "DEBIAN/triggers",
    "debian/prerm": "DEBIAN/prerm",
    "debian/postrm": "DEBIAN/postrm",
    "debian/copyright": f"{DOC}/copyright",
    "LICENSE": f"{DOC}/LICENSE",
    "README.md": f"{DOC}/README.md",
    "docs/IMPORT.md": f"{DOC}/docs/IMPORT.md",
    "src/listeners.py": f"{OMV}/nginxproxy/listeners.py",
    "src/import_wizard.py": f"{OMV}/nginxproxy/import_wizard.py",
    "src/import_scan.py": f"{OMV}/nginxproxy/import_scan.py",
    "docs/AUDIT.md": f"{DOC}/docs/AUDIT.md",
    "src/Policy.php": f"{OMV}/nginxproxy/Policy.php",
    "src/plan.php": f"{OMV}/nginxproxy/plan.php",
    "src/deploy.py": f"{OMV}/nginxproxy/deploy.py",
    "src/site.conf.j2": f"{OMV}/nginxproxy/site.conf.j2",
    "src/conf.service.nginxproxy.site.json": f"{OMV}/datamodels/conf.service.nginxproxy.site.json",
    "src/rpc/nginxproxy.inc": f"{OMV}/engined/rpc/nginxproxy.inc",
    "src/module/nginxproxy.inc": f"{OMV}/engined/module/nginxproxy.inc",
    "src/zh_CN.po": f"{OMV}/locale/zh_CN/{PACKAGE}.po",
    "src/salt/init.sls": "srv/salt/omv/deploy/nginxproxy/init.sls",
}
for item in (
    "component.d/nginxproxy-form.yaml", "component.d/nginxproxy-sites.yaml",
    "navigation.d/services.nginxproxy.yaml", "route.d/services.nginxproxy.yaml",
    "route.d/services.nginxproxy.create.yaml", "route.d/services.nginxproxy.edit.yaml", "route.d/services.nginxproxy.copy.yaml",
):
    FILES["src/workbench/" + item] = f"{OMV}/workbench/{item}"
ARTIFACT = Path("dist") / f"{PACKAGE}_{VERSION}_all.deb"
LICENSE_HASH = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
LICENSE_ID = "GPL-3.0-only"


def build():
    os.umask(0o022)
    license_data = Path("LICENSE").read_bytes()
    if hashlib.sha256(license_data).hexdigest() != LICENSE_HASH:
        raise ValueError("GPLv3 text mismatch")
    notice = Path("debian/copyright").read_text(encoding="utf-8")
    if f"SPDX-License-Identifier: {LICENSE_ID}" not in notice.splitlines() or f"/{DOC}/LICENSE" not in notice:
        raise ValueError("Debian copyright mismatch")
    ARTIFACT.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ARTIFACT.parent) as tmp:
        root = Path(tmp) / "root"
        for source, target in FILES.items():
            path = Path(source)
            if not path.is_file() or path.resolve() != path.absolute():
                raise ValueError(source)
            dest = root / target
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            data.decode("utf-8")
            dest.write_bytes(data)
            dest.chmod(0o755 if target in ("DEBIAN/prerm", "DEBIAN/postrm") else 0o644)
        for item in [root, *root.rglob("*")]:
            os.utime(item, (RELEASE_EPOCH, RELEASE_EPOCH))
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(RELEASE_EPOCH))
        output = Path(tmp) / ARTIFACT.name
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, output],
                       check=True, env=env)
        output.replace(ARTIFACT)
    print(hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(), ARTIFACT)


if __name__ == "__main__":
    build()
