# SPDX-License-Identifier: GPL-3.0-only
"""用上游生成器检查清单，仅在解包目录内生成 JSON。"""
import io
import json
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

api = Path(".work/api/usr").resolve()
sys.path.insert(0, str(api / "lib/python3/dist-packages"))
directory = Path(sys.argv[1]).resolve()
assert directory.parent == Path(".work").resolve()
root = directory / "usr/share/openmediavault"
original = open


def isolated_open(filename, *args, **kwargs):
    if str(filename) == "/etc/default/openmediavault":
        return io.StringIO("")
    return original(filename, *args, **kwargs)


with patch("builtins.open", isolated_open), patch("shutil.chown"), patch("syslog.syslog"):
    import openmediavault as omv
    app = runpy.run_path(str(api / "sbin/omv-mkworkbench"))
    for key in ["navigation", "route", "component"]:
        prefix = f"OMV_WORKBENCH_{key.upper()}_CONFIG"
        omv.setenv(prefix + "_DIR", str(root / "workbench" / f"{key}.d"))
        omv.setenv(prefix + "_ASSETS_FILE", str(directory / f"{key}.json"))
    omv.setenv("OMV_I18N_LOCALE_DIR", str(root / "locale"))
    omv.setenv("OMV_WORKBENCH_I18N_ASSETS_DIR", str(directory))
    for task in ["navigation", "route", "i18n"]:
        app["cli"].main(args=[task], standalone_mode=False)


def load(name):
    return json.loads((directory / f"{name}.json").read_text(encoding="utf-8-sig"))


routes = {route["url"]: route for route in load("route")}
assert len(routes) == 4
assert routes["/services/nginxproxy/copy/:sourceuuid"]["editing"]
assert load("zh_CN")["Allow all"] == "全部允许"
assert load("zh_CN")["Inbound HTTPS certificate"] == "入站 HTTPS 证书"
assert load("zh_CN")[load("navigation")[0]["text"]] == "Nginx 反向代理"
print("OMV Workbench OK")
