#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONUTF8=1 PYTHONIOENCODING=utf-8
api=$PWD/.work/api/usr
tools=$PWD/.work/tools/usr
dir=$(mktemp -d "$PWD/.work/check.XXXXXXXX")
trap 'rm -r -- "$dir"' EXIT
dpkg-deb --raw-extract dist/openmediavault-nginxproxy_8.1.2_all.deb "$dir"
sed -n '/^<?php$/,/^PHP$/ { /^PHP$/!p; }' "$dir/DEBIAN/postrm" > "$dir/purge.php"
# 仅将临时解包副本的导入互斥标记与部署状态路径映射到隔离目录。
sed -i "s|/var/lib/openmediavault-nginxproxy|$dir|g; s|/etc/nginx/conf.d/openmediavault-nginxproxy.conf|$dir/site.conf|g" \
    "$dir/usr/share/openmediavault/engined/rpc/nginxproxy.inc"
for model in rpc.common conf.webadmin conf.system.certificate.ssl; do
    cp "$api/share/openmediavault/datamodels/$model.json" "$dir/usr/share/openmediavault/datamodels/"
done
"$tools/bin/php8.4" -n -d "open_basedir=$PWD" -d "include_path=$api/share/php" \
    -d disable_functions=exec,posix_access -d zend.assertions=1 -d error_reporting=8191 \
    -d "extension_dir=$tools/lib/php/20240924" -d extension=posix -d extension=dom \
    -d extension=mbstring -d extension=sysvsem -d extension=ctype -d extension=gettext \
    -d extension=simplexml -d extension=xml -d extension=iconv tests/omv.php "$dir"
uv run --no-project --python /usr/bin/python3 --with polib==1.2.0 --with natsort==8.4.0 --with click==8.5.1 --with pyyaml==6.0.5 python tests/workbench.py "$dir"
