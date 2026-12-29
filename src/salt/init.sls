# SPDX-License-Identifier: GPL-3.0-only
nginxproxy_apply:
  # Salt 的 cmd.run 会自行传入 python_shell，命令固定且不插入任何站点参数。
  cmd.run:
    - name: /usr/bin/python3 -I /usr/share/openmediavault/nginxproxy/deploy.py apply
    - runas: root
    - output_loglevel: quiet
