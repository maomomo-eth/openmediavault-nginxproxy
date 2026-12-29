# 验证、隐私和许可记录

## 审查结论

插件 8.1.0 的源码、文档、构建脚本和测试使用 [GNU 通用公共许可证第 3 版](../LICENSE)（`GPL-3.0-only`）。PHP 模块和 RPC 类直接继承 OMV 类，部署辅助程序也加载 OMV 库。插件与 OMV 主体采用相同版本的许可，未添加特定主体或用途限制。

仓库与安装包中的 `LICENSE` 均使用 Debian 的 `/usr/share/common-licenses/GPL-3` 原文，SHA-256 为 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`。包内 `copyright` 包含插件署名、许可声明和全文位置。构建时检查许可与声明，解包后逐字节核对文件和包元数据。

按 [OMV 8 插件文档](https://docs.openmediavault.org/en/8.x/development/plugins.html)独立实现，未打包 OMV 代码、模板、图标、第三方翻译或库。导航按名称引用宿主图标。

### 发布前检查

1. 版权署名与包维护者为 maomomo.eth，公开联系邮箱见 [README](../README.md)。接受后续贡献时核对署名与授权。
2. 提供安装包下载时，在同一位置免费提供匹配版本的完整对应源码，包括构建和安装脚本，保留版权、许可和免责说明。参见 [GPLv3 第 4 至 6 节](https://spdx.org/licenses/GPL-3.0-only.html)。
3. 若分发生成的 Workbench 清单、翻译、第三方组件或整机镜像，另行核对相应版本的许可、署名、商标和源码义务。发布前完成隔离虚拟机验收和隐私复核。

## 来源、版本与义务

下列版本为本次核对的上游快照或 Debian 13 参考版本。实际依赖范围以 `debian/control` 为准。仅依赖系统组件，第三方署名及特殊文件例外保留在上游原文与系统的 `/usr/share/doc/<包名>/copyright` 中。表内列出主要许可和如另行再分发时需关注的义务。

| 组件与来源 | 核对版本 | 主要许可、署名及分发关注项 |
| --- | --- | --- |
| [OMV](https://github.com/openmediavault/openmediavault/blob/master/deb/openmediavault/debian/copyright) 引擎、模型、Workbench | 8.9.7-1 | GPL 第 3 版，保留上游声明，适用时按同许可提供对应源码，另查素材例外 |
| [OMV Salt 包](https://github.com/openmediavault/openmediavault/blob/master/deb/openmediavault-salt/debian/copyright) 与 [Salt](https://github.com/saltstack/salt/blob/v3008.0/LICENSE) | 8.1.0 与 3008.0 | 包装层为 GPL 第 3 版，Salt 主体为 Apache 2.0，保留许可和适用的 NOTICE，注明修改及子组件例外 |
| [Nginx](https://nginx.org/LICENSE) | 1.26.3-3+deb13u12 | BSD 两条款，源码及二进制随附版权、条件与免责，模块另查 |
| [PHP CLI](https://packages.debian.org/trixie/php8.4-cli) | 8.4.29-1~deb13u1 | 所查 Debian 包主体为 PHP License 3.01，保留声明、致谢与命名限制，Zend 和扩展另计 |
| [Python](https://docs.python.org/3.13/license.html) 与 [Jinja](https://github.com/pallets/jinja/blob/main/LICENSE.txt) | 3.13 与 3.1.6-1 | PSF 第 2 版及历史条款、BSD 三条款，保留声明、免责及变更说明，禁止暗示背书 |
| [系统证书包](https://packages.debian.org/trixie/ca-certificates) | 20250419+deb13u1 | 工具涉及 GPL 第 2 版或后续版本，证书数据涉及 MPL 2.0，分别保留声明并核对源码义务 |
| [iproute2](https://packages.debian.org/trixie/iproute2) 与 [systemd](https://packages.debian.org/trixie/systemd) | 6.15.0-1 与 257.13-1~deb13u1 | 主体为 GPL 第 2 版与 LGPL 2.1 或后续版本，独立命令调用，另行分发需保留声明并履行适用源码与重新链接义务 |

### 构建与验证工具

工具未随包分发。下表记录所用版本及主体许可，署名以对应版本自带的许可和版权文件为准。若分发构建环境，需另外核对各文件例外、间接依赖、系统库及其再分发要求。

| 来源 | 所用版本 | 主体许可与分发关注项 |
| --- | --- | --- |
| [GNU Make](https://www.gnu.org/software/make/)、[dpkg-deb](https://packages.debian.org/trixie/dpkg)、[Git](https://git-scm.com/)、[GNU gettext](https://www.gnu.org/software/gettext/) | 4.3、1.22.6、2.43.0、0.23.1 | Make 和 gettext 工具适用 GPL 第 3 版或后续版本，dpkg 主体为 GPL 第 2 版或后续版本，Git 主体为 GPL 第 2 版。保留声明并按各自条件提供对应源码 |
| [OpenSSL](https://openssl-library.org/source/license/)、[uv](https://github.com/astral-sh/uv) | 3.0.13、0.11.32 | 前者为 Apache 2.0，后者可选 Apache 2.0 或 MIT。保留适用声明及许可 |
| [PyYAML](https://pypi.org/project/PyYAML/)、[polib](https://pypi.org/project/polib/)、[natsort](https://pypi.org/project/natsort/)、[Click](https://pypi.org/project/click/) | 6.0.1 和 6.0.5、1.2.0、8.4.0、8.5.1 | 前三者为 MIT，Click 为 BSD 三条款。保留版权、许可和免责，遵守背书限制 |
| [Node.js](https://github.com/nodejs/node/blob/v22.23.1/LICENSE)、[markdownlint-cli2](https://www.npmjs.com/package/markdownlint-cli2)、[lint-md](https://www.npmjs.com/package/@lint-md/cli) | 22.23.1、0.24.0、3.0.0 | 主体为 MIT，保留声明及许可。Node.js 所附组件另有条款 |

## 隐私与权限

- 只允许管理员写入。字段固定，端口、域名、IP、上游、证书引用、CIDR 和数值界限在 PHP 校验，部署再次验证。模板使用固定指令，没有命令拼接或自由文本指令入口。配置文件和备份权限为 `0600`。
- 插件通过系统 getent 查询上游地址，已应用的 DNS 故障按站点 UUID 记录警告。重载验证使用私有状态目录中的标记文件和 Nginx 进程信息。插件无遥测、远程更新检查或外部资源加载。运行时可能产生正常 DNS、上游连接及宿主 Nginx、OMV、Salt 的系统日志。管理引擎和部署仍使用宿主特权，未新增 sudo 规则、账号、后台服务或远程接口。
- `scripts/check.py` 检查 Git 可见文件、解包内容和控制脚本，筛查常见个人邮箱、本机路径、私网地址、持久标识、密钥、令牌及日志特征。配合白名单、逐字节比对和人工检查。公开维护邮箱仅允许出现在指定文件的固定声明行中。示例仅使用合成数据。模式检查无法识别所有可能的身份信息。
- 测试私钥只在临时目录生成，用后清理。上游测试副本和缓存放在忽略目录 `.work`，构建输出在 `dist`。禁止直接打包整个工作目录。打包清单外的文件不进入安装包。

## 隔离虚拟机验收计划

复测时按以下步骤操作。只用测试域名、临时证书和合成数据，保留独立控制台。按 [OMV 8 安装指南](https://docs.openmediavault.org/en/8.x/installation/on_debian.html)准备干净的 Debian 13 测试机，使用隔离网络和独立磁盘。另备一个测试上游，返回固定标记并支持 WebSocket。

| 阶段 | 操作和通过条件 |
| --- | --- |
| 基线 | 记录系统、OMV、PHP、Nginx 和 Salt 的实际版本及安装包摘要。验证管理页和独立测试站点均可用，保存配置摘要，关机创建快照 |
| 安装 | 校验 SHA256SUMS，按 README 安装。检查包状态、引擎和 Nginx。管理页正常，未新增活动代理，管理员可见中英文菜单，普通用户不能操作 |
| 生效 | 在浏览器创建、编辑和启停站点，检查保存与应用的区别。应用后检查 Salt、`nginx -t`、systemd 和真实请求。重启后复测站点和管理页 |
| 流量 | 测试 HTTP、HTTPS、证书更新、跳转保留参数、WebSocket 和上传限制。从两个不同源地址验证允许与拒绝。错误上游证书应返回 502，未知域名不能进入代理 |
| 失败恢复 | 验证管理端口冲突被拒绝。在快照保护下用受控测试故障模拟配置检查或重载失败，确认应用报错、旧配置恢复、已有站点及管理页仍可访问 |
| 卸载 | 测试停用、删除、普通卸载和重装。核对普通卸载保留记录，清除仅删除插件记录及状态，其他站点和证书不变。恢复快照后复测基线 |

记录每项结果、响应码和脱敏日志。若要验证升级，应使用不同版本的旧包和新包。相同版本重装只计入重装测试。

## 回归覆盖与边界

- 使用 Debian 13 的 PHP 8.4.29 CLI、Nginx 1.26.3 二进制和本地动态库，Python 3.12 与 Jinja2 3.1.2 渲染。合成数据覆盖非法字段、注入、管理端口、冲突、证书、白名单、TLS 配置、禁用与回滚。Nginx 配置参考[代理模块](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)和[重载接口](https://nginx.org/en/docs/control.html)。
- 隔离测试使用回环传输和随机端口。相同域名两个端口分别返回 403 和 204，未知域名返回 421。合成信任链下，上游证书名称正确时返回 204，名称错误时返回 502。HTTP 跳转返回 308 并保留路径与参数，WebSocket 升级头测试返回 101。真实 HUP 后验证工作进程换代、部署标记、来源策略改变及同批其他站点的 DNS 故障隔离，移除后验证探针停止。模拟部分工作进程替换和探针不匹配，均应拒绝确认重载。配置语法失败和模拟重载失败均恢复旧文件。测试不操作系统服务。
- 另用公开框架运行合成 XML 增删改查、启停、证书引用与更新通知、拒绝不存在的证书、角色拒绝、生成部署数据及官方 Workbench 导航、路由、翻译生成。用包内清除脚本的 PHP 片段验证删除两个插件站点后保留其他服务和证书。模拟 UUID 命令和文件归属，屏蔽宿主默认配置。复现时将 [OMV 源码](https://github.com/openmediavault/openmediavault/tree/master/deb/openmediavault)对应版本中的 `usr` 放入 `.work/api/`，将 Debian 13 的 PHP 8.4 CLI、common、xml 和 mbstring 软件包解至 `.work/tools/`，再运行 `make omv`。仅用于隔离测试，不纳入源码或安装包。
- 已在 Debian 13 和 OMV 8.9.6 隔离主机验证安装、升级、Salt 部署、systemd 重载、浏览器创建站点、测试证书轮换和重启。测试中发现 Salt 参数重复、跨版本时间戳相同导致缓存未刷新及列表列宽重叠。停机卸载也应覆盖语法检查重新创建空 PID 文件的情况。每次发布须用最终安装包复测。部署事务依赖 Linux 的 `renameat2`、支持目录同步的本地文件系统和管理员对主进程 `/proc` 文件描述符的读取权限。中断重试须覆盖已撤下的站点、待恢复旧上游与管理端口的冲突、导入时命名上游和 DNS 同名这三种情况。WebSocket 长连接、真实外部证书链、资源压力与并发外部改写仍需另行验收。端口预检只覆盖可识别的监听，不能代替系统级端口检查。部署锁不约束其他管理员或软件，断电或强制终止可能需要人工恢复。
