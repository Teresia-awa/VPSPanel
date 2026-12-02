# VPSPanel · VPS 代理管理面板

VPSPanel 是一个中文 Windows 桌面程序，用来管理自己 Linux VPS 上的代理出口、网站分流和带宽。桌面端通过 SSH 读取配置、编辑草稿和发布变更。Xray 负责协议传输，VPS 上常驻的 Relay 负责按规则选择出口和限速。关闭面板或电脑后，已发布的规则继续生效。

本文对应 **桌面端 v1.2.0、Relay 1.6.0 和 Xray 26.10.31**。下载预编译程序时，请核对发布标签。如果下载页仍显示 v1.1.0，可先按下方「从源码构建」步骤体验本页功能。[GitHub Releases](https://github.com/Teresia-awa/VPSPanel/releases)

![浅色首页的离线演示：实时上下行速率、活跃连接、各出口健康分、权重和新连接占比](docs/screenshots/overview-light.png)

## 安装与首次使用

### 1. 在 Windows 上打开面板

1. 在 64 位 Windows 电脑上安装 **.NET 10 桌面运行时**。在微软页面找到 **.NET Desktop Runtime 10.0**，选择 **Windows → x64**。[微软官方下载](https://dotnet.microsoft.com/zh-cn/download/dotnet/10.0)
2. 下载 Windows 桌面包，把 ZIP **全部解压**到一个固定文件夹。保留其中的 DLL 和其他配套文件。[下载 Windows x64 桌面包](https://github.com/Teresia-awa/VPSPanel/releases/latest/download/VPSPanel-Desktop-win-x64.zip)
3. 打开解压后的文件夹，双击 **`VPSPanel.Desktop.exe`**。想先熟悉界面，可以双击同目录的 **`本地演示.cmd`**，用虚构数据体验各页面。

从 v1.2.0 起，打开「设置 → 软件更新 → 检查更新」可查看新版日志、下载并校验桌面包。确认安装后，面板关闭并由更新程序替换文件。新版启动失败时自动恢复旧版。无法直连 GitHub 时，可把桌面 ZIP 和同一版的 `SHA256SUMS.txt` 放在一起，选择「导入本地桌面 ZIP」。

### 2. 按需准备 Linux VPS 的离线安装材料

只读查看 VPS 配置只需桌面包。接管主机、升级 Relay、从零部署或导出自包含备份时，先查看「设置」里的 Linux 材料状态。正式版会识别程序同目录下有效的 `recovery-assets`。缺少材料或版本落后时，可在设置页或运维向导完成以下任一操作。

- 选择「自动下载 Linux 材料包」，程序通过系统代理访问 GitHub Releases，校验后存入本机受管缓存。
- 离线使用时，下载同一版的 Linux ZIP 和 `SHA256SUMS.txt`，选择「导入本地 ZIP」。面板会核对 ZIP 及包内 Xray、Relay 和两份 Geo 数据的 SHA-256，然后解压。[Linux 材料包与校验清单](https://github.com/Teresia-awa/VPSPanel/releases/latest)

要把自己的配置迁到新 VPS，先用面板导出加密的 **`.vpspack`**。已有该文件和口令时，在「备份与迁移」中选择它并填写新机的 SSH 登录信息即可。程序会从恢复包取出安装件和配置，通过 SFTP 传到新机。完整恢复条件见下文「备份与更换 VPS」。

### 3. 首次连接自己的 VPS

在首页点击「SSH 连接」。已有 OpenSSH 别名就选「SSH 别名」，也可选「主机直连」，填写主机 IP 或域名、SSH 端口、用户名和实际的 systemd 服务名，用密码或本地私钥登录。首次直连时，从 VPS 控制台等可信渠道核对主机指纹，然后确认信任。点击「只读读取配置」，看到 Xray 版本和入口、出口、路由快照即已连通。已接管的主机还可以读取 Relay 统计和预览发布。

只读检查会根据主机状态显示对应入口。

| 检查结果 | 接下来可以做什么 |
| --- | --- |
| 空白 Linux x86_64 主机 | 选择「从零初始化 Xray + Relay」，核对机房地区、监听端口和 REALITY 参数，完成后复制客户端链接。已有备份可选「使用已有 .vpspack 恢复迁移」。 |
| 已运行 Xray，尚未安装 Relay | 「一键安全接管」通过独立的 systemd drop-in 启用托管配置，保留原始配置。切换时 Xray 会短暂重启。 |
| Relay 低于面板目标版本 | 「升级远端 Relay」备份旧程序、校验并替换二进制，重启 Relay 后验证版本和连续健康采样。经过 Relay 的连接可能短暂中断，Xray 继续运行。 |
| Relay 已是目标版本 | 直接查看健康状态和流量，或编辑本机草稿。 |

接管和升级都有独立的 5 分钟回滚看门狗。标准升级要求所有已启用的出口通过连续健康采样，已有出口探测失败也可能触发回滚。

<details>
<summary>校验下载文件或从源码构建（可选）</summary>

若要核对下载完整性，在 ZIP 所在目录打开 PowerShell，运行下列命令，将结果与同一版的校验清单比较。[最新正式版与 SHA-256 清单](https://github.com/Teresia-awa/VPSPanel/releases/latest)

```powershell
Get-FileHash .\VPSPanel-Desktop-win-x64.zip -Algorithm SHA256
Get-FileHash .\VPSPanel-Recovery-linux-x64.zip -Algorithm SHA256
```

开发者可在 Windows 安装 Git 和 .NET 10 SDK，克隆仓库后双击根目录的「构建与测试.cmd」。首次还原依赖需要联网。双击「本地演示.cmd」可启动演示。要生成正式程序，在仓库根目录运行以下命令，输出在 `publish/desktop/`。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\publish-desktop.ps1
```

</details>

## 面板里的功能

| 页面 | 可以做什么 |
| --- | --- |
| 首页 | 查看最近的只读快照、各出口健康与延迟、活跃连接、上下行速率和近期新连接分配比例。使用「刷新」核对当前状态。 |
| 出口管理 | 支持 VLESS、HY2、Trojan、VMess、Shadowsocks、SOCKS5 和 HTTP 出口。可手动录入，也可用「批量导入链接」预览本地剪贴板或 Base64 内容。可维护连接域名、TLS 名称和多个备用域名，启停、删除出口，设置每个方向的带宽上限。规则按稳定 ID 引用出口，修改显示名或切换备用域名后仍沿用原绑定。 |
| 分流规则 | 管理网站规则、规则集、顺序和未命中默认动作。在「测试目标」输入域名或 IP，可结合快照查看命中规则、预计出口和 DNS 路径。 |
| DNS 与智能分流 | 选择自动分摊与固定出口故障策略、设置整体限速、编辑代理和直连两栏 DoH。 |
| 备份与迁移 | 生成加密、自包含的恢复包，离线校验完整性，并通过 SSH/SFTP 恢复到另一台兼容 VPS。页面保留最近操作和验证结果。 |
| 设置 | 切换浅色、深色或跟随系统，查看当前数据目录，检查桌面更新，准备 Linux 离线材料。 |

### 批量导入出口

在「出口管理」点「批量导入链接」，或按 **Ctrl+V**。可粘贴单条链接、多行混合文本或一整段 Base64 订阅内容，解析全程在本机完成。预览中的绿色项目可直接导入，黄色项目可核对提示后勾选，红色项目会跳过。点击「导入勾选项」后，可在草稿中改名、设置限速和备用域名。

![批量导入预览，用虚构地址展示可导入、明文传输提醒和不支持协议三种结果](docs/screenshots/batch-import-dark.png)

### 分流与限速怎样生效

规则集保存一组匹配条件，网站规则决定匹配后的动作。举例说，可以用一条规则让整个 `.cn` 后缀直连，再把仅匹配 `example.cn` 的指定出口规则放在它前面。未命中的目标使用「分流规则」右上角选择的默认动作，可选中转 VPS 直连、某个已配置出口或自动分摊。

在「DNS 与智能分流」选择「低延迟优先」或「均衡负载」。前者默认优先分配给绝对延迟低的健康线路，后者会让多条线路分担更多新连接。两种策略都会根据线路相对自身基线的延迟升幅、近期失败率、活跃会话数和平滑吞吐调整权重。可以在首页对照「权重」和实际的「新连接占比」观察效果。

同一主域或目标 IP 的新 TCP、UDP 会话优先复用原出口，粘性有效期自最近一次使用起延长 10 分钟。原出口失效时重新选路，仍健康时则等备选线路持续占优再切换。已建立的会话沿用原出口。连续两次失败会熔断，连续两次成功后逐步恢复权重。全部上游失效时，自动分摊拒绝新连接。明确绑定出口的规则则遵循「出口不可用时」的设置。

![深色分流规则页：以虚构域名测试命中规则，核对绑定出口和预计 DNS 路径](docs/screenshots/rules-dark.png)

限速默认关闭。启用后，每个出口和中转机整体都可以分别设置上传、下载 Mbps 上限，新旧连接共享相应方向的额度。单条大下载要限制带宽时，应设置下载上限。

### 加密 DNS 怎样生效

在「DNS 与智能分流 → DoH 解析器」选择「面板托管加密 DNS（推荐）」，每行填写一个以 IP 为主机名的地址。右栏可用「大陆机房默认」或「海外机房默认」快速填入，也可以手动编辑。点击「保存 DNS 草稿」，核对差异并应用后生效。

| 用途 | 解析路径与预设 |
| --- | --- |
| 代理流量 DoH | 使用 `https://`。Relay 将代理 DNS 查询交给健康上游，可选 Cloudflare 或 Google 预设。全部上游失效时固定拒绝解析（Fail-Closed）。 |
| 直连与节点引导 DoH | 使用 `https+local://`，从中转机直接发出。国内中转预设为阿里、腾讯，海外中转预设为 Cloudflare、Google。直连规则域名、上游连接域名及备用域名均使用这一栏。 |

新增出口、改连接域名或切换备用域名并应用后，面板自动刷新引导域名绑定。Relay 的直连健康检查与出口预检按顺序尝试直连栏中的解析器，并验证 HTTPS 证书。上游健康检查经相应上游链路完成。即使全部上游失效，直连解析与上游重连仍可工作。托管模式下没有明文 DNS 回退，也不会将代理查询改走直连。

![深色 DNS 与智能分流页，两栏输入框中的文档保留 IP 仅用于说明填写格式](docs/screenshots/dns-dark.png)

选择「沿用服务器原有 DNS」并应用，会恢复 Xray 原有的 DNS 配置。这两种模式均不修改宿主机的系统 DNS。

### 以切换备用域名为例

1. 在首页读取已接管 VPS 的配置。在「出口管理」选中原出口，选择备用域名，点击「选作连接域名」。TLS 名称按上游提供的参数填写。
2. 点击「预检 / 探活」，检查 DNS、协议握手、代理请求三项结果。通过后点「保存本地草稿」。此时新域名保存在电脑上。
3. 点击底部变更条的「预览差异并应用」，核对**全部草稿变更**，再确认应用。Relay 静态校验配置、验证候选线路并持久化。成功后新连接使用新域名，旧会话排空。TCP 空闲期限为 5 分钟、UDP 为 2 分钟，最长排空 30 分钟。
4. 查看发布回执。若连接中断，可以点「核对上次应用」继续查询。发布失败时核对上一版状态，保留草稿以便修改。切换后可发起一条新连接，并在首页刷新出口状态和流量。

## 备份与更换 VPS

在「备份与迁移」选择离线安装材料目录、导出位置，输入并确认口令。备份包包含入口身份、上游凭据、备用域名、规则及顺序、启停状态、限速设置、Geo 数据和匹配的 Xray、Relay。程序使用 scrypt 派生密钥并以 AES-256-GCM 加密，导出后会重新解密校验清单和各文件的 SHA-256。请把备份包和口令分开保管。

已接管主机（含从备份恢复的主机）导出时使用**当前生效的托管 Xray 配置**作为底稿，保留仍在使用的自定义入口和前置路由。历史原件继续作为冷备份，曾经移除的入口不会随恢复重新出现。尚未接管的主机仍从原配置导出。导出托管底稿请使用本版离线材料包；新版仍可读取 v1.0.0 导出的 `.vpspack`。

源码仓库不分发内核和 Geo 数据。从源码构建且需要导出备份时，在可运行目标 Linux 二进制的 WSL 环境中准备匹配版本的 Xray 和两个 Geo 文件，再在 Windows 执行以下示例。路径换成自己的材料位置。脚本默认使用 Ubuntu 和 linux-x64。

```powershell
.\scripts\prepare-recovery-assets.ps1 -Xray .\materials\xray -GeoDirectory .\materials
```

脚本编译并核验 Relay，默认把清单与安装件放入 `%LOCALAPPDATA%\VPSPanel-Dev\recovery-assets\`。可用 `-Destination` 指定输出目录。常规桌面打包从开发缓存收集完整材料，演示打包跳过材料。正式程序优先使用随包完整材料。

恢复时先点「仅校验恢复包」，再选择目标 VPS 的 SSH 登录方式。自动恢复支持同架构、采用 systemd 的 Linux 和普通 TCP VLESS REALITY 用户入口。目标机需有 root 登录、SSH/SFTP、Python 3、util-linux 和 GNU 基础工具。程序上传材料、静态校验、启动并验证线路。原客户端连接旧 IP 时可复制新地址链接，使用自有域名时按提示更新 DNS。最后从实际客户端复测公网入口。SSH 私钥留在本机，新机登录凭据单独指定。

## 项目结构与本机数据

| 目录 | 用途 |
| --- | --- |
| `src/VPSPanel.Desktop` | WPF Fluent 桌面界面 |
| `src/VPSPanel.Core` | SSH、配置与备份、Geo 解析，以及桌面与 Relay 共用的规则引擎 |
| `src/VPSPanel.Relay` | VPS 常驻调度服务，支持 TCP、UDP、双向限速和动态出口切换 |
| `src/VPSPanel.Guard` | 提交前检查暂存内容，推送前检查待发布提交的历史 |
| `tests/`、`scripts/` | 单元测试、隔离线路验收，以及构建和发布脚本 |

独立正式版继续使用 `%LOCALAPPDATA%\VPSPanel\` 保存偏好、连接资料和草稿。记住的直连密码使用当前 Windows 用户的 DPAPI 加密。

| 本地运行方式 | 默认数据目录（位于 `%LOCALAPPDATA%`） | 默认备份目录 |
| --- | --- | --- |
| 独立 Release | `VPSPanel` | 数据目录内的 `backups` |
| 仓库 Debug | `VPSPanel-Dev` | `%LOCALAPPDATA%\VPSPanelBackups-Dev` |
| 双击「本地演示.cmd」 | `VPSPanel-Demo` | 演示目录内的 `backups` |

打开「设置」可查看当前数据目录。Debug、演示和指定目录启动的窗口标题带有 **[DEV]**。命令行 `--data-dir` 优先于环境变量 `VPSPANEL_DATA_DIR`。自定义目录的备份保存在其 `backups` 子目录，演示在指定根下另用 `demo` 子目录。仓库内的 Release 需要指定开发目录才能启动，例如在 PowerShell 中运行：

```powershell
dotnet run --project src/VPSPanel.Desktop -c Release -- --data-dir "$env:LOCALAPPDATA\VPSPanel-Dev"
```

「构建与测试.cmd」启用仓库 Git 钩子。钩子和默认的 Guard 登记命令使用开发登记库，也可通过 `VPSPANEL_DATA_DIR` 选择同一套自定义资料。需要保护的值请在相应登记库中登记。发布目录、私钥、迁移包和运行数据均应保存在版本管理之外。

本仓库源码采用 [MIT 许可](LICENSE)。离线材料和桌面依赖的许可随各自发布包提供。

隔离验证入口见 [SSH 与迁移测试](tests/lab/test-phase2.ps1) 和 [双出口调度测试](tests/lab/test-stage3.ps1)。

## 给 AI Agent 的项目文档

- 开发、测试或部署前，先阅读项目的协作约定和操作权限边界。[AGENTS.md](AGENTS.md)
- 实现或验收功能时，查阅功能规格、数据面设计，以及原机接管与回滚流程。[VPS.md](VPS.md)
