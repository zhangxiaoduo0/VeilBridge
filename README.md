# VeilBridge

VeilBridge 是运行在本机的 Linux 服务器诊断与操作界面。选择一台通过 SSH 接入的服务器，询问当前进程、资源用量或近期告警。Agent 可按需多轮采集；模型请求经本机 Magpie，回答逐段返回。

VeilBridge 首版只通过本机 Magpie 发起模型请求。模型 API 密钥在 Magpie 中配置，可选择 DeepSeek 或模型列表中已有的其他模型。

## 数据路径

```text
本机浏览器 → VeilBridge → 本机 Magpie → 模型厂商
模型回答或工具请求 → Magpie → VeilBridge → 浏览器显示回答和进度
Agent 请求的只读采集：VeilBridge ──SSH──→ 当前登记的 Linux 服务器或随附的只读助手
采集结果 → VeilBridge → Magpie → 模型厂商，继续诊断
```

| 地址 | 用途 |
| --- | --- |
| `127.0.0.1:8318` | VeilBridge 浏览器界面与本地 API |
| `127.0.0.1:3425/v1` | 默认 Magpie OpenAI 兼容网关；可以在界面配置其他本机回环地址 |
| `127.0.0.1:8317` | 既有 Cover 脱敏代理，可选 |
| `127.0.0.1:8320` | 既有 Cover 统计管理页面，可选 |

`127.0.0.1` 指 VeilBridge 运行主机。VeilBridge 与 Magpie 应运行在同一台电脑。远端不运行 Magpie 或主界面，也不需要常驻 VeilBridge 服务。可选的只读助手只在 SSH 采集时运行。

## 启动 VeilBridge

### Windows 安装包与控制命令

运行 `VeilBridge-Setup.exe`（Windows x64）。安装不需要管理员权限，默认安装到 `%LOCALAPPDATA%\Programs\VeilBridge`，包含 `veilbridge.exe` 和 `veilbridgectl.exe`。保留安装时的用户 `PATH` 选项，完成后**新开** PowerShell 或 CMD 即可直接调用控制命令。

从开始菜单选择 **VeilBridge** 会启动本地服务，并打开默认浏览器；如果服务已在运行，则直接打开同一个实例。命令行不等浏览器关闭，也不需要另装 Windows 服务。

```powershell
veilbridgectl start              # 后台启动，不打开浏览器
veilbridgectl status             # 查询是否在运行
veilbridgectl open               # 启动或复用实例，并打开浏览器
veilbridgectl stop               # 通过本地 HTTP 请求停止服务
veilbridgectl serve              # 前台运行，排查启动错误时使用
```

图形入口与控制命令共用 `127.0.0.1:8318` 和当前用户的加密配置，不会启动两套服务。未加入 `PATH` 时可用安装目录中 `veilbridgectl.exe` 的完整路径；`veilbridge.exe` 也接受相同子命令。升级前请停止旧实例；卸载只移除程序和安装器添加的 `PATH` 项，不删除加密配置、会话或系统凭据。

### 源码构建

运行环境为 Windows、macOS 或 Linux 本机，源码构建需要 Go 1.26 或更新版本。进入项目目录运行 `go run .`。

```bash
go run .
```

然后打开 <https://127.0.0.1:8318/>。在 Linux 或 macOS 上可编译并运行独立程序。

```bash
go build -o veilbridge .
./veilbridge
```

**完整构建含远端只读助手**：在 PowerShell 中运行 `./build.ps1`，启动 `./dist/veilbridge.exe`（Linux/macOS 为 `./dist/veilbridge`）。脚本把 Linux amd64 和 arm64 单文件助手嵌入本机程序，不需随安装另发文件。只运行 `go run .` 或直接 `go build` 且未生成助手时，基础问答仍可用，页面不显示部署选项。没有 PowerShell 时可用：

```bash
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags '-s -w' -o "helperbin/veilbridge-helper-linux-$arch" ./cmd/veilbridge-helper || exit 1
done
go build -trimpath -o dist/veilbridge .
```

**构建安装包**：在 Windows 安装 [Inno Setup](https://jrsoftware.org/isinfo.php)，运行 `./build.ps1 -Installer`；若 `ISCC.exe` 不在 `PATH`，加 `-IsccPath 'C:\完整路径\ISCC.exe'`。输出为 `dist/VeilBridge-Setup.exe`。

浏览器服务只监听回环接口。配置默认位于 Windows 的 `%APPDATA%\veilbridge\config.json`、macOS 的 `~/Library/Application Support/veilbridge/config.json`，或 Linux 的 `${XDG_CONFIG_HOME:-$HOME/.config}/veilbridge/config.json`。旧版如果通过工作目录下的 `veilbridge-config.json` 启动，可先停止服务，再用 `veilbridgectl open --config "原文件的绝对路径"` 继续使用；如需让开始菜单也沿用该配置，请备份后将原配置及同目录的 `conversations`、`chat-runs`、`evidence` 复制到默认位置（不要覆盖已有数据）。切换配置路径或通过 `--audit` 更换 Cover 审计日志都需要在启动时指定。旧的 `-mode`、`-config` 和 `-audit` 启动参数继续可用。

## 配置 Magpie

1. 在本机打开并启动 Magpie，进入模型或 Provider 设置，配置 DeepSeek 凭据和模型。也可以使用 Magpie 已经配置好的其他模型。
2. 在 Magpie 的隐私设置中启用 `Mask secrets`（如果当前安装版本提供该设置），并确认实际选中的 Provider 和模型请求都会通过你配置的脱敏规则。
3. 确认 Magpie 的本机 OpenAI 兼容网关已启用并监听回环地址。默认值为 `http://127.0.0.1:3425/v1`，可在服务器列表的“Magpie 网关与模型”中修改。
4. 展开“Magpie 网关与模型”，点击“读取模型列表”，选择模型并保存。

模型列表使用 `GET /models`，分析使用 `POST /chat/completions`，均发送 `Authorization: Bearer magpie`。VeilBridge 只接受 HTTP(S) 回环地址、显式端口和 OpenAI 兼容 `/v1` 路径，不跟随重定向，且不会设置 HTTP 代理。保存前会向 Magpie 确认所选模型确实存在。网关不可用或模型失败时直接显示错误，不会直连上游模型。

实时问答把用户问题、最近对话和本轮采集数据交给本机 Magpie。请求脱敏由 Magpie 的隐私设置决定，可在 Magpie 核对所选 Provider 的规则和实际记录。进程采集使用进程名和资源字段，告警采集在 VeilBridge 本机转为计数。

## 配置 Linux 服务器

填写名称、主机名或 IP、SSH 账户和端口。选“密码登录”时填写远端账户密码。选“私钥文件登录”时通过系统文件选择器选取 SSH 私钥，加密私钥还需填写口令。密码、私钥和口令只在本机使用，并以 AES-256-GCM 加密后随配置一起落盘，重启后无需重新填写；解密所需的数据密钥保存在系统凭据库（Windows 为凭据管理器，macOS 为钥匙串，Linux 为 Secret Service），不写入配置文件。

本地配置保存在上述配置路径，整份文件以加密信封形式保存（`version`、`nonce`、`payload`），不包含服务器地址、账户或凭据明文。首次启动时会把已有的明文配置自动迁移为加密格式。若系统凭据库不可用，VeilBridge 无法读写配置并会提示错误，而不会退化到明文存储。删除服务器时，其凭据会从内存和配置文件中一并移除。API 与页面只返回主机登记信息，从不返回凭据。

SSH 在认证前验证主机密钥。添加服务器时留空指纹，VeilBridge 会读取服务器提供的指纹并要求确认；请通过可信服务器控制台核对后再保存，例如运行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 查看 ED25519 指纹（具体密钥类型以服务器提供的为准）。已有登记可以点击“设置主机指纹”，再点击“获取服务器指纹”。指纹保存在本机配置中，后续变化时连接会被拒绝。未登记指纹的历史配置仍使用本机 `~/.ssh/known_hosts`；此前通过 OpenSSH 配置的历史登记继续使用本机 OpenSSH。

问答读取 SSH 账户可访问的 journald 日志。可用该账户运行 `journalctl --since '30 minutes ago' --priority=warning` 核对读取权限。发行版的 `systemd-journal` 或 `adm` 组可能授予全主机日志读取权限，请按账户权限方案分配。

### 随附的只读助手

新增服务器可勾选 **保存后部署只读助手**；已登记的主机可在列表点击 **部署只读助手**。核对主机指纹后，页面会再次显示目标和 SSH 账户，确认才上传。失败不撤销登记，可在列表重试。助手仅需现有非 root 登录账户、OpenSSH SFTP（包括原子重命名扩展）及远端 `uname`、`id`、`sha256sum`，账户目录须可写、可执行。密码和私钥登录均可；旧 OpenSSH 登录登记需先换为页面内的凭据。不会开端口、用 `sudo`、加用户组或安装 Docker、Python、Bubblewrap。

VeilBridge 按架构上传到 `~/.veilbridge-helpers/helper-<服务器ID>`，校验 SHA-256 并试运行后才启用。两种服务器权限的 Agent 问答共用只读协议；实时状态调用规定的采集器，认证和主机查询在隔离环境执行脚本。更新由用户确认，移除登记不会自动删除远端助手。

- **磁盘证据**：Agent 优先使用随附助手的类型化查询，不依赖 Docker、Bubblewrap 或 Landlock。按挂载点测容量和 inode，用系统 `du`、`find` 在同一文件系统逐层查目录及旧文件，再按需核对进程父子关系、脚本静态特征、配置引用和认证日志尾部计数。不返回脚本、原始日志或完整进程参数。若系统有 `lsof`，可按设备与 inode 对已删除但仍打开的文件去重；只有能核验描述符时才给出已分配字节。目录用量、逻辑大小和实际可回收量不是同一个数字。超时或权限受限的查询不会自动提权，未采到也不等于零。
- **有 Docker**：通过只读 Docker Engine API 获取网络端点和容器引用、逐容器资源和可写层，以及镜像、构建缓存、卷、日志用量和引擎回收估算。内置、Compose 标记和 Swarm 网络不会仅因没有本机连接而列为未用。候选未用仍需核对部署；容器 I/O 是累计值；引擎回收估算不能直接相加。日志只统计该账户能量到的当前独立日志文件，不包含轮转日志或 journald。对象数量或权限不足时返回部分结果，不把未测到的值报为零。
- **Docker 未发现或无权限**：如果默认系统或当前账户的 rootless 套接字未发现，报告 `not_detected`；没有权限时报告 `permission_denied`，不会提权或改 Docker 设置。未发现不等于系统一定没安装。本机主机采集不依赖 Docker，仍可按实际用量给清理优先级。Docker 组通常等同主机高权限，不要仅为助手随意授予。
- **认证日志**：当前助手支持自动读取登录账户可访问的 `/var/log/auth.log`、`/var/log/secure` 和相应 `.gz` 轮转文件；找不到可读文件时尝试 journald 的 SSH 服务。只取最近修改过的文件或近期 journal，最多 1 MiB、journal 10000 行；采集范围、缺失文件和截断会标在报告中。可识别的 SSH 登录记录被整理为时间、成功/失败、认证方式、账户代号和来源 IP，在隔离环境中可用 `grep | awk | sort` 等分析。账户代号只在单次采样内一致，不代表真实用户名；无法覆盖所有认证日志格式。无法读取、不支持或未发现时不当作零次登录。日志滚动期间的采样可能不一致。
- **Fail2ban**：通过固定的 `fail2ban-client status` 或 `status <jail>` 读取状态、计数和最多 50 个封禁 IP。是否能访问 Fail2ban 的本地套接字由 SSH 登录账户决定，未安装、未运行、权限不足分别反映在状态中，不自动提权。

认证证据查询需要服务器已有 Bubblewrap（支持 `--disable-userns`、`--size` 和 `--ro-bind-data`）、Bash、常规 `/usr` 目录及可用的非特权用户命名空间。主机文件查询还要求启用 Landlock ABI 3 或更高版本；程序在启动前检查递归只读挂载，以 Landlock 禁止写入主机文件和管道，并限制系统调用。认证查询只挂载内存中的字段副本；主机查询递归只读挂载 `/`，但隔离宿主机实时进程目录、网络、控制接口和套接字。私有临时目录 `/dev/shm` 限 8 MiB，每次查询结束后消失，宿主机 `/tmp` 保持只读可查。每次主机查询最长约 20 秒、输出最多 16 KiB。隔离不可用或超时时，不退回普通 SSH 执行模型脚本。VeilBridge 不自动安装依赖或修改主机安全策略；Docker、Fail2ban 和已删除文件查询不依赖此隔离环境。

已部署旧版助手的服务器，请在列表点击 **更新只读助手** 并确认；否则新工具无法工作。完成后开启 Agent，试问"分析最近 SSH 登录失败的来源，并查看 Fail2ban sshd 状态"，或"查这台主机磁盘占用，逐层下钻并追查最大目录中近期的大文件"。Agent 自行决定采集和多轮分析，无需手工复制命令。权限不足、日志缺失、隔离环境不可用、工具返回非零时均以实际结果说明。

认证查询默认不持久化日志原文。聊天框勾选 **本次留档** 可把本次首次采集的原始日志副本通过 SSH 带回，并使用系统凭据库密钥加密保存到本机配置目录的 `evidence/<服务器ID>/<会话ID>/`，不发送副本给模型；本机磁盘不会写入日志明文。点 **删除证据副本** 可删除当前会话所有留档，聊天和服务器源日志不受影响；删除会话或服务器不会自动清理留档，也可由用户在上述目录手动删除密文。主机查询结果、账户代号和 IP 聚合等查询结果均经 Magpie 发送，需确认 Magpie 的模型渠道对工具结果实际启用了脱敏；无法保证下游提供商或网关一定会遮蔽所有敏感信息。

例如开启 Agent 问“实测根分区容量，逐层追查最大的目录、旧导出和归档，再看日志增长及已删除仍打开的文件；按证据给出清理方案，不执行清理”。固定磁盘和 Docker 采集器不会返回进程的完整参数、容器环境变量或 Docker 原始检查数据。通用隔离文件查询仍可读取 SSH 账户有权读取的文件，其结果也会经 Magpie；提示词不是绝对的数据屏障，请核对实际渠道的脱敏记录。任何清理都不会自动执行。

## 日常使用

1. 在服务器列表中填写连接信息并选择 SSH 登录方式，然后点击“保存服务器”。
2. 添加后点击“测试 SSH”。测试只运行固定的 `printf` 连通性探测，不执行任意命令。
3. 配置好 Magpie 后，点击服务器名称进入聊天窗口。
4. 输入消息并按 Enter 发送，Shift+Enter 换行。默认开启 Agent 多轮诊断，不设固定工具调用次数上限；模型会持续分析和采集，直到生成最终回答、用户停止或请求超时。单轮请求最长 30 分钟。基础采集支持进程、资源和告警统计；部署随附助手后可组合服务、端口、磁盘、Docker、认证日志和 Fail2ban 数据。取消勾选可使用原有的单轮快照问答。
5. 回答以 Markdown 实时显示，标题、表格和代码块分区；代码块标注语言，可单独复制代码。展开「诊断进度」后，每一轮都可以反复展开查看模型该轮的公开回复和查询状态；仅调用工具的轮次也会保留。完成的轮次以独立密文保存，刷新、切换会话或重启后可按需读取。停止或失败时标明未完成，保留已保存轮次；中途断开的未完成轮次可能没有留档。模型未返回的内容和私有思考不会生成或保存。
6. 每台服务器可以新建、切换和删除会话；已保存的对话可在刷新页面或重启后恢复，同样用 Markdown 排版。上下文超过最近 4 轮或 40 KiB 时，较早对话经 Magpie 自动压缩成摘要，尽量保留最近两轮原文；原始记录不会因为摘要而删除。每个会话加密前的内容上限为 1 MiB，达到上限后需要新建会话。

进程列表按 CPU 用量展示最多 60 项，包括 PID、父 PID、CPU、内存、状态和进程名。资源采集读取系统负载、内存与本地磁盘。主机概览包含两者。近期告警仅发出本机汇总的严重级别与类别计数。

两种服务器权限的聊天使用同样的工具。Agent 不通过普通 SSH 执行模型命令；认证和主机查询分别在隔离环境中分析字段副本或 SSH 账户可读的文件。写操作仍须人工预览和确认。Magpie 渠道须支持 OpenAI Chat Completions 流式工具调用。固定告警统计不发送日志正文；查询结果会经 Magpie，应验证实际渠道对消息、工具参数和结果的脱敏。会话摘要和旧对话也经 Magpie 发送；摘要失败时保留原文并提示。

复杂问题会引导模型记录核验目标，并把查询编号和实际成功、部分覆盖或失败的状态关联起来，最终答复需说明尚未核实的项目。实际内容仍由模型判断，请核对证据；模型可能不调用清单工具，应用不能保证分析结果一定正确。单次多轮诊断的上下文过长时，早期证据通过 Magpie 压缩，保留本次问题和最近工具结果；压缩失败会停止本次诊断并保留已完成轮次，不会冒充完整结果。

可搜索服务器列表并移除登记信息。移除服务器不会删除远端日志、撤销 SSH 密钥或关闭服务器上的其他服务。聊天会话保存在本机配置目录的 `conversations` 子目录中，诊断轮次保存在 `chat-runs`，使用系统凭据库的数据密钥加密；删除会话会删除对应的本地会话和轮次密文。移除服务器不会自动删除其本地会话文件。旧会话仍可使用，升级前没有保存的轮次无法恢复。

## 服务器权限

在添加服务器时选择权限。已有服务器默认为只读，可在列表中筛选或切换权限。权限只有两类：只读操作和执行操作。执行操作以登记的 SSH 用户登录远端，并由远端账户本身的用户组、文件权限和授权决定实际可做的事情；VeilBridge 不自动提权。

- **只读操作**可以读取主机快照和日志；命令面板不可用。
- **执行操作**会显示通用命令输入框，通过现有的开源 SSH 库以 SSH 登录账户直接运行。是否能修改服务、安装软件或修改文件，由远端实际账户权限决定；账户没有权限时命令会失败。该账户获准使用 sudo 时，可明确提交 `sudo -n` 命令。
- 例如可提交 `apt-get install -y nginx` 安装软件，或 `sudo -n sed -i s/old/new/ /etc/example.conf` 修改配置（由 SSH 用户的账户和 sudoers 权限决定是否成功）。
- 每条命令先显示服务器、SSH 用户和完整命令，用户点击“确认执行”后才执行。确认令牌有效 5 分钟、一次性使用，并绑定服务器配置、凭据版本和命令；切换为只读或更新设置后，旧预览失效。
- 命令执行期间，页面实时显示远端发出的标准输出和错误输出，结束时显示执行结果。最多显示 512 KiB 输出，超出部分省略。部分程序会自行缓冲输出，页面在服务器发出数据后显示。
- 在服务器列表的 **黑名单配置** 中，每行可增加一个禁止的命令名，保存到本机加密配置，适用于所有执行服务器。内置规则不可关闭，拦截常见的删除、清空、磁盘格式化和关机等命令。预览和确认都会检查。黑名单是防误操作，不是任意 Shell 的安全边界，也不能保证远程脚本和命令的间接副作用。生产权限仍须由远端账户和 `sudoers` 约束。
- 聊天模型不能通过普通 SSH 运行命令。对宿主机的修改只能在执行面板人工预览、核对目标和用户后确认。
- 多行命令使用 shell 解析器识别语句（包括续行、管道和 heredoc），在同一个 SSH shell 中依次执行，并启用 `set -e`。语句返回非零退出码时停止，页面显示步骤和退出码；环境变量和工作目录在本次执行中保留。`|| true` 会将失败转为成功，管道默认以最后一个命令的退出码为准。单行命令行为不变。
- 执行页的“从 AI 回复提取命令”读取当前会话最近一次已保存的最终答复。点击时通过 Magpie 调用模型选择原文命令，支持代码块、行内代码与普通文本中的命令，可能需要额外等待。程序核对所选命令确实出现在答复中，并保持原文顺序、多行、变量和 heredoc。未找到命令时返回空结果并保留命令框内容。互斥方案分组供用户选择，填入执行框后由用户预览确认。Bash 语法检查仅验证语法，命令安全性和适用性仍需人工核对。

### 旧版 Bubblewrap 进阶诊断（可选）

**实时状态**来自固定的只读采集器：systemd 服务列表、指定 `.service` 的状态和退出码、监听端口、本地文件系统容量。**证据查询**在 Bubblewrap 内运行，可用管道、`grep`、`awk`、`sort` 等组合分析 `/evidence`，不按故障类型或命令名限定。`/evidence` 是批准数据的快照，不是宿主机根目录；没有宿主机进程目录、控制套接字或操作密钥，不能联网。只有私有临时空间可写。隔离查询失败，不回退到普通 SSH 执行脚本。

1. 在远端使用发行版包装好 Bubblewrap（支持 `--disable-userns` 和 `--size`）、Python 3、Bash、`libseccomp.so.2` 与 GNU `timeout`。需要常见合并 `/usr` 布局和可用的非特权用户命名空间；不要为通过测试关闭系统全局安全策略。实时采集还需要 systemd、`ss`、`df`，不为读取而提权。
2. 安装固定入口：`sudo install -D -o root -g root -m 0755 deploy/veilbridge-readonly.py /usr/local/libexec/veilbridge-readonly`。为独立的非 root、无 sudo、无额外特权组的 SSH 账户配置专用公钥，使用管理员维护的 `restrict,command="/usr/local/libexec/veilbridge-readonly"` 强制命令。不得复用操作密钥；禁止该账户其他登录途径，确保入口和上层目录不可被它写入。原服务器的普通 SSH 登录方式不变。
3. 将审查并脱敏的配置片段、近期日志副本、版本或目录占用清单发布至 `/var/lib/veilbridge/evidence`，建议注明采集时间。目录及上层路径、文件均须由 root 所有、组和其他用户不可写；诊断账户仅需读取权限。拒绝符号链接、硬链接和设备文件。不要发布原始 `/etc`、密钥、令牌或未经审核的日志。证据最多 16 MiB、1024 个条目；单次工具结果最多 16 KiB，可能被截断。
4. 登记通过可信渠道核对的 SSH 主机指纹。界面入口保持隐藏，通过本机 API 配置。在 PowerShell 替换服务器 ID、专用诊断账户和私钥文件路径。私钥只发送到回环地址，在本机加密保存；若有口令，安全地提供 `passphrase`，不要把明文写入命令历史。

   ```powershell
   $base = 'https://127.0.0.1:8318'
   $serverId = '<服务器聊天链接中的 server ID>'
   $headers = @{ Origin = $base }
   $settings = @{ user = 'veilbridge-diag'; allow_queries = $true; private_key = Get-Content -Raw -LiteralPath '<专用诊断私钥路径>' }
   Invoke-RestMethod "$base/api/servers/$serverId/sandbox" -Method Post -Headers $headers -ContentType 'application/json' -Body ($settings | ConvertTo-Json -Compress)
   Remove-Variable settings
   Invoke-RestMethod "$base/api/servers/$serverId/sandbox-test" -Method Post -Headers $headers -ContentType 'application/json' -Body '{}'
   ```

5. 测试接口返回 `204` 表示固定隔离入口通过探测，不调用模型。随后在任一权限模式试问：“先从证据里找 502 和上游地址，再查监听端口和对应服务状态。”也可排查服务启动失败或磁盘异常。通过设置接口提交 `{"disable":true}` 可停用。旧 `sandbox_os` 配置不会自动启用进阶诊断。

## 日志统计范围

VeilBridge 以固定参数执行远程 `journalctl`，读取当前 SSH 账户可见的主机日志，范围为最近 30 分钟内最多 120 条 warning 或更严重的记录。统计将严重级别按 journald 的 `0`–`4` 分组，并按日志正文匹配以下固定类别。

- 超时，例如 timeout 和 deadline exceeded。
- 连接故障，例如 connection refused 和 connection reset。
- 权限故障，例如 permission denied。
- 资源耗尽，例如 out of memory 和 no space left。
- HTTP 5xx，例如 500、502、503 和 504。
- 没有匹配以上模式的日志归为 unclassified。

类别可以重叠，每条日志最多记入每个匹配类别一次。日志原文只在 VeilBridge 进程内存中参与匹配。相对当前样本的未命中比例为 `unclassified / entries`，零条样本时无比例。此比例衡量固定诊断类别的覆盖率，无法衡量 Magpie 对用户问题中的隐私词命中率。模型只能基于这些计数给出有限的判断。

模型调用的数据保留范围由 Magpie 和所选 Provider 的配置决定。

## 测试与开发

修改配置、启动流程或聊天界面后，在重启前运行以下回归检查。用例使用合成数据和模拟网关，覆盖加密配置恢复、HTTPS、会话与多轮恢复、目标及证据状态、Agent 失败后不回退旧答复、多行命令提取和浏览器交互；不连接已登记的 SSH 服务器。Windows 浏览器回归需要 Node.js 20+、默认安装路径的 Chrome，以及 `dist/chat-ui-browser-check/package` 下的 Playwright Core。首次准备依赖可运行：

```powershell
npm install --no-save --prefix dist/chat-ui-browser-check playwright-core@1.65.2
Copy-Item -Recurse dist/chat-ui-browser-check/node_modules/playwright-core dist/chat-ui-browser-check/package
```

普通 `go vet` 在现有 `tls_trust_windows.go` 的 Windows 证书 API 处会报告两条 `unsafe.Pointer` 告警；以下额外运行一次关闭该项检查的版本，以验证其余检查项。关闭该检查不代表上述告警已修复。

```bash
go test -count=1 ./...
go vet ./...
go vet -unsafeptr=false ./...
node --check app.js
node --check chat-ui.js
```

Windows 可另外用原账户只读核对真实配置。此测试只输出恢复的主机和会话数量，不修改配置或发出远程请求：

```powershell
$env:VEILBRIDGE_TEST_LOCAL_CONFIG = Join-Path $env:APPDATA 'veilbridge\config.json'
go test . -run '^TestLocalConfigRecoveryWithSystemKeyring$' -count=1 -v
```

验证 Magpie 脱敏时，可用 `TEST-EMAIL-91@example.invalid` 等虚构值和能检查请求内容的测试上游。`/models` 只验证网关连通性和模型列表。

要用本机 Magpie 做真实模型兼容性验证，将环境变量 `VEILBRIDGE_SMOKE_MAGPIE_MODEL` 设为已配置的模型 ID，然后运行 `go test -run '^TestAgentMagpieSyntheticSmoke$' -count=1`。此测试通过默认本机网关发送合成数据，不访问 SSH 服务器，不验证厂商侧脱敏是否生效，并可能消耗模型额度。

## 可选 Cover 脱敏代理和统计上报

此仓库也保留 Cover v0.3.0 安装脚本和历史功能。VeilBridge 不调用 Cover 的代理作为它自己的模型路径；服务器问答固定使用已配置的本机 Magpie 网关。你仍可以独立使用 Cover 管理模型客户端请求，并阅读 [Cover 上游项目](https://github.com/DavidCarliez/cover) 与随附的 `deploy/config.example.yaml`。

Linux 主机上可运行安装器。

```bash
bash install-linux.sh
```

安装器部署 Cover 二进制、规则模板和用户级 systemd 单元。修改 `~/.config/cover/config.yaml` 后，确认 upstream、脱敏规则和恢复设置，再按需启动。

```bash
systemctl --user daemon-reload
systemctl --user enable --now cover.service cover-stats.service
```

Cover 默认代理监听 `127.0.0.1:8317`。VeilBridge 的“Cover 审计统计”页面会在 `127.0.0.1:8318/status` 汇总本机 Cover 审计元数据。Cover 独立 manager 模式使用回环端口 `8320` 提供管理页面、`8321` 接收 HTTPS 指标；agent 只上报计数、状态和延迟等聚合统计，必须显式配置和启用，默认不启动。

如需启用集中上报，在管理端准备节点信任的 TLS 证书和高熵令牌文件，两端使用相同令牌。将示例域名换成能由节点访问且与证书匹配的地址。

```bash
go run . -mode manager -token-file /path/to/ingest.token \
  -tls-cert /path/to/manager.crt -tls-key /path/to/manager.key \
  -ingest-listen 127.0.0.1:8321

go run . -mode agent -manager-url https://manager.example:8321 \
  -node node-01 -token-file /path/to/ingest.token -once
```

管理端接收接口默认监听回环。跨机器上报可使用受控隧道或限制节点来源的私网监听地址。去掉 `-once` 后，Agent 每分钟上报一次，`-interval` 支持 `15s` 至 `2m`。通过 `deploy/cover-agent.service` 和 `deploy/cover-manager.service` 可托管为用户级服务。管理端在内存保留每个节点的最近快照，重启清空，超过 24 小时未更新的节点从页面隐藏。共享令牌适用于同一信任域，任何持有者都能发送有效节点代号。

## 首版范围

内置诊断与 Cover 的统计上报 Agent 独立。单轮问答使用固定采集；内置 Agent 可按服务器部署随附助手，旧 Bubblewrap 配置入口仍隐藏。服务管理仍由用户确认，会话在本机加密保存。后续可把更多多步采集、关联和汇总移到远端助手，以减少 SSH 往返；模型请求和人工写操作确认仍由本机负责。
