# VeilBridge

VeilBridge 是运行在本机的 Linux 服务器诊断与操作界面。选择一台通过 SSH 接入的服务器，询问当前进程、资源用量或近期告警。Agent 可按需多轮采集；模型请求经本机 Magpie，回答逐段返回。

VeilBridge 首版只通过本机 Magpie 发起模型请求。模型 API 密钥在 Magpie 中配置，可选择 DeepSeek 或模型列表中已有的其他模型。

## 数据路径

```text
本机浏览器 → VeilBridge → 本机 Magpie → 模型厂商
模型回答或工具请求 → Magpie → VeilBridge → 浏览器显示回答和进度
Agent 请求的固定采集：VeilBridge ──SSH──→ 当前登记的 Linux 服务器
采集结果 → VeilBridge → Magpie → 模型厂商，继续诊断
```

| 地址 | 用途 |
| --- | --- |
| `127.0.0.1:8318` | VeilBridge 浏览器界面与本地 API |
| `127.0.0.1:3425/v1` | 默认 Magpie OpenAI 兼容网关；可以在界面配置其他本机回环地址 |
| `127.0.0.1:8317` | 既有 Cover 脱敏代理，可选 |
| `127.0.0.1:8320` | 既有 Cover 统计管理页面，可选 |

`127.0.0.1` 指 VeilBridge 运行主机。VeilBridge 与 Magpie 应运行在同一台电脑。SSH 用于从 Linux 服务器取回日志。本机 Magpie 按自身配置调用模型，远端 Linux 服务器无需运行 Magpie 或 VeilBridge。

## 启动 VeilBridge

运行环境为 Windows、macOS 或 Linux 本机，源码构建需要 Go 1.26 或更新版本。进入项目目录运行 `go run .`。

```bash
go run .
```

然后打开 <http://127.0.0.1:8318/>。在 Linux 或 macOS 上可编译并运行独立程序。

```bash
go build -o veilbridge .
./veilbridge
```

Windows PowerShell 使用 `go build -o veilbridge.exe .`，然后运行 `./veilbridge.exe`。

浏览器服务只监听回环接口，默认不会暴露到局域网或互联网。配置文件在 `~/.config/veilbridge/config.json`；Windows 使用当前用户的 home 目录。你也可以用 `-config /绝对路径/文件.json` 指定其他位置，用 `-audit /绝对路径/日志` 修改可选 Cover 审计统计日志。

## 配置 Magpie

1. 在本机打开并启动 Magpie，进入模型或 Provider 设置，配置 DeepSeek 凭据和模型。也可以使用 Magpie 已经配置好的其他模型。
2. 在 Magpie 的隐私设置中启用 `Mask secrets`（如果当前安装版本提供该设置），并确认实际选中的 Provider 和模型请求都会通过你配置的脱敏规则。
3. 确认 Magpie 的本机 OpenAI 兼容网关已启用并监听回环地址。默认值为 `http://127.0.0.1:3425/v1`，可在服务器列表的“Magpie 网关与模型”中修改。
4. 展开“Magpie 网关与模型”，点击“读取模型列表”，选择模型并保存。

模型列表使用 `GET /models`，分析使用 `POST /chat/completions`，均发送 `Authorization: Bearer magpie`。VeilBridge 只接受 HTTP(S) 回环地址、显式端口和 OpenAI 兼容 `/v1` 路径，不跟随重定向，且不会设置 HTTP 代理。保存前会向 Magpie 确认所选模型确实存在。网关不可用或模型失败时直接显示错误，不会直连上游模型。

实时问答把用户问题、最近对话和本轮采集数据交给本机 Magpie。请求脱敏由 Magpie 的隐私设置决定，可在 Magpie 核对所选 Provider 的规则和实际记录。进程采集使用进程名和资源字段，告警采集在 VeilBridge 本机转为计数。

## 配置 Linux 服务器

填写名称、主机名或 IP、SSH 账户和端口。选“密码登录”时填写远端账户密码。选“私钥文件登录”时通过系统文件选择器选取 SSH 私钥，加密私钥还需填写口令。密码、私钥和口令只在本机使用，并以 AES-256-GCM 加密后随配置一起落盘，重启后无需重新填写；解密所需的数据密钥保存在系统凭据库（Windows 为凭据管理器，macOS 为钥匙串，Linux 为 Secret Service），不写入配置文件。

本地配置位于 `~/.config/veilbridge/config.json`，整份文件以加密信封形式保存（`version`、`nonce`、`payload`），不包含服务器地址、账户或凭据明文。首次启动时会把已有的明文配置自动迁移为加密格式。若系统凭据库不可用，VeilBridge 无法读写配置并会提示错误，而不会退化到明文存储。删除服务器时，其凭据会从内存和配置文件中一并移除。API 与页面只返回主机登记信息，从不返回凭据。

SSH 在认证前验证主机密钥。添加服务器时留空指纹，VeilBridge 会读取服务器提供的指纹并要求确认；请通过可信服务器控制台核对后再保存，例如运行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 查看 ED25519 指纹（具体密钥类型以服务器提供的为准）。已有登记可以点击“设置主机指纹”，再点击“获取服务器指纹”。指纹保存在本机配置中，后续变化时连接会被拒绝。未登记指纹的历史配置仍使用本机 `~/.ssh/known_hosts`；此前通过 OpenSSH 配置的历史登记继续使用本机 OpenSSH。

问答读取 SSH 账户可访问的 journald 日志。可用该账户运行 `journalctl --since '30 minutes ago' --priority=warning` 核对读取权限。发行版的 `systemd-journal` 或 `adm` 组可能授予全主机日志读取权限，请按账户权限方案分配。

## 日常使用

1. 在服务器列表中填写连接信息并选择 SSH 登录方式，然后点击“保存服务器”。
2. 添加后点击“测试 SSH”。测试只运行固定的 `printf` 连通性探测，不执行任意命令。
3. 配置好 Magpie 后，点击服务器名称进入聊天窗口。
4. 输入消息并按 Enter 发送，Shift+Enter 换行。默认开启 Agent 多轮诊断；模型可按需选择进程、资源或告警统计，最多四轮采集，每轮最多三个只读工具调用。取消勾选可使用原有的单轮快照问答。
5. 回答逐段出现后可继续追问，生成期间可点“停止”。每台服务器可以新建、切换和删除会话；完整记录保存在本机，刷新页面或重启后恢复。上下文超过最近 4 轮或 40 KiB 时，较早对话经 Magpie 自动压缩成摘要，尽量保留最近两轮原文；原始记录不会因为摘要而删除。每个会话加密前的内容上限为 1 MiB，达到上限后需要新建会话。

进程列表按 CPU 用量展示最多 60 项，包括 PID、父 PID、CPU、内存、状态和进程名。资源采集读取系统负载、内存与本地磁盘。主机概览包含两者。近期告警仅发出本机汇总的严重级别与类别计数。

Agent 仅能调用固定的只读采集工具，不接收或执行模型生成的任意命令。写操作仍须在执行面板预览和确认。所选模型和 Magpie 渠道必须支持 OpenAI Chat Completions 流式工具调用。脱敏依赖 Magpie 对实际请求字段启用的规则，务必用合成数据验证工具结果、消息及参数；日志原文不发送，但进程名、资源信息和用户问题可能包含敏感数据。会话摘要和所需的旧对话也通过 Magpie 发送给所选模型。摘要失败时保留原文并提示，不会悄悄丢弃记录。

可搜索服务器列表并移除登记信息。移除服务器不会删除远端日志、撤销 SSH 密钥或关闭服务器上的其他服务。聊天会话保存在本机配置目录的 `conversations` 子目录中，使用系统凭据库的数据密钥加密；删除会话会删除对应的本地密文文件。移除服务器不会自动删除其本地会话文件。

## 服务器权限

在添加服务器时选择权限。已有服务器默认为只读，可在列表中筛选或切换权限。权限只有两类：只读操作和执行操作。执行操作以登记的 SSH 用户登录远端，并由远端账户本身的用户组、文件权限和授权决定实际可做的事情；VeilBridge 不自动提权。

- **只读操作**可以读取主机快照和日志；命令面板不可用。
- **执行操作**会显示通用命令输入框，通过现有的开源 SSH 库以 SSH 登录账户直接运行。是否能修改服务、安装软件或修改文件，由远端实际账户权限决定；账户没有权限时命令会失败。该账户获准使用 sudo 时，可明确提交 `sudo -n` 命令。
- 例如可提交 `apt-get install -y nginx` 安装软件，或 `sudo -n sed -i s/old/new/ /etc/example.conf` 修改配置（由 SSH 用户的账户和 sudoers 权限决定是否成功）。
- 每条命令先显示服务器、SSH 用户和完整命令，用户点击“确认执行”后才执行。确认令牌有效 5 分钟、一次性使用，并绑定服务器配置、凭据版本和命令；切换为只读或更新设置后，旧预览失效。
- 命令执行期间，页面实时显示远端发出的标准输出和错误输出，结束时显示执行结果。最多显示 512 KiB 输出，超出部分省略。部分程序会自行缓冲输出，页面在服务器发出数据后显示。
- 命令先显示在确认面板中，确认令牌有效 5 分钟并仅可使用一次。VeilBridge 不再用自定义命令分类或黑名单替用户判断远端权限；仅校验命令为空、NUL 字符和长度，远端 SSH shell 按服务器账户权限运行命令。请在确认前检查命令内容和目标主机。
- 聊天模型不直接运行命令；使用执行面板输入命令，核对目标和用户后确认。
- 多行命令使用 shell 解析器识别语句（包括续行、管道和 heredoc），在同一个 SSH shell 中依次执行，并启用 `set -e`。语句返回非零退出码时停止，页面显示步骤和退出码；环境变量和工作目录在本次执行中保留。`|| true` 会将失败转为成功，管道默认以最后一个命令的退出码为准。单行命令行为不变。
- 问答结束后不会额外调用模型整理命令。需要复用回答里的命令时，点击“从 AI 回复提取命令”，VeilBridge 会仅针对最近一条回答做一次按需总结，把可直接逐行执行的命令填入命令框；这一步可能多等 1–2 秒。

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

Go 测试使用合成日志和模拟 Magpie HTTP 服务，检查服务器登记、模型选择、预览确认、日志统计和出站请求。

```bash
go test -count=1 ./...
go vet ./...
node --check app.js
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

内置 Agent 和单轮问答均使用固定的只读采集命令，与 Cover 的统计上报 Agent 相互独立。服务管理由用户单次确认，会话在本机加密保存。面向外部 AI 工具的 MCP 接口、直接模型后端和 Magpie 插件属于后续范围。
