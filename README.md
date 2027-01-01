# Minging Net v2 Agent

独立 Linux 节点服务，与 Minging Net 控制台通过版本化 HTTPS 协议通信。

## 协议与控制

三套协议核心按入站选择，共用同一计量、租约与出口策略：

- **Xray-core v26.11.9**（VLESS、Trojan）：安全层 TLS / REALITY（含可选 ML-DSA-65 签名）/ none（仅限已启用 VLESS Encryption）；传输 RAW、XHTTP（auto / packet-up / stream-up / stream-one 及 extra）、WebSocket、gRPC、HTTPUpgrade；VLESS Encryption `mlkem768x25519plus`（native / xorpub / random，X25519 或 ML-KEM-768 认证）；流控 `xtls-rprx-vision`。REALITY 仅组合 RAW / XHTTP / gRPC，XHTTP 仅用于 VLESS。
- **sing-box v1.14.4**：VMess（RAW / WebSocket / gRPC，可选 TLS）、Shadowsocks 2022（AES-128 / AES-256 多用户）、WireGuard（用户态）、Hysteria 2（Salamander 混淆、可选 HTTPS 伪装站）、TUIC v5、AnyTLS。

- **Mihomo v1.19.34** 处理 Mieru 入站，支持 TCP 和 UDP 传输。认证后的流和数据报携带同一主控用户 ID，进入共享的计量、限速、域名审计和出口策略。

0.3.3 新增按入站配置“仅开启 X25519”（`reality_x25519_only`）：接受经典 X25519 ClientHello，并强制使用普通 X25519 交换；同时关闭该入站 ML-DSA-65 与 VLESS 后量子加密。未开启时保持上游混合交换要求。补丁源码及上游版本保存在 `third_party/reality` 和 `third_party/xray-core`，随对应源码包分发。

REALITY 可选“拒绝未认证回落”（0.3.0）：入站的 target 改为本机抽象 Unix 套接字上的守卫。REALITY 会把每个连接的 ClientHello 镜像给 target，守卫按 REALITY 服务端相同的规则（TLS 1.3、serverNames、所选模式要求的密钥份额、会话 ID 认证、Short ID 与时间差）复核：未通过的连接直接关闭，不连接真实目标、不转发任何字节；通过的握手照常借用真实目标的握手，之后若 REALITY 再向目标写入数据即切断。目标站点的握手后记录长度等测量值在守卫启动时直接对真实目标测得，伪装特征与未开启时一致。代价是主动探测不再看到真实站点的响应。

管理接口 `POST /v1/reality/probe`（0.3.0）供主控的目标选择器从节点测速：最多 16 个候选并发，每个候选解析一次后握手两次取最快，报告 TLS 版本、ALPN、密钥交换、证书链是否可信、哪些 serverNames 被证书覆盖与证书链字节数；解析到私有、环回或保留地址的目标不会被连接。同一时间只运行一次测速。

主控下发独立用户凭据；每次连接领取租约，流量先预留、实际传输后持久结算。未确认的发送窗口保留给管理员核对，预留额度不会虚构成实际流量。Xray 连接强制关闭内核 splice 零拷贝，确保 Vision 等路径同样逐块计量。

0.3.6 修复安装时主控发行清单返回 403 导致 GitHub 回退失效的问题：默认先从 GitHub Release 获取并验证签名清单；GitHub 清单或包不可用、或校验不通过时，重新从主控取得签名清单及发行包。下载授权仍绑定服务器 IP、配置版本，并保留 15 分钟时效。

0.3.5 配合主控 0.4.5，按每用户、每服务器的来源 IP 计算连接权益：同一 IP 的多个 TCP/UDP 流、多个入站共用一个名额，各服务器独立计数。Agent 从协议核心观察到的来源地址上报 `source_ip`，IPv4-mapped IPv6 归一为 IPv4；旧 Agent 未上报地址时保留逐租约计数。

流量改用有上限的异步额度预取。每流初始按首批数据预留 4–64 KiB，连续传输时逐步增长至最多 1 MiB，低速套餐相应缩小；最多一个补充请求和一个备用窗口。额度从主控共享令牌桶和实际剩余流量中提前预留，本地按小块分配、持久记录实际使用，耗尽或到期时释放剩余预留。两秒有效期、快照撤销、租约检查、崩溃后人工核对仍生效；数据包不再逐个等待主控往返。主控须先升级至 0.4.5，再升级 Agent。

客户端兼容性（已用真实客户端验证）：默认模式下 Xray v26 REALITY 只接受带 X25519MLKEM768 密钥交换的 ClientHello，Xray 内核客户端与 mihomo（订阅自动带 `support-x25519mlkem768`）可用；sing-box 1.14 的 REALITY 客户端会被拒绝。Xray 26 客户端的 HTTPUpgrade 与 sing-box 服务端不兼容，因此 HTTPUpgrade 只开放给 Xray 承载的协议。VMess 保留在 sing-box，兼容 sing-box 客户端 TLS 下 `auto` 自动降为 `zero` 的行为。

0.3.1 明确禁用 REALITY 客户端版本范围：生成配置写入 `minClientVer: "0.0.0"`、`maxClientVer: ""`，加载旧配置时同样覆盖遗留范围；测试检查 Xray 实际接收的 protobuf 配置。版本号不再构成拒绝原因，REALITY 的 TLS 1.3 和混合密钥交换要求仍适用。

控制通道使用源 IP 白名单、每服务器 256 字符令牌、HMAC 请求签名、时间窗口与持久 nonce 防重放。主控固定 Agent 管理 TLS 证书摘要。主控配置有效期 90 秒，租约与短期字节许可失效后停止转发。代理流量拒绝私有地址、环回与元数据地址，WireGuard 快速转发路径关闭，以保证计量不被绕过。

0.3.2 支持固定主控 IP：配置 `controller` 为 HTTPS IP 地址，`controller_host` 为站点域名（非默认端口时含端口）。TCP 直达 IP，HTTP Host 与 TLS SNI/证书名称使用站点域名，保留源 IP 白名单和完整证书校验。旧域名配置继续支持。安装器新增 `--host`，用固定 IP 映射下载签名发行包，不依赖站点 DNS。

## 安装与升级

从已安装的 0.4.1 起，定时服务接到主控升级任务后优先从主控下载。清单、签名、包下载或摘要校验失败时，从固定 GitHub 仓库的目标版本标签重新下载完整签名发行包，不向 GitHub/CDN 传递主控令牌。主控包最多等 240 秒，GitHub 包最多等 180 秒，清单及签名单次最多 20 秒。两个来源都失败或完整版本号（含提交）不符时保留原版本；启动后未获健康确认仍回滚。升级任务申请和鉴权失败不会触发公开下载。0.4.0 及更早版本首次升级时仍使用原安装器。


0.3.4 起安装器支持从公开 GitHub Release 下载 amd64 / arm64 预编译签名包，无需服务器编译。默认从 GitHub 获取签名清单并用固定公钥验证；GitHub 清单、签名或安装包失败时自动改从主控获取并验证清单与安装包，GitHub 请求不携带主控令牌。安装分七阶段显示进度、下载速度与主控确认等待状态；可追加 `--download-source controller` 强制使用主控，或 `--download-source github` 在 GitHub 失败时直接退出。

在管理端创建服务器，点击“安装”，在对应服务器 root 终端运行生成的命令。下载凭据 15 分钟有效且绑定服务器 IP；命令只用于对应节点。安装器验证 RSA-SHA256 签名与 SHA256 摘要，校验配置，使用独立非 root 账号启动，等待主控确认健康，失败则恢复前一个二进制和配置。

支持 amd64 / arm64 静态二进制，systemd（Ubuntu / Debian / CentOS 系）和 OpenRC（Alpine）。依赖 curl、CA 证书、openssl、tar、gzip、sha256sum；缺失时只安装这些基础包。所有协议监听端口至少 1024；WireGuard 使用用户态栈，无需 NET_ADMIN。服务使用 160 MiB Go 内存软目标，systemd 额外设置 240 MiB 上限，可按容量规划调整。

配置目录 `/etc/minging-agent` 由 root 管理，属组为 minging-agent，权限 0750。配置文件和入站 TLS 文件权限为 0640。入站 TLS 完整证书链及私钥放在 `tls/default.crt` 与 `tls/default.key`，由运营方续期并重启服务加载。持久计量、管理证书与加密快照保存在 Agent 拥有的 `/var/lib/minging-agent` 中，目录权限为 0700。

轮换令牌后重新运行安装命令。不要删除计量目录；旧的流量预留仍须结算。升级前备份配置和状态；正常停机等待在途传输完成持久结算。查看 `systemctl status minging-agent` 或 `rc-service minging-agent status`；使用 `minging-agent --status` 检查最近主控确认。

## 构建与分发

Go 1.27：`CGO_ENABLED=0 go build -tags with_gvisor ./cmd/agent`。测试：`go test -race -tags with_gvisor ./...`。Linux 持续集成执行协议 TCP/UDP 实连、REALITY / XHTTP / VLESS Encryption 矩阵、额度截断、私有地址拒绝、配置失败回滚、管理签名重放、崩溃恢复和停机结算测试。`MNET_MIHOMO=<mihomo 可执行文件> go test -tags with_gvisor -run TestMihomoInterop ./internal/engine` 用真实 mihomo 客户端验证全部现代组合；加 `with_utls` 标签可额外运行 sing-box REALITY 客户端对照。

`python scripts/package_release.py --key /private/release-signing.key --output /private/release-output` 生成两个架构、签名清单、安装脚本及带全部 vendor 依赖的对应源码包。签名私钥始终保留仓库外；公钥固定在 `deploy/release-signing.pub`。首次生成公钥后提交，再对干净提交构建正式发行包。维护者应保护并备份签名私钥，换钥时通过可信渠道重新发布安装脚本。

`minging-agent-source.tar.gz` 与二进制在同一受限下载区域提供，使用安装下载凭据访问 `/agent-releases/minging-agent-source.tar.gz`；包含对应版本、构建说明、许可证及 vendored 依赖。它不是配置备份，不含部署秘密。

## 许可证与验收边界

核心固定官方 sing-box v1.14.4（GPL-3.0-or-later）与 Xray-core v26.11.9（MPL-2.0，提交 676eaf6）。Agent 整体以 GPL-3.0-or-later 提供，MPL-2.0 部分的源码随对应源码包一并提供；面板通过独立 HTTP 协议通信。Agent 源码仓库公开，源码与许可证同时随发行包提供。

回环实连与持续集成不替代生产公网、容量和各发行版安装验收。主项目 `docs/ACCEPTANCE.md` 记录实际证据及尚待通过的项目。Shadowrocket 与 V2Ray 的协议能力不同，订阅格式按支持范围输出。

## 0.3.21 · 定时流媒体参考结果

Videoland 只读取匿名地区查询的布尔值，固定入口返回空 404 时当轮归档，后续仍复查。TrueID 的空白验证页不等于地区受限。Netflix 单个片目 404 不覆盖另一片目的有效信号，也不足以判为仅自制。v10 快照与 0.3.20 的 v9 隔离。

首次同步有效入站后按小时独立调度，每个地址族最多 6 个并发；升级后重建本地快照，后续重启复用一小时内的缓存。只向主控上报项目编号、地址族、判定、地区/币种/分发点短码、枚举原因、阶段和 HTTP 状态。没有用户触发入口。

对照 1-stream/RegionRestrictionCheck ef841d0 的 180 项。原服务合并或停运 14 项，失效入口 4 项，独立列出且跳过请求。仅访问内置 HTTPS 地址，拒绝私网及跨站跳转。默认 GET/HEAD，只有 Google/Gemini 地区、TikTok 地区、DAZN 启动配置、Lemino、WOWOW、ViuTV、DMM TV、LiTV、Videoland 和 MYTV 公开状态查询允许固定匿名 POST。不使用账号或上游凭据，不回送 Cookie，不下载媒体。Disney+ 和 HBO Max 只比较公开地区配置，未走鉴权流程。IPv6 只有在无 AAAA 记录且同一主机有公开 IPv4 地址时才报告 no_aaaa，不通过 IPv4 代测。Gemini 仅返回地区；页面可达不代表解锁。公开替代项与上游不完全等价。

## 0.4.0 离线授权和运行日志

主控须先部署数据库迁移 051。节点收到新配置后，只有主控网络不可达或临时服务故障时才对已授权凭证提供离线计量。默认从最后一次配置签发起 48 小时、每凭证每节点 100 GiB，套餐有效期、可用余额、限速和来源 IP 限制仍生效。多节点断网时不具备跨机器实时额度共享能力。拒绝授权、证书错误和限流不会触发离线放行。

长期维护期间，节点本地执行 `sudo /opt/minging-agent/current/minging-agent --renew-offline`。该命令仅通过受限 Unix 套接字请求运行中的 Agent，重新检查主控不可达后更新窗口和凭证额度，不重置套餐或待补报流量。重启沿用加密配置和本地计量账本。每 15 秒重试同步配置，恢复后每 3 秒批量传送加密的运行事件和离线流量。收到主控事务确认后归档 24 小时，未确认流量不清理。仅回传运行状态、错误类别、续约及断开操作，不采集代理内容、凭证或原始进程输出。
