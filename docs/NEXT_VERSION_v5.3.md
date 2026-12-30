# httpmon v5.2.0 评估与下一个版本（v5.3.0）规划

> **状态**：A–E 已全部实现，见 CHANGELOG `[5.3.0]`。下文是实现前的评估，其中的「现状」指 v5.2.0。
>
> 与方案不同的地方：
> - 工具调用的参数放在新字段 `tool_inputs`；`tool_calls` 仍是名称数组，不破坏已有读取方。
> - 服务器在上传完成前就结束响应时，Go 的 HTTP/1.1 客户端约 50 ms 后会停止发送剩余部分，这一点无法绕过。
> - C9 的镜像修复本地没有 Docker，验证放在 CI（`install-script` 任务）。

基线：`v5.2.0`（main = `85d20ff`，与发布 tag 无差异）。
除注明「走查」或「未验证」的条目，均已复现：命令行问题用发布的 linux/amd64 二进制（SHA-256 与 release 一致）实测，内部逻辑用临时 Go 测试验证。

**结论**：v5.2.0 有两类短板。
一是**保真**：代理会改变被观测的程序（第二部分）。
二是**细节的断层**：单次请求的阶段、证书已经很细，但「body 传输过程中发生了什么」「谁和谁相关」「整个会话的规律」基本是空白（第三部分）。
全部内容合并到 **v5.3.0** 一次交付，不拆补丁版或后续版本。不升 major，记录格式只加可选字段。

---

## 第一部分：达标的部分

| 项目 | 结果 |
|---|---|
| `go vet`；`go test -race`（Go 1.27.5） | vet 干净；除 C7 一个用例外全部通过。该用例所在的包在发布所用的 Go 1.26.12 下通过 |
| 代理附加延迟（中位数） | 75 µs（预算 3 ms） |
| 吞吐，20 并发 | 约 10,500 req/s（预算 1,500） |
| 20,000 条会话 `query --id` | 24 ms |
| HAR 导出 20,000 条（42 MB） | 堆增长 54 MB |
| 磁盘写满后恢复 | 会话仍可读，无错位；写满期间的记录丢失，恢复后的第一条也会丢 |

性能和存储不需要在这个版本投入。

---

## 第二部分：问题

### A. 最先修（安全与数据正确性）

**A1. 上游中途断开时，客户端收到的是「完整」的响应。**
上游用 chunked 发了 `[1,2,` 后断开：

| | 直连 | 经 httpmon |
|---|---|---|
| curl（HTTP/1.1） | 退出码 18 | **退出码 0** |
| curl（HTTPS，HTTP/2 与 HTTP/1.1） | 18（HTTP/1.1） | **0** |

httpmon 自己记录了 `response cut by upstream (reset)`，却给客户端补上正常的结束标记。
程序会把半截数据当成功处理，重试逻辑也不会触发；`--fail-on error,5xx,app_error,incomplete` 同样返回 0。
原因：`tunnel.go` 的 `forwardRequest` 丢弃了 `copyFlushing` 的错误。
修法：出错时关闭上游 body 并 `panic(http.ErrAbortHandler)`。已做原型，三种情况下 curl 分别返回 18 / 92 / 18。
注意 `TestForward_ResponseLoggedWhenCopyStopsBeforeEOF` 直接调用 handler，需要相应改为 recover。

**A2. 两个可达的依赖漏洞**（`govulncheck`）。两者都在解码远端响应体的路径上：

| 依赖 | 现用 | 修复于 | 影响 |
|---|---|---|---|
| `klauspost/compress` | 1.19.1 | 1.20.2 | GO-2026-6865 / CVE-2026-116591：特定帧触发 panic |
| `andybalholm/brotli` | 1.2.2 | 1.2.7 | GO-2026-6888 / CVE-2026-111497：每 KB 输入可分配数百 MB |

升级后 govulncheck 不再报告可达漏洞，`internal/body` 测试通过。没有构造攻击样本，实际后果未验证。
CI 目前没有漏洞扫描：在夜间任务里加 `govulncheck`，并启用 Dependabot。

**A3. 凭据从两个字段漏出，`--redact` 也挡不住。**

| 场景 | 泄漏位置 |
|---|---|
| `--header '… => request set Authorization: Bearer …'` | 记录的 `rule` |
| 带 `?access_token=…` 的请求失败 | 记录的 `error.message` |

`--format json`、`query --format json`、MCP `get_exchange` 都会输出原文；`--redact` 时原文仍写进会话文件。
修法：`rule` 对敏感头的值打码，`Describe` 的消息使用打码后的 URL；加一个测试，对全部输出面扫描同一个标记密钥。
（运行命令行本身含密钥时也会出现在 `start` 事件和 `meta.json`，需要在 README 写明。）

**A4. 直接访问代理自己的地址会无限自循环。**
对 `httpmon proxy` 的端口执行 `curl http://127.0.0.1:18080/`（即在浏览器里打开启动时打印的地址），一个请求变成 95 个（受测试设的 200 个 fd 上限限制），直到客户端放弃。
修法：目标是自身监听地址时不转发，返回一个说明页；顺带可提供 CA 证书下载，方便手机安装。

### B. 优先修（影响被观测程序，或让 agent 得到错误结论）

| # | 问题 | 实测 | 修法 |
|---|---|---|---|
| B1 | 终端里按一次 Ctrl-C，子进程收到**两次** SIGINT | 直接运行 1 次，经 httpmon 2 次。许多工具把第二次当作强制退出，会跳过清理 | 信号来自终端（子进程同在前台进程组）时不再转发 |
| B2 | HTTP/1.1 服务器先响应、后读完上传时，上传被切断 | 上游收不到结尾块；记录为 `request cut by client`，归因也错 | `ResponseController.EnableFullDuplex()` |
| B3 | 客户端用 IP 建 CONNECT、用 SNI 指明域名时无法连接 | `curl --connect-to` 直连成功，经 httpmon 退出码 60，且 `0 exchanges` | 证书与上游校验优先用 SNI；握手后未发请求即断开的连接也要入库 |
| B4 | `query --wait` 等待期间会话重新开始，新请求永远匹配不上 | 旧会话 5 条，重跑后 #1 返回 500，等待仍超时（退出 4）。MCP `wait_for_exchange` 走同一函数（走查） | 检测到重新开始时把 `after` 清零 |
| B5 | MCP `replay_exchange` 遇到不响应的上游会卡死整个 server | 10 秒内 `ping` 无回应，取消通知无效 | 标为 `blocking`，传入 ctx，并设超时；CLI `replay` 同样加超时 |
| B6 | 代理改写了头部 | 客户端不带 UA 时上游收到 `Go-http-client/1.1`；响应被补上 `Date` 和猜测的 `Content-Type`。`query` 里看不到这些改动 | 对缺失的头显式置空，禁止标准库补全 |

### C. 其他修复

| # | 问题 | 依据 |
|---|---|---|
| C1 | 子进程被信号杀死返回 255（shell 惯例 143）；命令不存在返回 1（惯例 127） | 实测 |
| C2 | `--map` 作用于明文 gRPC（h2c）请求时改用 HTTP/1.1 上游，返回 502 | 实测 |
| C3 | IPv6 不通、回落 IPv4 时，300 ms 的损耗不计入 `tcp_ms`（记 10 ms，实为 311 ms），被算进 `wait_ms`，像是服务器慢 | 实测（直接驱动 trace 回调） |
| C4 | 并发的相同失败请求被标成重试：6 个并行 500 报「5 retries」。重试应要求开始时间晚于上一次结束 | 实测 |
| C5 | ALPN 不匹配、客户端中途断开都被标成 `client_tls_untrusted`，误导用户去查 CA | 实测 |
| C6 | 命令退出时仍打开的非 HTTP 隧道不留任何记录，`--fail-on incomplete` 也不报 | 实测 3/3 |
| C7 | Go 1.27 下 `TestParseJSON_DeepNestRejected` 失败：标准库先报自己的深度错误。只影响测试，保护仍有效。CI 应加 1.27，并在 1.26 停止支持前切换 | 实测 |
| C8 | 常驻代理中 `CausalTracker` 的重定向、重试表只增不减，长期运行内存会涨 | 走查 |
| C9 | 容器镜像里没有预建 `/home/nonroot/.config/httpmon`，README 的命名卷可能归 root，非 root 用户写不进 CA | 未验证（本环境没有 Docker daemon）；CI 只跑了 `--version` |
| C10 | 文档漂移：README 写 `sse` / `multipart` / `tunnel.bytes`，实际是 `stream` / `parts` / `bytes_up`、`bytes_down`；`mock --from` 不存在；「For AI agents」代码块提前闭合。MCP `query_exchanges` 声称附带因果洞察，实际没有 | 实测 / 走查 |

---

## 第三部分：可观测内容的丰富度与细节（D）

### 现状

| 层面 | v5.2.0 已有 | 评价 |
|---|---|---|
| 单次请求阶段 | DNS / TCP / TLS / 发送 / 等待 / 接收，失败所处阶段 | 细 |
| TLS 与证书 | 版本、套件、ALPN、会话恢复、SAN、有效期、证书链 | 细 |
| 语义 | JWT、SigV4、限流、CORS、Server-Timing、GraphQL 操作名 | 较细 |
| body 传输过程 | 总大小、首块时间、是否中断 | **粗** |
| LLM 流 | 文本、模型、工具名、输入/输出 token | **中等，缺关键项** |
| 关联信息 | 重定向、重试 | **粗**：无 trace id、无客户端来源 |
| 会话级统计 | 状态分布、最慢 3 条、少量规则洞察 | **粗** |

### 实测缺口与方案

所有缺口都用构造的流量验证过；「建议字段」均为可选字段。

| # | 实测看到的 | 丢失的信息 | 建议字段 | 优先级 |
|---|---|---|---|---|
| D1 | 下载和 SSE 流中途各停顿 1.2 s，都只显示 `recv 1.2s` | 是匀速慢还是卡住、卡在哪里 | `body.flow`：`max_gap_ms`、`gap_at`（字节或事件序号）、`bytes_per_sec`；LLM 流加 `tokens_per_sec` | **高** |
| D2 | Anthropic 流的 `usage` 只有 5→30，流里另有 900 个缓存读取、40 个缓存写入 token | 缓存 token、思考内容、工具调用的参数（只留工具名）。原始字节仍在，但要自己拼 | `usage.cache_read_tokens` / `cache_write_tokens` / `reasoning_tokens`，`reasoning`，`tool_calls[].arguments` | **高** |
| D3 | 非流式 LLM 响应只有原始 JSON | 同一 API 换成非流式后，模型、用量、工具全部没有 | 复用流式的提取逻辑，输出相同结构 | **高** |
| D4 | 带 `traceparent` 与 `X-Request-Id` 的请求，`meta` 为空 | 无法直接对上服务端日志和链路追踪 | `meta.trace`：`trace_id`、`span_id`、`request_id`，MCP / `query` 可按它过滤 | **高** |
| D5 | 10 次请求的 `--diagnose` 只列最慢 3 条；3 次相同的 GET 没有任何提示 | 哪个接口慢、哪个接口错、重复请求、并发情况 | `endpoints[]`：次数、错误数、p50 / p95、字节数、重复次数 | **高** |
| D6 | JSON-RPC 请求摘要只有 `POST /rpc → 200` | 多个 RPC / MCP 调用在列表里无法区分 | `meta.rpc_method`（MCP 的 `tools/call` 附工具名），显示在摘要行 | 中 |
| D7 | gzip 压缩的 gRPC 消息显示 `undecoded: true` | 整条消息内容 | 按 `grpc-encoding` 解压后再解码 | 中 |
| D8 | 50 KB 的 JSON 压成 93 B，记录里只有 93 | 解压后大小与压缩比 | `body.decoded_size` | 中 |
| D9 | `103 Early Hints` 没有记录；从代码看也不会转发给客户端（走查） | 临时响应及其时间 | `informational[]`，并转发（同属 B 组保真问题） | 中 |
| D10 | `Cache-Control: no-store`、`ETag`、`SameSite=None` 缺 `Secure` 均无提示；HAR 的 `cookies` 为空 | 为什么没缓存、cookie 为什么会被浏览器拒收 | `meta.cache_policy`、`meta.cookies[].problem`（不含值）；填充 HAR `cookies` | 中 |

另外三项来自走查，未构造实测：

| # | 缺口 | 建议 | 优先级 |
|---|---|---|---|
| D11 | 多地址连接只留最后拨的地址，看不到每次尝试的耗时和错误（与 C3 同源） | `conn.attempts[]`：地址、耗时、错误；`conn.idle_ms` | 中 |
| D12 | 没有记录请求来自哪个进程或哪条客户端连接，`npm test` 这类多进程命令无法区分来源 | 记录 `client.conn_id` 与协议；不含进程名与 PID（各系统实现不同） | 中 |
| D13 | WebSocket 没有 `timings` / `conn` | 握手沿用普通请求的采集 | 中 |

### 约束：更丰富，但不更吵

- **健康请求的摘要行不变长**，唯一例外是 D6 的方法名。异常才浮现，例如 `stalled 1.2s at 10 KB`。
- 细节放在 `query --id`、JSON 和 MCP；会话级统计放在 `--diagnose`。
- 新字段不得含凭据。工具参数与思考内容属于 body 内容，按 body 对待：受 `--max-body` 限制，不打码。
- 只存聚合值，不存每个数据块的时间戳，避免会话膨胀和拖慢转发；性能预算不变。
- 旧会话中能从原始字节重算的（D2、D3、D4、D6、D7、D8、D10）在读取时补算；D1、D9、D11–D13 只对新记录有效。

**不做**：HTTP/1.1 头部的原始大小写与顺序（标准库已规范化，代价过大）、TLS 指纹（JA3 / JA4）。

---

## 第四部分：其他能力（E）

1. **`--fail-on cut` / `--status cut`**：5.2 能记录中断的 body，但无法用它判定失败。`error` 的含义不变。
2. **WebSocket 规则**：`--map` 与请求 `--header` 对握手生效（现为 README 声明的限制）。
3. **上游客户端证书（mTLS）**：目前没有相应选项。加 `--client-cert` / `--client-key`，项目级配置禁止设置。

**不做**：HTTP/3、按 body 匹配的规则、图形界面。
`bubbletea` / `lipgloss` / `bubbles` 当前主版本已标为弃用，但迁移只影响 TUI，单独立项。

---

## 第五部分：顺序与验收

同一个版本内按下列顺序实现，全部完成后一起发布：

| 步骤 | 内容 | 验收 |
|---|---|---|
| 1 | A1–A4，CI 加 govulncheck | A1 对 HTTP/1.1、HTTP/2 断言客户端能感知截断；标记密钥在所有输出面零出现；自访问只产生一次响应 |
| 2 | B1–B6，C1–C10 | 新增「透明性」测试集：同一客户端直连与经代理各跑一次，比较退出码、上游收到的头部、客户端收到的头部与 body |
| 3 | D1–D13 | 每项用构造流量断言字段存在且数值正确；健康请求摘要行逐字不变（D6 除外）；旧会话补算测试 |
| 4 | E1–E3 | 各项端到端测试；README、`httpmon schema`、CHANGELOG 同步更新；性能预算不变 |

透明性测试集是这个版本最值得留下的东西：A1、B2、B3、B6 都是同一类问题，而现有测试主要验证「记录对不对」，没有验证「客户端看到的是否与直连一致」。

**行为变化（需写入 CHANGELOG）**：A1 之后，原本「成功」的截断下载会如实失败；C1 会改变部分退出码；B6 会让上游不再收到 Go 的默认 UA。
