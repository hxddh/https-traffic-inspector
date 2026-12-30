# httpmon v5.2.0 评估与下一个版本（v5.2.1 → v5.3.0）规划

> **状态**：评估稿，尚未实现。

基线：`v5.2.0`（main = `85d20ff`，与发布 tag 无差异）。
除注明「走查」或「未验证」的条目，均已复现：命令行问题用发布的 linux/amd64 二进制（SHA-256 与 release 一致）实测，内部逻辑用临时 Go 测试验证。

**结论**：v5.x 一直在加「看得见什么」，v5.2.0 的主要短板则在「代理是否改变了被观测的程序」。
建议分两步：

1. **v5.2.1（补丁，尽快发）**：A 组四项——截断被掩盖、两个依赖漏洞、凭据泄漏、代理自循环。
2. **v5.3.0（保真与可信）**：B、C 组修复，加 D 组少量新增能力。不升 major，记录格式只加可选字段。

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

### A. v5.2.1 必修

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

### B. v5.3.0 优先（影响被观测程序，或让 agent 得到错误结论）

| # | 问题 | 实测 | 修法 |
|---|---|---|---|
| B1 | 终端里按一次 Ctrl-C，子进程收到**两次** SIGINT | 直接运行 1 次，经 httpmon 2 次。许多工具把第二次当作强制退出，会跳过清理 | 信号来自终端（子进程同在前台进程组）时不再转发 |
| B2 | HTTP/1.1 服务器先响应、后读完上传时，上传被切断 | 上游收不到结尾块；记录为 `request cut by client`，归因也错 | `ResponseController.EnableFullDuplex()` |
| B3 | 客户端用 IP 建 CONNECT、用 SNI 指明域名时无法连接 | `curl --connect-to` 直连成功，经 httpmon 退出码 60，且 `0 exchanges` | 证书与上游校验优先用 SNI；握手后未发请求即断开的连接也要入库 |
| B4 | `query --wait` 等待期间会话重新开始，新请求永远匹配不上 | 旧会话 5 条，重跑后 #1 返回 500，等待仍超时（退出 4）。MCP `wait_for_exchange` 走同一函数（走查） | 检测到重新开始时把 `after` 清零 |
| B5 | MCP `replay_exchange` 遇到不响应的上游会卡死整个 server | 10 秒内 `ping` 无回应，取消通知无效 | 标为 `blocking`，传入 ctx，并设超时；CLI `replay` 同样加超时 |
| B6 | 代理改写了头部 | 客户端不带 UA 时上游收到 `Go-http-client/1.1`；响应被补上 `Date` 和猜测的 `Content-Type`。`query` 里看不到这些改动 | 对缺失的头显式置空，禁止标准库补全 |

### C. v5.3.0 顺手修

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

## 第三部分：v5.3.0 新增能力（D）

只选能直接接上现有结构的：

1. **`--fail-on cut` / `--status cut`**：5.2 能记录中断的 body，但无法用它判定失败。`error` 的含义不变。
2. **非流式 LLM 响应**：同一个 API，流式时有 `model`、`usage`、`tool_calls`，非流式只剩原始 JSON（实测）。
   复用现有提取逻辑，补上工具调用参数，并在 `--diagnose` 汇总每个会话的 token 用量。
3. **WebSocket 与普通请求对齐**：握手记录 `timings` / `conn`，`--map` 与请求 `--header` 对握手生效（现为 README 声明的限制）。
4. **上游客户端证书（mTLS）**：目前访问要求客户端证书的服务，经 httpmon 必然失败。加 `--client-cert` / `--client-key`，项目级配置禁止设置。**可选，若范围过大先放弃这一项。**

**不做**：HTTP/3、按 body 匹配的规则、图形界面。
`bubbletea` / `lipgloss` / `bubbles` 当前主版本已标为弃用，但迁移只影响 TUI，单独立项。

---

## 第四部分：顺序与验收

| 版本 | 内容 | 验收 |
|---|---|---|
| v5.2.1 | A1–A4，CI 加 govulncheck | A1 对 HTTP/1.1、HTTP/2 断言客户端能感知截断；标记密钥在所有输出面零出现；自访问只产生一次响应 |
| v5.3.0 | B1–B6，C1–C10，D1–D3（D4 可选） | 新增「透明性」测试集：同一客户端直连与经代理各跑一次，比较退出码、上游收到的头部、客户端收到的头部与 body |

透明性测试集是这个版本最值得留下的东西：A1、B2、B3、B6 都是同一类问题，而现有测试主要验证「记录对不对」，没有验证「客户端看到的是否与直连一致」。

**行为变化（需写入 CHANGELOG）**：A1 之后，原本「成功」的截断下载会如实失败；C1 会改变部分退出码；B6 会让上游不再收到 Go 的默认 UA。
