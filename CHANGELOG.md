# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [5.3.0] - Unreleased

What a program does behind httpmon is now what it does without it, and each
exchange says more: how its body arrived, what a language model did, which
server-side trace it belongs to. Records only gain optional fields.

### Changed

- **A download the server breaks off now fails for the client too.** httpmon
  ended such a response as if it were complete, so `curl` exited 0 on half a
  file and retry logic never ran. The client's connection (or HTTP/2 stream)
  is now broken off the way the server's was. Commands that "succeeded" on
  truncated data will fail, as they would without httpmon.
- **Exit codes follow the shell.** A command killed by signal N exits `128+N`
  (it was `255`), one that is not found `127` and one that cannot be run `126`
  (both were `1`).
- **Headers are passed on as they are.** A request without a `User-Agent` no
  longer reaches the server with Go's, and a response without `Date` or
  `Content-Type` no longer gains them.
- **A new error kind, `client_tls_handshake`**, for a client whose TLS
  handshake failed for a reason other than httpmon's certificate. These were
  reported as `client_tls_untrusted`.

### Added

- **How a body arrived** (`body.flow`): its rate and its longest pause, after
  how many bytes, and which side was waited for. A download that stalled for a
  second or more says so in its summary line.
- **Language model details**: tool call arguments (`tool_inputs`), reasoning
  text, cached and reasoning tokens, `tokens_per_sec`; for complete responses
  (`body.llm`) as well as streams; OpenAI Chat and Responses, Anthropic,
  Gemini and Ollama formats.
- **Trace ids** (`meta.trace`) from `traceparent`, B3, X-Ray and request-id
  headers, and `query --trace ID` (MCP: `trace`) to find a request by one.
- **Endpoints in `--diagnose`**: requests grouped by endpoint or RPC
  operation with p50/p95, failures, bytes and identical repeats; the most
  requests in progress at once; tokens per model.
- **JSON-RPC methods** in summary lines and `meta.rpc_method`, with the tool
  name for MCP calls: `POST host/mcp (tools/call search) → 200`.
- **Cache and cookie explanations**: `meta.cache_policy` says whether a
  response may be cached and why, `meta.cookies` why a browser would reject
  one. HAR exports fill in `cookies`.
- **More of the connection**: every address dialled (`conn.attempts`), how
  long a reused connection was idle (`conn.idle_ms`), the client connection a
  request came from (`client`), and timings and TLS state for WebSocket
  handshakes.
- **1xx responses** such as `103 Early Hints` are passed on and recorded
  (`informational`).
- **Compressed gRPC messages are decoded**, and `decoded_size` gives a
  compressed body's real size.
- **`cut`** for `--fail-on` and `--status`: a body that broke off on an error.
- **`--map` and `--header` rules apply to WebSocket handshakes.**
- **`--client-cert` and `--client-key`** for servers that require mutual TLS.
- **`replay --timeout`** (default 2m) and `timeout_sec` for MCP's
  `replay_exchange`.
- The proxy's own address answers with a page that offers the CA certificate.

### Fixed

- **Security: credentials in two fields.** A `--header` rule that sets a
  credential, and the URL in a failed request's error message, were recorded
  and shown unmasked, `--redact` or not.
- **Security: two vulnerable decoders.** `klauspost/compress` 1.20.2
  (GO-2026-6865) and `andybalholm/brotli` 1.2.7 (GO-2026-6888); both could be
  reached by a server's compressed response.
- A request to the proxy's own address was forwarded to itself until
  connections ran out.
- One Ctrl-C at a terminal reached the command twice, which many programs take
  as "quit without cleaning up". (A `SIGINT` sent to httpmon alone while it is
  in the foreground is no longer passed on; `SIGTERM` is.)
- An HTTP/1.1 upload was cut off when the server answered before reading all
  of it.
- A client that connects to an IP address and names the host in its TLS
  handshake failed certificate checks. A client that leaves right after the
  handshake is now recorded.
- `query --wait` and MCP `wait_for_exchange` never matched once the session
  they waited on started again.
- MCP `replay_exchange` stopped the whole server while an upstream did not
  answer.
- `--map` sent cleartext HTTP/2 (gRPC) requests over HTTP/1.1.
- The time lost when IPv6 does not answer and IPv4 is used counted as the
  server's (`wait_ms`) rather than as connecting (`tcp_ms`).
- Identical requests that failed in parallel were called retries.
- A non-HTTP tunnel still open when the command exited left no record.
- A standing proxy's redirect and retry tables grew without bound.
- The container image could not write to a named volume.

## [5.2.0] - 2026-12-15

Sees further into every exchange — above all the ones that go wrong. No new
flags or subcommands; every addition is an optional field, and existing
fields keep their meaning.

### Added

- **A timeline for failed requests.** A failed exchange now records the phase
  it failed in (`error.phase`: `dns`, `connect`, `tls`, `send`, `wait`,
  `read`) with the `timings` and `conn` it got as far as, where before it had
  neither. A TLS handshake that stalls shows up as `canceled during tls` with
  the seconds spent in `tls_ms`; a server that accepts but never answers as
  `during wait`; a refused port with the address that was dialled.
- **Bodies that break off are recorded as such.** A request or response body
  that stopped before its end gets `cut`: who ended it (`upstream` or
  `client`), the error kind and message, and `received`/`expected` bytes. A
  download the server reset partway used to look like a complete `200` with a
  `truncated` flag shared with the ordinary capture limit; it now reads
  `[response cut by upstream (reset) after 1000 B of 97 KB]`, and
  `--diagnose` lists such bodies under "Bodies cut short". A client that
  hangs up is attributed to the client, not the server.
- **The server's own timing.** The `Server-Timing` response header is parsed
  into `meta.server_timing` (name, `dur_ms`, `desc`) and shown in
  `query --id` beside httpmon's phase timings — also for sessions recorded by
  earlier versions.
- **More of the connection.** `conn.dns_addrs` lists what the host resolved
  to (`remote_addr` is the one dialled) and `conn.tls_resumed` marks a resumed
  TLS session.
- **HAR export carries the TLS state** (`_tls`: protocol, cipher, ALPN,
  resumption, certificate subject, issuer, SANs, validity, chain), a body
  `_cut`, and the failure phase in `_error`.

### Fixed

- **`query` and MCP lost the end of large streams.** For an SSE/NDJSON body
  bigger than the capture limit, re-rendering the kept prefix dropped the
  closing error frame, the token usage and the tail that the live output and
  the record had. The summary saved at capture time is now kept.
- **HAR timings follow the spec.** `connect` includes the TLS handshake (as
  HAR 1.2 defines it, with `ssl` reported as its part), and time no phase
  accounts for is reported as `blocked`, so the phases add up to the entry's
  `time`.
- **`--format har --diagnose`** printed invalid JSON (a HAR preamble followed
  by the text report); the combination is now refused, like `--follow`.
- The README showed phase timings under `trace`; records call it `timings`.

## [5.1.0] - 2026-12-02

### Added

- **The upstream certificate chain is recorded, including when it fails
  verification.** `conn` gains `cert_sans`, `cert_not_before`,
  `cert_not_after` and `cert_chain` (subject/issuer per certificate as the
  server presented it, leaf first). On a `tls_verify` failure the exchange
  now keeps the presented chain instead of no `conn` at all, so a missing
  intermediate, an untrusted root, a hostname not in the SANs or a
  not-yet-valid certificate can be told apart. `query --id` shows the SANs,
  validity window and chain, marking an issuer the server did not send. SAN
  and chain lengths are capped per record.

## [5.0.2] - 2026-12-02

Fixes two capability regressions introduced in 5.0.1, caught in review.

### Fixed

- **A rule pattern that spells out a default port** (`host:443`, `host:80`)
  again matches a request that keeps that port because it is non-default for
  the request's scheme — `https://host:80` or `http://host:443` — as it did
  before 5.0.1, while also matching the default-port host added in 5.0.1. The
  port is now optional in the match rather than stripped.
- **A legitimate larger `zstd` response is shown again in the live stream.**
  5.0.1 tied the zstd decoder's memory bound to the output-prefix limit, so
  with the default `--max-body` a response declaring more than about 1 MB
  decoded was refused outright instead of showing its readable prefix. The
  bound now follows the real decode ceiling, so ordinary responses up to the
  10 MB cap still decode while an amplified frame is still refused.

## [5.0.1] - 2026-12-02

Hardening and correctness fixes found reviewing 5.0.0. No new flags or
subcommands, and no change to normal behaviour; every fix is covered by a
regression test.

### Security

- **A remote response could crash or over-allocate the inspector while its
  body was being captured.** A small compressed body of deeply nested JSON
  could overflow the goroutine stack and exit the process; JSON parse depth is
  now bounded and such a body is shown as text instead of crashing. A tiny
  `zstd` frame declaring a huge content size could make the decoder
  pre-allocate hundreds of MB; the decoder's memory is now bounded to the
  capture limit, which never changed what was rendered.
- **`--redact` and the default masking missed some credentials.** `X-Auth-Key`,
  `X-Client-Secret` and similar headers are now masked, URL-valued headers
  (`Referer`, `Location`) have their credential parts masked via the URL
  masker, and a token placed where a URL username goes is masked. All remain
  visible with `--show-secrets`.

### Fixed

- **Over-long JSON object keys and numbers** are now clipped to `--max-body`
  like other values, and a large JSON body is no longer fully re-serialised
  just to decide it needs shortening (identical output, less work).
- **A corrupt, gapped or stale session index** no longer returns wrong or
  invisible exchanges, and a bad index entry no longer panics a query: the
  index is validated on load and rebuilt from the records when inconsistent.
- **A rejected WebSocket upgrade (a non-101 handshake response) keeps its
  response body**, which the client previously received empty and which was
  not recorded. The successful 101 splice path is unchanged.
- **Command-line rules override config-file rules** for `--mock`, `--fault`
  and `--map`, as the documentation states, instead of a project
  `.httpmon.toml` silently winning for the same pattern.
- **A `://` inside a rule pattern's query value** is no longer mistaken for a
  scheme and retargeted to the host in that query.
- **A rule pattern that spells out a default port** (`host:443`, `host:80`)
  now matches the default-port host instead of never matching.
- **Response header rules apply to `mock` and `mock-from` responses**, not
  only to forwarded ones, matching how they were already labelled.

## [5.0.0] - 2026-11-20

Turns httpmon from a flat packet logger into a zero-config causal and
protocol-intelligent traffic microscope for developers and AI coding agents —
without adding mandatory flags or new subcommands — and fixes eight security,
MCP, rule and session-lifecycle issues found reviewing 4.1.0.

### Added

- **Phase waterfall timings and connection/TLS X-ray.** Every upstream request
  is traced with `net/http/httptrace`, recording `timings` (`dns_ms`,
  `tcp_ms`, `tls_ms`, `send_ms`, `wait_ms` TTFB, `recv_ms`) and `conn`
  (`id`, `reused`, `remote_addr`, `alpn`, `tls_version`, `cipher_suite`,
  `cert_subject`, `cert_issuer`, `cert_days_left`). Slow requests dominated
  by DNS or TLS surface the bottleneck inline in the summary; `query --id`,
  the TUI and HAR 1.2 export (`dns`, `connect`, `ssl`, `send`, `wait`,
  `receive`, `serverIPAddress`, `connection`) show the full breakdown.
- **Native SSE, NDJSON and LLM stream decoding.** `text/event-stream` and
  `application/x-ndjson` / `application/jsonl` bodies are decoded into
  `body.stream` (`events`, `ttft_ms`, head + tail + error-frame windowing so
  trailing errors and usage are never cut off by `--max-body`, plus
  assembled LLM text, `model`, `tool_calls`, `stop_reason` and `usage` across
  OpenAI, Anthropic and Gemini streams).
- **HTTP-200 protocol soft errors (`app_error`).** Mid-stream SSE error
  events, GraphQL `200` responses carrying `errors[]`, and JSON-RPC `2.0`
  error objects populate `app_error` and appear directly on summary lines.
  `--fail-on app_error` (and `query --status app_error`) matches them as well
  as non-zero gRPC statuses.
- **Tunnel and client-TLS visibility.** A `CONNECT` tunnel where the client
  rejects httpmon's CA is recorded in the session as `kind: "connect"` with
  error kind `client_tls_untrusted` instead of vanishing after a console
  notice; non-HTTP `CONNECT` tunnels relayed untouched are recorded as
  `kind: "tunnel"` with `bytes_up` and `bytes_down`.
- **Zero-leak HTTP semantic X-ray (`meta`) and multipart dissection.**
  `multipart/*` bodies are dissected into `body.parts` (field names,
  filenames, types, sizes, text previews). Without unmasking secrets, `meta`
  extracts JWT header/expiry claims (`expired`, `alg`, `iss`, `sub` — flagging
  `401 jwt_expired` on summary lines), AWS SigV4 `region`/`service`,
  normalised `rate_limit` headers, `cache` status, GraphQL operation names,
  and browser `cors` mismatches.
- **Cross-exchange causal engine and one-call session diagnosis.** Redirect
  chains (`redirect_from`, flagging cross-host `Authorization` header drops),
  retry chains (`retry_of`, `attempt`), unpooled HTTPS connections (`0 reused`),
  and sequential N+1 request bursts are linked automatically and reported as
  `! ` insights on the digest. `httpmon query <session> --diagnose` and MCP's
  new `diagnose_session` return a complete health report in one call.
- **Rule query-parameter matching.** Mock, fault and header patterns containing
  `?` match against `path?query` (e.g. `'GET api.example.com/items?page=2 => 500'`).

### Fixed

- **Security:** a project `.httpmon.toml` could read arbitrary host files via
  `mock = ["* => 200 @/path"]`, reference other sessions via `mock_from`, set
  credential headers other than `Authorization`/`Cookie`/`Proxy-Authorization`,
  and affect `httpmon proxy` started in that directory. Project `@FILE` mocks
  are now confined inside the project directory (symlinks included),
  `mock_from` is restricted to user config/flags, all 13 sensitive headers
  are blocked, and `httpmon proxy` reads only the user config.
- **MCP concurrency and isolation:** `wait_for_exchange` no longer blocks
  concurrent MCP requests (`ping`, `in_flight`, `add_rule`…) on stdin and now
  honours `notifications/cancelled`; `get_exchange`'s `max_body` and
  `replay_exchange` no longer mutate process-global output state;
  `diff_sessions` honours `.httpmon.toml` `ignore` and accepts an `ignore`
  argument; `query_exchanges` and `wait_for_exchange` accept `rule`.
- **Container / PID-reuse session lock:** `Meta.Running` now checks
  `live.json`'s heartbeat timestamp so a dead session whose PID was reused
  (such as PID 1 in a restarted container) can be replaced, removed or pruned.
- **Schema and UTF-8 slicing:** `httpmon schema` covers every v4 field
  (including `rule`, missing in 4.x), guarded by a reflection test; UTF-8
  clipping in WebSocket display and MCP `get_body` never splits multi-byte
  runes; truncated JSON error bodies still extract `ErrorHint` from their
  captured prefix.
- **UI replay & release workflow:** `httpmon ui` replay shares `sendReplay`'s
  empty-body and cleartext-gRPC handling; `release.yml` checks out existing
  tags in the `release` and `container` jobs on `workflow_dispatch`.

### Changed

- **Breaking:** module path is `github.com/hxddh/https-traffic-inspector/v5`
  (`go install github.com/hxddh/https-traffic-inspector/v5/cmd/httpmon@latest`).
- Exchange record version is now `v: 4`; `v: 3` sessions written by 4.x are
  still read seamlessly.

## [4.1.0] - 2026-11-14

Makes the scenarios 4.0 introduced — a standing proxy, long sessions, agents
reading them over MCP — hold up at scale, fixes two session bugs, and adds an
interactive UI for sessions, a way to wait for a request, and header rules.
Compatible with 4.0: options, outputs and the exchange format are unchanged.

### Added

- **Session index.** Each session keeps an index beside its exchanges. On a
  60,000-exchange, 165 MB session: `query --id` 1.67 s → 0.02 s, MCP
  `get_exchange` 1.62 s / 364 MB → 0.02 s / 21 MB, MCP `query_exchanges`
  1.70 s / 400 MB → 0.14 s / 65 MB. A 4.0 session is indexed the first time
  it is read.
- **Streaming HAR and light diff.** `--format har` writes entries one at a
  time (peak 1360 MB → 66 MB on that session); `diff` holds light forms of the
  exchanges and reads bodies back only where they differ (1047 MB → 144 MB).
- **`--max-session-size`**: a session rotates into segments and drops its
  oldest when over the limit; `httpmon proxy` keeps at most 1 GB by default.
  `httpmon sessions rm` and `httpmon sessions prune --older-than 7d` remove
  sessions; a running one never is. `httpmon sessions` shows exchange counts,
  and `--json` first and last times and whether exchanges were dropped.
- **`httpmon ui SESSION`** and **`httpmon proxy --ui`**: the interactive UI
  on a session, following it live while it runs. Search matches rule tags;
  `r` replays the selected request (`--read-only` turns it off).
- **`query --wait`**: blocks until the first new exchange matching the
  filters, prints it and exits; exit 4 on `--timeout`. `--after ID` also
  accepts ones already recorded.
- **MCP**: `wait_for_exchange`, `export_curl`, and — with
  `--allow-mutations`, since it sends traffic — `replay_exchange`.
- **Header rules**: `--header 'PATTERN => request|response set NAME: VALUE |
  remove NAME'`, and `[header NAME]` / `[header NAME: VALUE*]` conditions on
  mock, fault and header rules. A project `.httpmon.toml` may not set
  `Authorization`, `Cookie` or `Proxy-Authorization`.
- **Windows arm64** release binary; `install.ps1` installs it.

### Fixed

- **`--append` reused ids**: every run numbered from #1, so `query --id`
  matched several exchanges and MCP `get_exchange` returned the wrong one.
  Ids now continue from the session's last run.
- **`query --follow` stopped seeing traffic** when the session started again
  (it kept reading the replaced file). It now moves to the new file and says
  so, and carries on across rotation.
- An MCP `get_exchange` call with an invalid `max_body` left the setting
  changed for later calls.

### Changed

- CI runs once per commit: pull-request branches are tested on their pull
  request only, and a newer push cancels a run still queued.

## [4.0.0] - 2026-11-14

httpmon grows from a command wrapper into a traffic workbench: captures live in
named sessions, a standing proxy captures programs httpmon does not start,
rules mock endpoints and inject faults, settings files keep defaults, and an
MCP server gives agents the sessions directly. Releases are now verifiable and
installable with one command. Not compatible with 3.x options; see
[Migrating from 3.x](README.md#migrating-from-3x).

### Added

- **Sessions.** `--session NAME` keeps every exchange, raw bytes included, in a
  private directory under httpmon's home (`$HTTPMON_HOME`, else the user
  config directory); `--session-dir` puts one anywhere and `--append` adds to
  an earlier run. `query`, `diff`, `replay`, `mock` and `--mock-from` take a
  session name, a directory or a file. `httpmon sessions` lists them.
- **`httpmon proxy`**: a standing HTTP(S) proxy (default `127.0.0.1:8080`,
  session `proxy`) for browsers, phones, containers and running services,
  using the persistent CA. **`httpmon env`** prints the exports that route a
  shell through it (`sh`, `fish`, `powershell`; `--unset`).
- **Live view.** A running session publishes its in-flight exchanges;
  `httpmon query NAME --live` lists them.
- **Rules.** `--mock '[METHOD] PATTERN => STATUS [BODY|@FILE]'`,
  `--fault '… => delay 2s | reset | reset after 1KB | timeout [N%]'` and
  `--map 'HOST[:PORT] => [SCHEME://]HOST[:PORT]'` answer, break or redirect
  matching requests. Touched exchanges are marked `[mock]`/`[fault]`/`[map]`,
  carry a `rule` field, and are listed by `query --rule`; an injected failure
  has the new error kind `injected`.
- **Recorded mocks.** `--mock-from SESSION` answers requests a session has a
  response for and forwards the rest; `httpmon mock SESSION` serves a session
  as an offline mock server.
- **Query**: `--grep REGEX` searches URLs, headers and decoded bodies;
  `--format curl` prints commands that send requests again; `--format har`
  writes HAR 1.2.
- **Settings files**: `config.toml` in httpmon's home and a project's
  `.httpmon.toml` set defaults for format, fail-on, limits, rules and diff's
  ignored paths. A project file cannot set an upstream proxy, skip
  verification, change the CA, unmask credentials, or map traffic off the
  machine.
- **`httpmon mcp`**: a Model Context Protocol server over stdio with tools
  `list_sessions`, `query_exchanges`, `get_exchange`, `get_body`, `in_flight`,
  `diff_sessions`, and — with `--allow-mutations` — `add_rule` and
  `clear_rules` for a running session.
- **Delivery**: `install.sh` and `install.ps1` (checksum-verified), a container
  image at `ghcr.io/hxddh/https-traffic-inspector` (linux/amd64, arm64),
  `SHA256SUMS`, an SPDX SBOM, and build-provenance attestations for every
  binary and the image.
- **Quality gates**: CI on Linux, macOS and Windows; fuzz targets for body
  rendering, protobuf decoding, rule parsing and terminal escaping (short runs
  on every change, ten minutes each nightly); a performance budget for added
  latency and throughput.

### Changed

- **Breaking:** `--record FILE` is replaced by `--session`/`--session-dir`, and
  `--har FILE` by `httpmon query … --format har`.
- **Breaking:** the main package moved to `cmd/httpmon` and the module to
  `…/v4`: `go install github.com/hxddh/https-traffic-inspector/v4/cmd/httpmon@latest`
  installs a binary named `httpmon`.
- **Breaking:** release files are named `httpmon-<os>-<arch>` without a
  version, so `/releases/latest/download/…` links stay valid.
- **Breaking:** `proxy`, `env`, `mock`, `sessions` and `mcp` are reserved
  first arguments; wrap a command of that name with `httpmon -- <name>`.
- `httpmon ca` no longer needs `--dir`: the persistent CA lives in httpmon's
  home unless `--dir` or `$HTTPMON_CA_DIR` says otherwise.

### Fixed

- A `text/*` body that is not UTF-8 (another charset, or damaged) was put into
  the record's `text` as invalid UTF-8; the invalid bytes are now replaced
  with U+FFFD. Found by the new fuzz tests.
- On Windows a refused or reset connection was reported as error kind
  `other`: Winsock's error numbers are now classified as `refused` and
  `reset`. Found by the new Windows CI.

## [3.1.0] - 2026-11-14

Fixes found reviewing the published 3.0.0 — it could not be installed with
`go install`, and its new default output used several times the memory of the
old one — and adds `httpmon diff`.

### Fixed

- **`go install` could not install 3.0.0.** Its module path was still
  `…/v2`, so `go install …/v2@latest` — the command the README gave —
  silently installed 2.0.0, and `…/v3@latest` found no package. The module
  path is now `github.com/hxddh/https-traffic-inspector/v3`; install with
  `go install github.com/hxddh/https-traffic-inspector/v3@latest`. A binary
  built this way now reports its version instead of `dev`.
- **The summary output kept a copy of every body.** The summary and JSON
  formats buffered up to `--max-capture` of each body although the summary
  shows none. Measured with 100 parallel 5 MB downloads: 115 MB peak in 3.0.0,
  20 MB now (text output: 20 MB). A body is now kept only as far as an output
  uses it: the summary keeps an error response's JSON, JSON output keeps JSON
  and gRPC bodies and a prefix of text, and nothing of a binary body.
- **A long query string made a long summary line** — a pre-signed URL produced
  1148 characters. Query strings past 60 characters are cut at a parameter
  boundary (`?X-Amz-Algorithm=AWS4-HMAC-SHA256&…(+994 chars)`); the full URL
  is in the record.

### Added

- **`httpmon diff <before> <after>`** compares two records: exchanges that are
  new or gone, changed outcomes (`500 db_timeout ⇒ 200`), request and response
  bodies that differ — JSON by the first differing path, with a count of the
  others — and exchanges that became much slower. `--ignore` skips volatile
  JSON fields; exit status 0 means no difference, 1 differences.
- **Unfinished exchanges are named.** An exchange still waiting when the run
  ends gets its own line (`#2 GET api/x → … no response after 3.5s`), and in
  JSON an `incomplete` event; the digest used to give only a count.
  `--fail-on incomplete` turns them into exit code 3.

## [3.0.0] - 2026-11-14

3.0 makes httpmon usable by AI coding agents as well as people: compact
output by default off a terminal, one structured exchange format, exit codes
that report failed requests, a query command for recordings, and output that
untrusted content cannot imitate. It is deliberately not compatible with 2.x;
see "Migrating from 2.x" in the README.

### ⚠ Breaking

- **Subcommands.** `httpmon replay <record>`, `httpmon query <record>`,
  `httpmon ca --dir <dir>`, `httpmon schema` and `httpmon help [agents]`
  replace `--replay`, `--replay-target` (now `replay --target`),
  `--replay-delay`, `--replay-fail-on-diff` and `--ca-dir` without a command.
  Wrapping a command named like a subcommand needs `httpmon -- <name>`.
- **The default format depends on where output goes:** full text on a
  terminal, the new one-line-per-exchange summary anywhere else. `--format
  text` restores the old behaviour; `$HTTPMON_FORMAT` sets a default.
- **`--format json` writes one object per exchange** — request, response and
  outcome together — instead of one object per request and one per response.
  JSON bodies are embedded as JSON values. The start of the run, warnings and
  the end-of-run digest are objects with an `"event"` field, so every line of
  the stream parses.
- **`--record` writes the same exchange object**, plus each body's raw bytes
  (record version 3). Recordings from 1.x and 2.x are no longer read.
- **Failures are `"error": {"kind", "message"}`**, kind one of `dns`,
  `refused`, `timeout`, `tls_verify`, `tls_handshake`, `reset`, `proxy`,
  `canceled`, `other`.
- In text output every body line is prefixed with `│ `.

### Security

- **A response body could imitate httpmon's own output.** Body text started at
  the first column like httpmon's headings, so a body could forge a block —
  measured: a body produced a fake `=== RESPONSE #9 ===` and an instruction
  addressed to an AI assistant that read as httpmon output. Body lines now
  carry a prefix that headings never have, in text output, WebSocket messages
  and `query --format text`.

### Added

- **`--format summary`**: one line per exchange with its outcome and, for an
  error response, the code or message from its JSON body
  (`#10 GET api.example.com/orders → 500 db_timeout (44ms, 105 B)`), then a
  digest. Measured on 11 exchanges: 759 bytes against 15.5 KB of text output.
- **`--fail-on 5xx,error`** (`$HTTPMON_FAIL_ON`): exit code 3 when the command
  exited 0 but an exchange matched. The command's own failure still wins.
- **`httpmon query`**: list, filter (`--status`, `--method`, `--url`,
  `--error`) and expand (`--id`, `--body request|response`) the exchanges in a
  record, with `--follow` for one still being written. Bodies are re-rendered
  from the raw bytes and credentials masked unless `--show-secrets`.
- **JSON bodies are shortened by structure**: long arrays keep their first
  items (`"…(+37 more items)"`), long strings and large objects are cut, and
  the result is always valid JSON. In 2.x a cut JSON body did not parse.
- **gRPC messages are decoded without a schema** in JSON output and records:
  fields by number, nested messages, strings and repeated fields.
- **End-of-run digest** in every format: counts by status class, failures,
  incomplete exchanges, the slowest exchange, and `--fail-on` matches.
- **`httpmon help agents`**, a one-screen guide for AI agents;
  **`httpmon schema`**, the JSON Schema of an exchange; and
  `skills/httpmon/SKILL.md` and `skills/AGENTS.md` to copy into a project.
- Replay compares `grpc-status` and re-sends gRPC calls from records.

### Changed

- The code is split into `internal/textsafe` (terminal escaping, credential
  masking), `internal/body` (decoding and rendering bodies) and
  `internal/exchange` (the exchange format, summary, digest, `--fail-on`,
  error classification), shared by the proxy, `query` and `replay`.
- Text output decompresses a body only as far as it can show, instead of up to
  10 MB.
- Failure messages name the URL the client used, not the address dialled
  (which carried `:443` inside a tunnel).

## [2.0.0] - 2026-11-14

2.0 changes where httpmon's output goes, what a recording holds and what the
terminal shows. The fixes planned for 1.4.2 are included here. See
"Migrating from 1.x" in the README.

### ⚠ Breaking

- **httpmon's output goes to stderr**, along with the startup banner. In 1.x it
  shared stdout with the wrapped command, so `httpmon --format json curl … | jq`
  fed jq curl's response as well, and `httpmon curl … > page.html` saved the
  capture into the page. The command's stdout is now untouched. New
  `-o, --output <file>` writes the output to a file; `-o -` restores the 1.x
  behaviour.
- **Credentials are masked in output** — text, `--format json` and the TUI:
  `Authorization`, `Cookie`, `Set-Cookie`, API-key headers, and token and
  signature parameters in URLs (`Bearer eyJh…(812 chars)`). `--show-secrets`
  shows them. `--record` and `--har` keep them unless `--redact` is given.
- **Record format v2.** v1 stored the human-readable view of each body — a
  placeholder for anything binary — and flattened headers into a map. v2
  stores raw bytes (base64 when not UTF-8, with the decoded text alongside for
  compressed bodies), headers as ordered `[name, value]` pairs, a session id
  and sequence number, millisecond timestamps, failed exchanges with their
  error, and WebSocket messages. Replay still reads v1 files.
- **Module path is `github.com/hxddh/https-traffic-inspector/v2`**, as Go
  requires for a v2 release; `go install …/v2@latest`. Building needs Go 1.26.
- Colour is used only when output is a terminal; `--no-color` and `NO_COLOR`
  turn it off.

### Security

- **A server could inject terminal escape sequences.** Bodies, header values
  and URLs were written to the terminal as received. Measured: a `text/plain`
  body containing `OSC 52` (write the clipboard), `CSI 2J` (clear the screen)
  and `OSC 0` (set the window title) reached the terminal byte for byte. All
  control characters except newline and tab, C1 controls, invalid UTF-8 and
  bidirectional overrides are now shown escaped (`\x1b`), in text output, the
  TUI and replay output.
- The HAR file was created with the default mode (0644 under a usual umask)
  although it holds `Authorization` headers and cookies. It is now 0600, like
  `--record`.

### Added

- **WebSocket messages.** Each message of a `ws://` or `wss://` connection is
  decoded and shown as it passes: fragmented messages reassembled,
  `permessage-deflate` decompressed with or without context takeover, close
  codes and reasons. They appear in text, JSON and the TUI, in `--record`
  (`ws_messages`) and in HAR (`_webSocketMessages`, as Chrome DevTools reads
  them). The upgrade response itself is now logged; in 1.x the handshake
  showed a request and no response.
- **Java support.** The wrapped command gets `JAVA_TOOL_OPTIONS` with the proxy
  properties and a PKCS#12 truststore holding the system CAs and httpmon's.
  Measured with JDK 21: both `HttpClient` and `HttpURLConnection` go through
  httpmon and trust it with no configuration; before, Java bypassed httpmon
  entirely.
- **Persistent CA** with `--ca-dir <dir>` (or `HTTPMON_CA_DIR`), for devices
  and trust stores that cannot read httpmon's environment. `httpmon --ca-dir
  <dir>` alone creates the CA and prints its path.
- **TUI:** `/` to search, `c` to copy a request as a curl command (OSC 52),
  `e` to export an entry; failed requests show `ERR` and their error;
  warnings appear on the status bar instead of over the screen; the list is
  capped at 5,000 entries.
- **Failed exchanges are reported everywhere.** A request that got no response
  — connection refused, DNS failure, TLS verification failure — is shown as
  `=== RESPONSE #n FAILED ===`, emitted as `{"req_id":n,"error":…}` in JSON,
  recorded with `error`, and written to HAR with status 0 and `_error`. In 1.x
  it was missing from every output, and stayed pending forever in the TUI.
- Replay re-sends gRPC calls recorded in v2 format, comparing `grpc-status`
  as well as the body.
- JSON responses carry `duration_ms` and `body_truncated`; requests carry
  `body_truncated`.
- HAR `timings` separate waiting for the response from receiving its body,
  and `bodySize` is the number of bytes on the wire.

### Changed

- HAR entries are written to the file as each exchange completes, instead of
  being held in memory until exit. A killed run keeps what it captured.
- In TUI mode the wrapped command gets no stdin — the UI and the command were
  both reading the keyboard — and its stdout and stderr are replayed to
  stdout and stderr afterwards (1.x wrote both to stderr). When stdout is
  redirected, the UI draws on stderr.
- Headers and query parameters are listed in sorted order. In the TUI they
  used to reshuffle on every redraw.
- A curl command's own `--cacert` is merged with httpmon's CA instead of being
  left to fail against httpmon's certificates, and `--proxy=…`, `-xURL` and
  combined short options such as `-sk` are recognised.
- CI and release builds use the newest Go 1.26 patch release, so released
  binaries carry the standard library's latest TLS and HTTP security fixes.

### Fixed

- **HTTPS requests reached the upstream with `Host: example.com:443`.** Inside a
  tunnel the upstream request took its Host from the CONNECT target, and the
  client's own `Host` was discarded: a request whose Host differed from the
  tunnel went to the wrong virtual host, and URLs in output, `--record` and HAR
  read `https://host:443/…`. The client's Host now goes upstream, and URLs
  drop the default port.
- **Replay sent placeholders as request bodies.** A binary request body was
  recorded as `[binary data, N+ bytes]` and replay sent that text — measured: a
  300-byte upload was replayed as 25 bytes. Every binary response was also
  reported as changed, so `--replay-fail-on-diff` always failed for such
  endpoints. v2 recordings replay byte for byte; v1 recordings skip such
  requests and compare responses view to view.
- Replay of a v1 recording also skips requests whose body was truncated or
  compressed, which it used to send cut short or decoded.
- httpmon added `Accept-Encoding: gzip` to requests that had none and
  decompressed the reply itself, so the upstream saw a request the client
  never sent. `Proxy-Connection` reached HTTP/1.1 upstreams.
- Repeated response headers such as `Set-Cookie` were merged into one value in
  recordings and could not be told apart.
- Appending several runs to one `--record` file repeated ids; records now
  carry a session id.
- A body with no `Content-Type` that is not valid UTF-8 is summarised as binary
  instead of printed.

## [1.4.1] - 2026-09-29

### Fixed

- **An exchange could vanish from the output, `--record` and `--har`.** The
  response body was wrapped in the logging sampler after a deferred
  `resp.Body.Close()` had already been bound to the original body, so the
  sampler was never closed. When the copy to the client stopped before
  end-of-stream — a client that hangs up once it has every byte — the
  exchange was never reported at all. Measured with `curl` and a single
  request: 2 in 120 runs produced a HAR with no entries; now 0 in 200. In a
  200-request HTTP/2 stress run, 1 in 5 runs lost an exchange; now 0 in 10.
  Present since 1.2.0 for plain HTTP; 1.4.0 routed every request through the
  same path.
- A body that delivered its whole declared `Content-Length` is no longer
  marked truncated just because the consumer stopped before reading EOF.
- On exit, httpmon waits (up to 3s) for exchanges still being relayed, so the
  wrapped command's last request is logged and recorded before the HAR is
  written.
- **Non-HTTP traffic through a `CONNECT` tunnel is relayed instead of
  broken.** A protocol where the server speaks first (SMTP, SSH, MySQL)
  deadlocked until the client timed out, and one where the client speaks
  first but not in TLS or HTTP (Redis, Postgres, MQTT) was answered with a
  400. Such tunnels are now spliced to their target untouched and marked
  `not HTTP, relayed without inspection`.
- `--replay` skips recorded gRPC calls instead of re-sending their body
  summary as a request body, which failed against the server and reported a
  spurious difference.

## [1.4.0] - 2026-09-29

### Added

- **HTTP/2 and gRPC.** httpmon now offers HTTP/2 to the wrapped command via
  ALPN and negotiates it with the upstream independently, instead of silently
  downgrading everything to HTTP/1.1. Response trailers are forwarded and
  `TE: trailers` is kept, so gRPC works end to end. Measured with a real
  Python `grpcio` client and server: through 1.3.0 every call failed with
  `UNAVAILABLE`, both over TLS and in the clear; through 1.4.0 both succeed,
  and httpmon shows each call.
- Cleartext HTTP/2 with prior knowledge inside `CONNECT` tunnels — how an
  insecure gRPC client talks through a proxy — relayed to the upstream the
  same way. Cleartext HTTP/1.1 inside a tunnel works too.
- gRPC-aware output: bodies are summarised by message count and size, and the
  call's status is decoded from the trailers (`gRPC status: 5 NOT_FOUND`).
- Response trailers in every output: a `Trailers:` block in text, `trailers`
  in `--format json`, `resp_trailers` in `--record`, and the TUI detail panel.
- Plaintext `ws://` WebSocket upgrades, previously unsupported.
- `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` for gRPC C-core clients (Python
  `grpcio`, Ruby, PHP), which ship their own trust roots.

### Changed

- Requests inside `CONNECT` tunnels are now served by Go's standard HTTP
  server rather than a hand-written HTTP/1.1 read loop. It brings HTTP/2 with
  it and handles `Expect: 100-continue`, keep-alive and response framing, each
  of which the old loop had to patch by hand.
- A client that disconnects now cancels its upstream request.

### Fixed

- An empty `POST`/`PUT` sent over HTTP/2 (`content-length: 0`, as
  `curl --http2 -d ""` sends it) reached the upstream as
  `Transfer-Encoding: chunked` — the 1.2.2 fix applied only to HTTP/1.1
  clients. Found while testing this release, before it shipped.

## [1.3.0] - 2026-09-29

### ⚠ Breaking

- **The proxy now listens on `127.0.0.1` only, on a random free port.** It
  previously bound every interface on port 8080, so anyone on the same
  network could use it as an open proxy — including to reach services bound
  only to this machine's loopback, whose traffic then landed in the user's
  recordings. `--listen <addr>` opts into another address (for a container or
  VM) and prints a warning when it is not loopback. `--port` still fixes the
  port.

### Security

- See the listener change above.

### Added

- The wrapped command now also gets `GIT_SSL_CAINFO`, `CURL_CA_BUNDLE`,
  `CARGO_HTTP_CAINFO`, `DENO_CERT`, `PIP_CERT` and `NODE_USE_ENV_PROXY=1`, and
  `AWS_CA_BUNDLE` for every command rather than only a top-level `aws`.
  Measured before this change: `git` over https failed certificate
  verification, and Node 22's built-in `fetch` bypassed httpmon entirely, so
  nothing was captured while the command appeared to succeed. These override
  inherited values, which would point at a bundle without httpmon's CA.
- `--record` entries carry `req_body_truncated` / `resp_body_truncated`, and
  HAR bodies a `comment`, when only a prefix of the body was stored.

### Fixed

- **Text output could not be matched to requests under concurrency.** Response
  headers and bodies carried no request number and were printed line by line,
  so with `npm`, `pip` or `aws s3 sync` neither could be attributed. Every block
  is now numbered (`=== RESPONSE #3 ===`, `--- RESPONSE #3 body ---`), the
  response line shows the round-trip time, and each block is written whole.
- **`--replay` and `wss://` tunnels ignored `--upstream-proxy` and
  `HTTP(S)_PROXY`**, so both failed behind an egress proxy. All upstream
  traffic now takes the same route; WebSocket tunnels go through the proxy
  with `CONNECT`.
- An exchange whose response finished before its request body — a server
  answering an upload early with a 413 or an auth failure — was silently left
  out of `--record` and `--har`.
- Concurrent exchanges could interleave on one line of a `--record` file.
- A body cut off before it ended (a client disconnecting mid-download) was
  shown and stored as if complete. It is now marked truncated, and replay
  compares only the recorded prefix.
- A failed upstream request could leave a pending capture entry behind forever.
- The TUI dropped events under load, leaving entries stuck as pending.

## [1.2.2] - 2026-09-29

### Fixed

- **An empty `POST` or `PUT` was forwarded upstream as
  `Transfer-Encoding: chunked`** instead of `Content-Length: 0`, a regression
  from 1.2.0. The streaming body sampler also wrapped `http.NoBody`, so the
  upstream transport no longer recognised the body as empty and fell back to
  chunked framing. Servers that reject chunked requests — S3 among them —
  failed calls that worked without httpmon, such as starting a multipart
  upload. Empty bodies are now left untouched, and requests are framed exactly
  as the client sent them.

## [1.2.1] - 2026-08-04

### Fixed

- **Hosts listed in the inherited `NO_PROXY` bypassed httpmon entirely**, so
  their traffic went uncaptured with no indication that anything was missed —
  the command simply worked and httpmon printed nothing. httpmon set its own
  address as the subprocess proxy but passed the ambient no-proxy list straight
  through, and the tools people wrap most often (`go`, `pip`, `npm`) are exactly
  the ones such lists tend to name. Measured against live hosts: 0 requests
  captured for a domain in `NO_PROXY`, 1 for one that was not.

  The subprocess no-proxy list is now cleared. httpmon's own upstream client
  still applies the real `NO_PROXY`, so where traffic ultimately goes is
  unchanged — it just passes through httpmon on the way.

## [1.2.0] - 2026-08-04

### Fixed

- **Streaming was broken in both directions.** Bodies were read with
  `io.ReadFull` before anything was forwarded, and `io.ReadFull` only returns
  once its buffer is full or the stream ends. Anything that trickled — an SSE
  feed, a chunked upload, a slow download — was withheld in full until the far
  end closed. Measured against a live SSE endpoint, time-to-first-byte went
  from 0.024s direct to 6.025s through httpmon; a chunked upload of four small
  writes reached the server as a single write.

  Bodies are now sampled alongside delivery rather than ahead of it, and
  responses are flushed as they are written instead of sitting in a 32 KB
  buffer until the end. Same measurement now reports 0.034s.

  The visible consequence is that a body is logged when it finishes rather than
  when its headers arrive. Request and response *heads* still print
  immediately, so a long-lived stream is visible as it happens; `--format json`
  and `--record` emit one complete record per exchange as before.

### Added

- `--upstream-proxy`, and httpmon's own upstream requests now honour
  `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`. The upstream transport previously
  set no proxy at all, so httpmon could not run behind an egress proxy — the
  environment where inspecting traffic matters most. httpmon injects its own
  address only into the subprocess environment, so reading the environment here
  picks up the outer proxy rather than looping back.

## [1.1.3] - 2026-08-04

### Fixed

- `--replay` always verified TLS certificates and ignored `--insecure-upstream`
  — the flag was assigned after the replay branch had already returned — so a
  recording captured from a self-signed or internal-CA host could never be
  replayed. Replay now mirrors the proxy's verification policy.

## [1.1.2] - 2026-08-04

### Fixed

- **HTTPS requests could hang the wrapped command until its own timeout.** Two
  independent faults in the `CONNECT` path, both found by running httpmon
  against a real host rather than a local test server:
  - The tunnel response was written through `http.ResponseWriter`, so net/http
    appended `Date` and `Transfer-Encoding: chunked`. RFC 9110 §9.3.6 forbids
    body framing on a 2xx `CONNECT` response. httpmon now writes
    `HTTP/1.1 200 Connection Established` directly to the hijacked connection.
  - When the upstream transport transparently gunzipped a response it dropped
    `Content-Length`, leaving the length unknown. `Response.Write` then
    delimited the body by closing the connection — but the tunnel loop keeps it
    open for the next request, so the client blocked waiting for an EOF that
    never came. Such responses are now framed as `chunked`, which delimits the
    body without giving up keep-alive. This affected any gzipped HTTPS
    response, which is most of them.

## [1.1.1] - 2026-08-03

### Fixed

- An **uncompressed** response body larger than `--max-body` was still cut
  without a `… [truncated]` marker, so a shortened body looked complete — the
  silent truncation 1.1.0 claimed to have fixed. The body was peeked at exactly
  the limit, so the display step saw a string of exactly the maximum length and
  judged it whole. httpmon now peeks one byte past the limit to tell a body that
  fills it from one that overflows it. Compressed bodies were already marked
  correctly.
- The truncation marker is no longer written into `--record` and `--har`
  captures. It is a display affordance; storing it corrupted the recorded body
  and could skew `--replay` comparisons.

## [1.1.0] - 2026-08-03

### ⚠ Breaking

- **Upstream TLS certificates are now verified by default.** Previously httpmon
  accepted any upstream certificate, which silently stripped the wrapped
  subprocess of its own certificate validation. Endpoints using self-signed or
  internal-CA certificates now fail with a `502` and an explanatory message;
  pass `--insecure-upstream` to restore the old behaviour.

### Added

- Brotli (`br`) and Zstandard (`zstd`) body decompression, plus support for
  chained encodings such as `Content-Encoding: gzip, br`.
- `--insecure-upstream` to skip upstream certificate verification.
- `--max-body` and `--max-capture` to configure how much of each body is
  displayed and captured; both were previously hard-coded.
- `--replay-fail-on-diff`, which exits with code `2` when a replayed response
  differs from the recording, so replays can gate a CI job.
- `--format json` now applies to replay mode, emitting one JSON result per
  replayed request.
- `--version`, with the release tag injected at build time.
- Detail-panel scrolling in the TUI (`PgUp`/`PgDn`, `Ctrl-U`/`Ctrl-D`,
  `Home`/`End`), plus a `▼` indicator when more content is below.
- `LICENSE` (MIT), matching the licence the README already declared.
- `CHANGELOG.md`.
- golangci-lint and coverage reporting in CI.

### Security

- Recording files created by `--record` are now `0600` instead of `0644`. They
  contain complete request headers, including `Authorization` values and
  cookies, and must not be world-readable.
- The proxy listener sets a `ReadHeaderTimeout`, so a connection can no longer
  be held open indefinitely mid-header. Request bodies and hijacked `CONNECT`
  tunnels are unaffected.

### Fixed

- Replay compared the recorded body — which is stored decoded — against the raw
  response bytes, so every compressed endpoint reported a difference on every
  replay. Replayed responses are now decoded before comparison.
- The temporary CA bundle is now removed on exit. `main` ended with `os.Exit`,
  which skipped the deferred cleanup, so every run leaked a file into the
  temporary directory.
- Responses using an unsupported `Content-Encoding` were printed as raw
  compressed bytes — brotli responses from GitHub and Cloudflare rendered as
  garbage. Unsupported encodings now show a `[<encoding>, N+ bytes]` placeholder.
- A compressed body larger than the capture limit is no longer discarded
  outright: the successfully decoded prefix is shown with a `… [truncated]`
  marker.
- The TUI detail panel could not be scrolled at all — the key handler returned
  before the viewport ever saw an event, making long bodies unreachable.
- Truncated output is now marked instead of being cut silently, and is cut on a
  rune boundary so multi-byte characters are not split.
- A failure to write the HAR file is reported on stderr and reflected in the
  exit code instead of being discarded.
- Leaf certificates no longer carry a useless `*.<host>` SAN or hard-coded
  loopback IP SANs; an IP-literal host now gets an IP SAN instead of an invalid
  DNS SAN.
- `deflate` bodies sent with a zlib wrapper (which most servers use) now decode.
- The TUI request list is truncated by display width rather than byte length, so
  multi-byte URLs no longer break column alignment.
- HAR `content.size` and `bodySize` are no longer both set to the truncated body
  length; unknown values are reported as `-1` per the HAR 1.2 spec.
- The HAR `creator.version` field now reports the real version instead of a
  hard-coded `1.0`.

## [1.0.2] - 2026-05-29

- Replaced RSA-2048 with ECDSA P-256 for certificate generation.
- Dropped the Homebrew formula in favour of `go install`.

## [1.0.1] - 2026-05-28

- Renamed release binaries to `httpmon-<version>-<os>-<arch>`.
- Fixed six issues found in code review.

## [1.0.0] - 2026-05-28

Initial release: MITM proxy, filtering, JSON output, interactive TUI, traffic
recording and replay, HAR export, gzip/deflate decompression, and WebSocket
tunnelling.
