# SLIP Inspector

用于检查 SLIP 串口抓包的 MoonBit 库和命令行工具。输入原始字节文件，输出每帧的起始偏移、解码长度和十六进制内容。遇到非法转义或超长帧时，工具会记录错误，在下一个帧分隔符处恢复解析，便于继续查看后面的数据。

## 运行

需要 MoonBit 工具链和 Node.js。项目没有额外包依赖。

```sh
moon check
moon build
moon test
moon run cmd/inspect -- --demo
moon run cmd/inspect -- capture.bin
```

可从 GitHub Actions 的成功运行页面下载 slip-inspector-node 构建产物，其中包含独立程序、示例和许可证。解压后进入包目录。

收到含 `dist/` 的发布包时，可以用 `node dist/slip-inspector.cjs --demo` 直接运行同一个演示，只需 Node.js。

传入 `-` 可从标准输入读取原始字节。内置演示包含两帧有效数据和一次非法转义，预期输出如下。

```text
frame offset=1 length=2 hex=61c0
error offset=6 invalid escape byte=0x78
frame offset=8 length=2 hex=6f6b
frames=2 errors=1
```

退出码 `0` 表示读取完成且无帧错误，`1` 表示读取或运行失败，`2` 表示检测到帧错误，`64` 表示参数数量错误。演示会返回 `2`。

批量检查时，`--summary` 默认只输出最终帧数和错误数。它按字节检查分帧和转义，记录每帧的解码长度，无需缓存、复制或格式化载荷。可与 `--jsonl`、`--capture-stats` 组合，退出码仍按分帧结果计算。

## 用一份坏包复核诊断

[示例抓包](examples/recovery.bin) 包含 15 个合成字节。用十六进制查看时，内容为 `c0 41 db dc c0 db 78 21 c0 00 db dd c0 42 db`。从仓库根目录运行以下命令，或在发布包中运行 `node dist/slip-inspector.cjs --jsonl examples/recovery.bin`。

```sh
moon run cmd/inspect -- --jsonl examples/recovery.bin
```

| 原始字节位置（从 0 起） | 应看到的结果 |
| --- | --- |
| 1 | 第一帧的载荷为 `41 c0`，其中 `c0` 由转义对还原 |
| 6 | `db` 后出现非法字节 `78`，丢弃本帧剩余内容 |
| 9 | 恢复后的帧完整保留，载荷为 `00 db` |
| 13 | 最后一帧以孤立的 `db` 结束，诊断指向这帧的开头 |

最后一行统计为 2 帧、2 条错误，退出码为 `2`。脚本可逐行解析并与[预期输出](examples/recovery.jsonl)对照。每行的 `type` 为 `frame`、`error` 或 `summary`。偏移和累计计数用十进制字符串保存，避免 JavaScript 读取大整数时损失精度。长度和上限是数值，载荷以小写十六进制表示。文件读取失败时会写入标准错误，退出码为 `1`，不会生成完整汇总。

如果采集从传输中途开始，可加 --sync-on-end 跳过首个分隔符之前的残帧。偏移仍从文件开头计算；没有前导分隔符的完整抓包请使用默认模式，以保留第一帧。

## 导入十六进制日志并查看抓包统计

串口监视器复制出来的纯十六进制字节可以直接作为输入，例如 [recovery.hex](examples/recovery.hex)。支持大小写、连续或空白分隔的字节，以及从 `#` 到行尾的注释。每个字节的两位十六进制数字必须相邻。

```sh
moon run cmd/inspect -- --hex-input --capture-stats --summary examples/recovery.hex
```

示例会统计 15 个输入字节、4 个原始分隔符、2 帧有效数据、4 个有效载荷字节，并在偏移 6 和 13 记录两类错误。统计包含有效帧的最短和最长长度，以及 1–32、33–128、129–512、513 及以上四个长度区间的帧数。JSON Lines 模式在最终 `summary` 前增加一条 `capture_stats` 记录。

帧偏移仍指向十六进制文本还原出的字节流。遇到十六进制输入错误时，标准错误会另报原文件的行、列和字节偏移，退出码为 `1`。此前已经产生的诊断仍会输出，此时没有最终汇总。可同时使用 `--sync-on-end` 和 `--max-frame-size`。

## 检查 SLIP 帧中的 IPv4 数据包

```sh
moon run cmd/inspect -- --hex-input --ipv4 --jsonl examples/ipv4.hex
```

示例解出从 192.0.2.1 发往 198.51.100.2 的一条 ICMP Echo 请求，可核对 IP 头和 ICMP 校验和。真实抓包中，`--ipv4` 会额外显示 IPv4 地址、长度、分片、头部选项和校验结果。支持检查 TCP、UDP 和 ICMP 的基本头部与校验和。UDP 的零校验和显示为 `null`。分片仅报告分片信息，需由其他工具完成重组。头部选项偏移从 IPv4 数据包的首字节计数。

使用 `--ipv4` 时，正常 SLIP 帧会保留原始载荷。IPv4 检查结果只补充诊断，SLIP 帧计数和退出码仍按分帧结果计算。设备自定义载荷可以使用默认模式。

## 库接口

- `encode(payload)` 对非空数据加帧，并转义帧内的 `C0` 和 `DB` 字节。空数据编码成空字节串。默认在帧前后都写入分隔符；对只接受尾分隔符的设备，使用 encode(payload, leading_end=false)。
- `Decoder::new(max_frame_size=...)` 创建流式解码器。默认上限为 1006 个解码后的字节，上限必须为正数。
- `decoder.feed(chunk)` 返回当前块产生的有效帧和诊断事件。转义对可以横跨两个块。
- decoder.feed_each(chunk, callback) 在帧结束或检测到异常时立即调用回调，可直接处理事件，无需为整块构造结果数组。回调返回前应避免再次操作同一解码器。
- `decoder.finish()` 在输入结束时报告最后一个未闭合的帧，然后将偏移重置为零。
- `FrameScanner::new()` 适合只需要长度、偏移和分帧错误的采集程序。`feed_each` 分别将有效帧的偏移及长度、诊断事件交给两个回调，`finish` 报告末尾截断并重置状态。
- `HexInput::new()` 创建文本解码器。用 `feed_each` 分块还原原始字节，用 `finish` 检查输入结尾是否残留半个字节。
- `CaptureCounter::new()` 创建聚合计数器。用 `add_wire` 和 `add_event` 记录同一抓包的字节和诊断事件，用 `snapshot` 读取统计结果。
- `inspect_ipv4(payload)` 检查单个帧的 IPv4 载荷，返回结构化数据或带长度、版本信息的错误。校验和结果作为载荷诊断信息。

偏移从零开始，按原始输入字节计数。有效帧使用首个帧内字节的偏移，非法转义和超长帧使用触发错误的字节偏移，截断诊断使用未闭合帧的起始偏移。协议本身只定义分帧和转义，载荷校验由上层协议处理。

分帧与转义参考 [RFC 1055](https://www.rfc-editor.org/rfc/rfc1055.html)。测试覆盖全部 256 种字节、任意单次切分位置、连续分隔符、异常恢复、长度上限和截断输入。

### 损坏时如何恢复

解码器在两次 `feed` 之间保留当前帧的载荷、起点和转义状态。遇到非法转义或超限时只报告一次，并跳过当前帧剩余字节。如果触发非法转义的字节本身就是分隔符 `c0`，它同时结束坏帧，紧随其后的第一帧仍可解出。该策略适用于离线定位损坏位置。1006 字节是 CLI 的默认兼容上限，可用 `--max-frame-size 2048` 调整，库调用方可按设备协议设置。

默认解码器的单帧缓存受配置上限约束，`feed` 的返回数组另外保存本块产生的事件及其载荷。只汇总时，扫描器的分帧状态占用固定空间，帧长上限依旧生效。CLI 每次最多读 4096 字节，启用 `--capture-stats` 时会另外统计块中的分隔符。

## 复现验证

```sh
moon check --deny-warn
moon test --target js
moon test --target wasm-gc
moon build --release
node tests/cli.cjs _build/js/release/build/cmd/inspect/inspect.js
```

- **库测试**覆盖一份 9 字节混合抓包的全部 256 种分块方式。无论在哪些位置断开，都应返回相同的坏帧偏移、恢复后的载荷和末尾截断诊断。
- **命令行回归**通过独立 Node 进程读取文件和标准输入，检查示例输出、错误码、含中文和空格的路径，以及恰好跨 4096 字节读取边界的转义对。
- **文本与 IPv4 回归**比对同一抓包二进制和十六进制导入的诊断，检查跨块十六进制数字、源文件位置、长度分布、分片、变长头部、损坏校验和与奇数字节载荷。
- **外部基线**使用 Python 的 [SlipLib](https://sliplib.readthedocs.io/en/stable/module.html) 作为发送端。固定种子生成的样本及边界样本共 132 组，在有、无前导分隔符两种模式下分别发送，逐帧比较原始载荷、长度和偏移。损坏数据的诊断另用手工标注样例检查。该验证使用合成数据，尚无实机采集或第三方采用记录。

在独立的 Python 3.10+ 环境中运行互操作检查。Python 和 SlipLib 仅供验证使用。

```sh
python -m pip install sliplib==0.7.1
python tests/interop.py _build/js/release/build/cmd/inspect/inspect.js
```

一次回归验证实验在临时副本中让 `feed` 每次返回前都清除待转义状态。JavaScript 后端的 10 项测试有 4 项失败，包括跨块非法转义和混合抓包切分测试。仓库保留正确实现，可用上面的命令复验。

### 汇总模式的性能复测

分别用同一工具链对基线提交 `d00b5f6` 和当前版本运行 `moon build --release`，保存两份编译出的 `inspect.js`。运行以下命令。脚本会生成两份合成抓包，断言每次运行的汇总结果正确，并报告每组七次的中位数。每次都启动新的 Node.js 进程，计时包含进程启动和文件读取。

```sh
node tests/benchmark.cjs path/to/baseline/inspect.js _build/js/release/build/cmd/inspect/inspect.js
```

Windows 本地复测使用 Node.js 24.22.3 和 MoonBit 0.10.22。

| 合成抓包 | 端到端用时，基线 → 当前 | 进程峰值 RSS，基线 → 当前 |
| --- | --- | --- |
| 16 MiB，16,384 个含转义字节的帧 | 233.8 → 176.8 ms | 46.1 → 45.8 MiB |
| 一个 8 MiB 的帧，自定义帧长上限 | 168.0 → 120.4 ms | 69.7 → 45.6 MiB |

基准用于测量离线文件汇总，不包含串口设备与人工操作。每个输入切分位置的回归测试另行核对超长帧、坏转义、EOF 截断和恢复后的偏移。

本项目使用 ChatGPT 辅助设计、实现、编写测试与文档。分帧与诊断由 MoonBit 实现，Node.js 提供文件读取和终端输出。

IPv4 和传输层诊断依据 [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html)、[RFC 768](https://www.rfc-editor.org/rfc/rfc768.html)、[RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)、[RFC 792](https://www.rfc-editor.org/rfc/rfc792.html) 实现，校验计算参考 [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html)。
