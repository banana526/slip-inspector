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

收到含 `dist/` 的发布包时，可以用 `node dist/slip-inspector.cjs --demo` 直接运行同一个演示，只需 Node.js。

传入 `-` 可从标准输入读取原始字节。内置演示包含两帧有效数据和一次非法转义，预期输出如下。

```text
frame offset=1 length=2 hex=61c0
error offset=6 invalid escape byte=0x78
frame offset=8 length=2 hex=6f6b
frames=2 errors=1
```

退出码 `0` 表示读取完成且无帧错误，`1` 表示读取或运行失败，`2` 表示检测到帧错误，`64` 表示参数数量错误。演示会返回 `2`。

## 库接口

- `encode(payload)` 对非空数据加帧，并转义帧内的 `C0` 和 `DB` 字节。空数据编码成空字节串。
- `Decoder::new(max_frame_size=...)` 创建流式解码器。默认上限为 1006 个解码后的字节，上限必须为正数。
- `decoder.feed(chunk)` 返回当前块产生的有效帧和诊断事件。转义对可以横跨两个块。
- `decoder.finish()` 在输入结束时报告最后一个未闭合的帧，然后将偏移重置为零。

偏移从零开始，按原始输入字节计数。有效帧使用首个帧内字节的偏移，非法转义和超长帧使用触发错误的字节偏移，截断诊断使用未闭合帧的起始偏移。协议本身只定义分帧和转义，载荷校验由上层协议处理。

分帧与转义参考 [RFC 1055](https://www.rfc-editor.org/rfc/rfc1055.html)。测试覆盖全部 256 种字节、任意单次切分位置、连续分隔符、异常恢复、长度上限和截断输入。

本项目使用 ChatGPT 辅助设计、实现、编写测试与文档。分帧与诊断由 MoonBit 实现，Node.js 提供文件读取和终端输出。
