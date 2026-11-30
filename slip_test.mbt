///|
test "wire escapes and leading delimiter" {
  assert_true(@slip.encode(b"a\xc0\xdb") == b"\xc0a\xdb\xdc\xdb\xdd\xc0")
  assert_true(@slip.encode(b"") == b"")
}

///|
test "length-only scanner preserves recovery, offsets and decoded limits at every split" {
  let wire = b"tail\xc0A\xdb\xdc\xc0\xdbx\xc0abc\xc0D\xc0E\xdb"
  for split = 0; split <= wire.length(); split = split + 1 {
    let scanner = @slip.FrameScanner::new(sync_on_end=true, max_frame_size=2)
    let events : Array[String] = []
    fn frame(at : Int64, length : Int32) -> Unit {
      events.push("frame \{at} \{length}")
    }
    fn error(event : @slip.DecodeEvent) -> Unit {
      match event {
        InvalidEscape(at, byte) => events.push("escape \{at} \{byte.to_int()}")
        TooLong(at) => events.push("limit \{at}")
        Unterminated(at, pending) => events.push("eof \{at} \{pending}")
        Frame(_, _) => events.push("unexpected payload")
      }
    }
    scanner.feed_each(wire[:split].to_owned(), frame, error)
    scanner.feed_each(wire[split:].to_owned(), frame, error)
    if scanner.finish() is Some(event) {
      error(event)
    }
    assert_eq(events, [
      "frame 5 2", "escape 10 120", "limit 14", "frame 16 1", "eof 18 true",
    ])
    events.clear()
    scanner.feed_each(b"skip\xc0Z\xc0", frame, error)
    assert_eq(events, ["frame 5 1"])
    assert_true(scanner.finish() is None)
  }
}

///|
test "all bytes round-trip across every possible split" {
  let raw : Array[Byte] = []
  for value = 0; value < 256; value = value + 1 {
    raw.push(value.to_byte())
  }
  let payload = Bytes::from_array(raw)
  let wire = @slip.encode(payload)
  for split = 0; split <= wire.length(); split = split + 1 {
    let decoder = @slip.Decoder::new()
    let events = decoder.feed(wire[:split].to_owned())
    for event in decoder.feed(wire[split:].to_owned()) {
      events.push(event)
    }
    guard events is [Frame(1L, decoded)] else { fail("expected one frame") }
    assert_true(decoded == payload)
    guard decoder.finish() is None else { fail("unexpected trailing data") }
  }
}

///|
test "adjacent delimiters and saved frame bytes" {
  let decoder = @slip.Decoder::new()
  let events = decoder.feed(b"a\xc0\xc0bc\xc0\xc0")
  guard events is [Frame(0L, first), Frame(3L, second)] else {
    fail("expected two frames at byte offsets 0 and 3")
  }
  assert_true(first == b"a")
  assert_true(second == b"bc")
}

///|
test "invalid escape discards one frame and recovers at the delimiter" {
  let decoder = @slip.Decoder::new()
  assert_true(decoder.feed(b"a\xdb").length() == 0)
  let events = decoder.feed(b"xb\xdbx\xc0ok\xc0")
  guard events is [InvalidEscape(2L, bad), Frame(7L, recovered)] else {
    fail("expected one error and a recovered frame")
  }
  assert_true(bad == b'x')
  assert_true(recovered == b"ok")
}

///|
test "an invalid escaped delimiter also starts resynchronization" {
  let decoder = @slip.Decoder::new()
  let events = decoder.feed(b"a\xdb\xc0b\xc0")
  guard events is [InvalidEscape(2L, bad), Frame(3L, recovered)] else {
    fail("expected the next frame immediately after the delimiter")
  }
  assert_true(bad == b'\xc0')
  assert_true(recovered == b"b")
}

///|
test "decoded size limit and dropped-frame diagnostic" {
  let decoder = @slip.Decoder::new(max_frame_size=2)
  let events = decoder.feed(b"ab\xc0a\xdb\xdc\xdb\xddx\xc0ok\xc0")
  guard events is [Frame(0L, first), TooLong(7L), Frame(10L, recovered)] else {
    fail("expected two good frames around one oversized frame")
  }
  assert_true(first == b"ab")
  assert_true(recovered == b"ok")
}

///|
test "finish distinguishes a missing delimiter from an incomplete escape" {
  let decoder = @slip.Decoder::new()
  ignore(decoder.feed(b"\xc0abc"))
  guard decoder.finish() is Some(Unterminated(1L, false)) else {
    fail("expected an unterminated frame")
  }
  ignore(decoder.feed(b"x\xdb"))
  guard decoder.finish() is Some(Unterminated(0L, true)) else {
    fail("expected an unterminated escape")
  }
  guard decoder.finish() is None else { fail("expected a reset decoder") }
}

///|
test "configuration rejects a zero limit" {
  let result : Result[@slip.Decoder, @slip.ConfigError] = Ok(
    @slip.Decoder::new(max_frame_size=0),
  ) catch {
    problem => Err(problem)
  }
  guard result is Err(NonPositiveLimit(0)) else {
    fail("expected invalid limit")
  }
}

///|
test "diagnostics and recovery are invariant across all partitions of a mixed capture" {
  let wire = b"\xdbx\xc0a\xdb\xdd\xc0b\xdb"
  // Each bit selects a cut between two adjacent wire bytes.
  for mask = 0; mask < 1 << (wire.length() - 1); mask = mask + 1 {
    let decoder = @slip.Decoder::new()
    let events : Array[@slip.DecodeEvent] = []
    let mut start = 0
    for end = 1; end <= wire.length(); end = end + 1 {
      if end == wire.length() || (mask & (1 << (end - 1))) != 0 {
        for event in decoder.feed(wire[start:end].to_owned()) {
          events.push(event)
        }
        start = end
      }
    }
    guard events is [InvalidEscape(1L, bad), Frame(3L, payload)] else {
      fail("partition \{mask}: wrong diagnostics or recovered frame")
    }
    assert_true(bad == b'x' && payload == b"a\xdb")
    guard decoder.finish() is Some(Unterminated(7L, true)) else {
      fail("partition \{mask}: lost pending escape")
    }
  }
}

///|
test "discarding across chunks produces one diagnostic and finish resets offsets" {
  let decoder = @slip.Decoder::new(max_frame_size=1)
  guard decoder.feed(b"ab") is [TooLong(1L)] else {
    fail("missing limit error")
  }
  for _ in 0..<128 {
    assert_true(decoder.feed(b"\xdb\xddnoise").is_empty())
  }
  guard decoder.finish() is None else { fail("bad frame reported twice") }
  guard decoder.feed(b"\xdb\xdc\xc0") is [Frame(0L, payload)] else {
    fail("offset or decoder state leaked into next capture")
  }
  assert_true(payload == b"\xc0")
}

///|
test "synchronize on a delimiter when capture starts halfway through a frame" {
  let d = @slip.Decoder::new(sync_on_end=true)
  assert_true(d.feed(b"\xdbx").is_empty())
  guard d.feed(b"\xc0ok\xc0") is [Frame(3L, data)] else {
    fail("wrong alignment")
  }
  assert_true(data == b"ok")
  guard d.finish() is None else { fail("unexpected EOF") }
  assert_true(d.feed(b"partial").is_empty())
  guard d.finish() is None else { fail("sync policy lost on reuse") }
}

///|
test "trailing-only framing interoperates in a sequence without empty separators" {
  let first = @slip.encode(b"\xc0\xdb", leading_end=false)
  assert_true(first == b"\xdb\xdc\xdb\xdd\xc0")
  let d = @slip.Decoder::new()
  guard d.feed(first) is [Frame(0L, a)] else { fail("lost first packet") }
  guard d.feed(@slip.encode(b"b", leading_end=false)) is [Frame(5L, b)] else {
    fail("wrong second offset")
  }
  assert_true(a == b"\xc0\xdb" && b == b"b")
  assert_true(@slip.encode(b"", leading_end=false).is_empty())
}

///|
test "event callback and batch consumers can alternate without losing decoder state" {
  let d = @slip.Decoder::new()
  ignore(d.feed(b"a\xdb"))
  let seen : Array[@slip.DecodeEvent] = []
  d.feed_each(b"\xdc\xc0\xdbx\xc0b", e => seen.push(e))
  guard d.feed(b"\xc0") is [Frame(7L, second)] else {
    fail("lost buffered byte")
  }
  guard seen is [Frame(0L, first), InvalidEscape(5L, bad)] else {
    fail("wrong callback order")
  }
  assert_true(first == b"a\xc0" && second == b"b" && bad == b'x')
}
