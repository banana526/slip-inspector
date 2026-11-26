///|
test "wire escapes and leading delimiter" {
  assert_true(@slip.encode(b"a\xc0\xdb") == b"\xc0a\xdb\xdc\xdb\xdd\xc0")
  assert_true(@slip.encode(b"") == b"")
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
