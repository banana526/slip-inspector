///|
test "hex input produces the same bytes for every source split" {
  let source = b"# comment\r\nC041 dBdc  c0# after bytes\n00\tDBDD c0\r"
  for split = 0; split <= source.length(); split = split + 1 {
    let input = @slip.HexInput::new()
    let actual : Array[Byte] = []
    let append = (chunk : Bytes) => {
      for byte in chunk {
        actual.push(byte)
      }
    }
    input.feed_each(source[:split].to_owned(), append)
    input.feed_each(source[split:].to_owned(), append)
    input.finish()
    assert_true(
      Bytes::from_array(actual) == b"\xc0A\xdb\xdc\xc0\x00\xdb\xdd\xc0",
    )
  }
}

///|
test "hex failures retain the valid prefix and locate invalid characters past CRLF" {
  let input = @slip.HexInput::new()
  let chunks = []
  let keep = (chunk : Bytes) => chunks.push(chunk)
  input.feed_each(b"#x\r", keep)
  let failure = Ok(input.feed_each(b"\n41C0 Z0", keep)) catch {
    error => Err(error)
  }
  guard failure is Err(InvalidHexCharacter(position, b'Z')) else {
    fail("expected invalid hexadecimal character")
  }
  assert_eq(position.offset, 9L)
  assert_eq(position.line, 2L)
  assert_eq(position.column, 6L)
  guard chunks is [prefix] else { fail("expected one good prefix") }
  assert_true(prefix == b"A\xc0")
}

///|
test "hex finish rejects a dangling nibble even if an earlier byte was emitted" {
  let input = @slip.HexInput::new()
  input.feed_each(b"aa B", _ => ())
  let failure = Ok(input.finish()) catch { error => Err(error) }
  guard failure is Err(IncompleteHexByte(position)) else {
    fail("expected incomplete byte")
  }
  assert_eq(position.offset, 3L)
  assert_eq(position.column, 4L)
}

///|
test "capture counter keeps wire and payload counts and separates all length ranges" {
  let counter = @slip.CaptureCounter::new()
  let decoder = @slip.Decoder::new(max_frame_size=513)
  for length in [1, 32, 33, 128, 129, 512, 513] {
    let wire = @slip.encode(Bytes::make(length, b'\xc0'))
    counter.add_wire(wire)
    decoder.feed_each(wire, event => counter.add_event(event))
  }
  let stats = counter.snapshot()
  assert_eq(stats.wire_bytes, 2710L)
  assert_eq(stats.delimiters, 14L)
  assert_eq(stats.valid_frames, 7L)
  assert_eq(stats.payload_bytes, 1348L)
  assert_eq(stats.lengths.shortest, Some(1))
  assert_eq(stats.lengths.longest, Some(513))
  assert_eq(stats.lengths.at_most_32, 2L)
  assert_eq(stats.lengths.from_33_to_128, 2L)
  assert_eq(stats.lengths.from_129_to_512, 2L)
  assert_eq(stats.lengths.over_512, 1L)
}

///|
test "capture counter preserves error categories and offsets" {
  let counter = @slip.CaptureCounter::new()
  assert_eq(counter.snapshot().lengths.shortest, None)
  counter.add_event(InvalidEscape(2L, b'x'))
  counter.add_event(TooLong(10L))
  counter.add_event(Unterminated(20L, true))
  counter.add_event(Unterminated(30L, false))
  let errors = counter.snapshot().errors
  assert_eq(errors.invalid_escapes, 1L)
  assert_eq(errors.too_long, 1L)
  assert_eq(errors.incomplete_escapes, 1L)
  assert_eq(errors.missing_delimiters, 1L)
  assert_eq(errors.first_offset, Some(2L))
  assert_eq(errors.last_offset, Some(30L))
}

///|
test "IPv4 rejects invalid version and truncated variable length headers" {
  guard @slip.inspect_ipv4(b"") is Err(EmptyPayload) else { fail("empty") }
  guard @slip.inspect_ipv4(b"\x60") is Err(WrongVersion(6)) else {
    fail("version")
  }
  guard @slip.inspect_ipv4(b"\x45") is Err(ShortHeader(1)) else {
    fail("short")
  }
  guard @slip.inspect_ipv4(
      b"\x44\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    )
    is Err(InvalidHeaderLength(16)) else {
    fail("invalid header length")
  }
  guard @slip.inspect_ipv4(
      b"\x46\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    )
    is Err(IncompleteHeader(24, 20)) else {
    fail("incomplete options")
  }
}

///|
test "IPv4 validates an odd-length ICMP echo and captures trailing bytes separately" {
  let packet = b"\x45\x00\x00\x1d\x00\x01\x00\x00\x40\x01\x8e\xa8\xc0\x00\x02\x01\xc6\x33\x64\x02\x08\x00\xb6\xfe\x00\x00\x00\x01\x41\xff"
  guard @slip.inspect_ipv4(packet) is Ok(ip) else { fail("valid IPv4 header") }
  assert_eq(ip.source.to_string(), "192.0.2.1")
  assert_eq(ip.destination.to_string(), "198.51.100.2")
  assert_eq(ip.total_length, 29)
  assert_eq(ip.trailing_bytes, 1)
  assert_true(ip.checksum_valid)
  guard ip.transport is Icmp(icmp) else { fail("expected echo header") }
  assert_true(icmp.checksum_valid)
  guard icmp.echo is Some(echo) else { fail("expected echo fields") }
  assert_eq(echo.identifier, 0)
  assert_eq(echo.sequence, 1)
}
