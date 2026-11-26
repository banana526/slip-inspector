///|
fn usage() -> Unit {
  println("Usage: slip-inspector <capture-file | - | --demo>")
}

///|
fn inspect(input : String) -> Unit raise @slip.ConfigError {
  let decoder = @slip.Decoder::new()
  let mut frames = 0L
  let mut errors = 0L
  fn report(event : @slip.DecodeEvent) -> Unit {
    match event {
      Frame(at, payload) => {
        frames = frames + 1L
        println(
          "frame offset=\{at} length=\{payload.length()} hex=\{hex(payload)}",
        )
      }
      InvalidEscape(at, byte) => {
        errors = errors + 1L
        println(
          "error offset=\{at} invalid escape byte=0x\{hex(Bytes::from_array([byte]))}",
        )
      }
      TooLong(at) => {
        errors = errors + 1L
        println("error offset=\{at} frame exceeds 1006 decoded bytes")
      }
      Unterminated(at, pending_escape) => {
        errors = errors + 1L
        let reason = if pending_escape {
          "incomplete escape at EOF"
        } else {
          "missing delimiter at EOF"
        }
        println("error offset=\{at} \{reason}")
      }
    }
  }
  fn consume(chunk : Bytes) -> Unit {
    for event in decoder.feed(chunk) {
      report(event)
    }
  }
  if input == "--demo" {
    consume(b"\xc0a\xdb")
    consume(b"\xdc\xc0\xdbx\xc0ok\xc0")
  } else {
    let io_error = read_capture(input, consume)
    if !io_error.is_empty() {
      stderr("Cannot read capture: \{io_error}")
      set_status(1)
      return
    }
  }
  if decoder.finish() is Some(event) {
    report(event)
  }
  println("frames=\{frames} errors=\{errors}")
  if errors > 0L {
    set_status(2)
  }
}

///|
fn main {
  if argument_count() != 1 {
    usage()
    set_status(64)
    return
  }
  let input = first_argument()
  if input == "--help" {
    usage()
    return
  }
  inspect(input) catch {
    _ => {
      stderr("Cannot initialize SLIP decoder")
      set_status(1)
    }
  }
}
