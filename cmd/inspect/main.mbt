///|
fn usage() -> Unit {
  println(
    "Usage: slip-inspector [--jsonl] [--summary] [--sync-on-end] [--max-frame-size N] <capture-file | - | --demo>",
  )
}

///|
fn json_line(record : Json) -> Unit {
  println(record.stringify())
}

///|
fn inspect(
  input : String,
  jsonl : Bool,
  limit : Int32,
  sync_on_end : Bool,
  summary : Bool,
) -> Unit raise @slip.ConfigError {
  let decoder = @slip.Decoder::new(max_frame_size=limit, sync_on_end~)
  let mut frames = 0L
  let mut errors = 0L
  fn report(event : @slip.DecodeEvent) -> Unit {
    if summary {
      match event {
        Frame(_, _) => frames += 1L
        _ => errors += 1L
      }
      return
    }
    match event {
      Frame(at, payload) => {
        frames = frames + 1L
        let data = hex(payload)
        if jsonl {
          json_line({
            "type": "frame",
            "offset": Json::string(at.to_string()),
            "length": Json::number(payload.length().to_double()),
            "hex": Json::string(data),
          })
        } else {
          println("frame offset=\{at} length=\{payload.length()} hex=\{data}")
        }
      }
      InvalidEscape(at, byte) => {
        errors = errors + 1L
        let data = hex(Bytes::from_array([byte]))
        if jsonl {
          json_line({
            "type": "error",
            "offset": Json::string(at.to_string()),
            "code": "invalid_escape",
            "byte_hex": Json::string(data),
          })
        } else {
          println("error offset=\{at} invalid escape byte=0x\{data}")
        }
      }
      TooLong(at) => {
        errors = errors + 1L
        if jsonl {
          json_line({
            "type": "error",
            "offset": Json::string(at.to_string()),
            "code": "too_long",
            "limit": Json::number(limit.to_double()),
          })
        } else {
          println("error offset=\{at} frame exceeds \{limit} decoded bytes")
        }
      }
      Unterminated(at, pending_escape) => {
        errors = errors + 1L
        if jsonl {
          let code = if pending_escape {
            "incomplete_escape"
          } else {
            "missing_delimiter"
          }
          json_line({
            "type": "error",
            "offset": Json::string(at.to_string()),
            "code": Json::string(code),
          })
        } else {
          let reason = if pending_escape {
            "incomplete escape at EOF"
          } else {
            "missing delimiter at EOF"
          }
          println("error offset=\{at} \{reason}")
        }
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
  if jsonl {
    json_line({
      "type": "summary",
      "frames": Json::string(frames.to_string()),
      "errors": Json::string(errors.to_string()),
    })
  } else {
    println("frames=\{frames} errors=\{errors}")
  }
  if errors > 0L {
    set_status(2)
  }
}

///|
fn main {
  let count = argument_count()
  if count == 1 && argument(0) == "--help" {
    usage()
    return
  }
  let mut summary = false
  let mut jsonl = false
  let mut sync_on_end = false
  let mut limit = 1006
  let mut index = 0
  while index < count - 1 {
    match argument(index) {
      "--sync-on-end" => sync_on_end = true
      "--summary" => summary = true
      "--jsonl" => jsonl = true
      "--max-frame-size" => {
        index += 1
        let value = argument(index)
        let parsed = parse_limit(value)
        if parsed <= 0 {
          stderr("--max-frame-size requires a positive decimal integer")
          set_status(64)
          return
        }
        limit = parsed
      }
      _ => {
        usage()
        set_status(64)
        return
      }
    }
    index += 1
  }
  if index >= count ||
    argument(index) == "--sync-on-end" ||
    argument(index) == "--summary" ||
    argument(index) == "--jsonl" ||
    argument(index) == "--max-frame-size" {
    usage()
    set_status(64)
    return
  }
  inspect(argument(index), jsonl, limit, sync_on_end, summary) catch {
    _ => {
      stderr("Cannot initialize SLIP decoder")
      set_status(1)
    }
  }
}
