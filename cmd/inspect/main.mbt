///|
fn usage() -> Unit {
  println(
    "Usage: slip-inspector [--jsonl] [--summary] [--capture-stats] [--hex-input] [--ipv4] [--sync-on-end] [--max-frame-size N] <capture-file | - | --demo>",
  )
  println(
    "Use --hex-input for ASCII hexadecimal logs and --ipv4 for IPv4 details.",
  )
}

///|
fn json_line(record : Json) -> Unit {
  println(record.stringify())
}

///|
struct InspectOptions {
  jsonl : Bool
  limit : Int32
  sync_on_end : Bool
  summary : Bool
  hex_input : Bool
  capture_stats : Bool
  ipv4 : Bool
}

///|
fn inspect(
  input : String,
  options : InspectOptions,
) -> Unit raise @slip.ConfigError {
  let { jsonl, limit, sync_on_end, summary, .. } = options
  let counter = if options.capture_stats {
    Some(@slip.CaptureCounter::new())
  } else {
    None
  }
  let mut frames = 0L
  let mut errors = 0L
  fn count_frame(length : Int32) -> Unit {
    frames += 1L
    if counter is Some(stats) {
      stats.add_frame(length)
    }
  }
  fn report(event : @slip.DecodeEvent) -> Unit {
    if event is Frame(at, payload) {
      count_frame(payload.length())
      report_frame(at, payload, jsonl, options.ipv4)
      return
    }
    errors += 1L
    if counter is Some(stats) {
      stats.add_event(event)
    }
    if summary {
      return
    }
    match event {
      Frame(_, _) => ()
      InvalidEscape(at, byte) => {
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
      TooLong(at) =>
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
      Unterminated(at, pending_escape) =>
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
  let (consume_wire, finish_stream) = if summary {
    let scanner = @slip.FrameScanner::new(max_frame_size=limit, sync_on_end~)
    (
      chunk => {
        scanner.feed_each(chunk, (_, length) => count_frame(length), report)
      },
      () => scanner.finish(),
    )
  } else {
    let decoder = @slip.Decoder::new(max_frame_size=limit, sync_on_end~)
    (chunk => decoder.feed_each(chunk, report), () => decoder.finish())
  }
  fn consume(chunk : Bytes) -> Unit {
    if counter is Some(stats) {
      stats.add_wire(chunk)
    }
    consume_wire(chunk)
  }
  if input == "--demo" {
    consume(b"\xc0a\xdb")
    consume(b"\xdc\xc0\xdbx\xc0ok\xc0")
  } else {
    let io_error = if options.hex_input {
      read_hex_capture(input, consume)
    } else {
      read_capture(input, chunk => {
        consume(chunk)
        true
      })
    }
    if !io_error.is_empty() {
      stderr("Cannot read capture: \{io_error}")
      set_status(1)
      return
    }
  }
  if finish_stream() is Some(event) {
    report(event)
  }
  if counter is Some(stats) {
    let snapshot = stats.snapshot()
    if jsonl {
      json_line(stats_record(snapshot))
    } else {
      stats_text(snapshot)
    }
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
fn read_hex_capture(path : String, consume : (Bytes) -> Unit) -> String {
  let parser = @slip.HexInput::new()
  let mut hex_error = ""
  let io_error = read_capture(path, source => {
    try {
      parser.feed_each(source, consume)
      true
    } catch {
      error => {
        hex_error = error.describe()
        false
      }
    }
  })
  if !hex_error.is_empty() {
    return hex_error
  }
  if !io_error.is_empty() {
    return io_error
  }
  try {
    parser.finish()
    ""
  } catch {
    error => error.describe()
  }
}

///|
fn is_option(value : String) -> Bool {
  match value {
    "--sync-on-end"
    | "--summary"
    | "--jsonl"
    | "--max-frame-size"
    | "--capture-stats"
    | "--hex-input"
    | "--ipv4"
    | "--help" => true
    _ => false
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
  let mut capture_stats = false
  let mut hex_input = false
  let mut ipv4 = false
  let mut limit = 1006
  let mut index = 0
  while index < count - 1 {
    match argument(index) {
      "--sync-on-end" => sync_on_end = true
      "--summary" => summary = true
      "--jsonl" => jsonl = true
      "--capture-stats" => capture_stats = true
      "--hex-input" => hex_input = true
      "--ipv4" => ipv4 = true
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
  if index >= count || is_option(argument(index)) {
    usage()
    set_status(64)
    return
  }
  let input = argument(index)
  if (hex_input && input == "--demo") || (ipv4 && summary) {
    let reason = if hex_input && input == "--demo" {
      "--hex-input requires a file or standard input"
    } else {
      "--ipv4 requires frame output and cannot be combined with --summary"
    }
    stderr(reason)
    set_status(64)
    return
  }
  inspect(input, {
    jsonl,
    limit,
    sync_on_end,
    summary,
    hex_input,
    capture_stats,
    ipv4,
  }) catch {
    _ => {
      stderr("Cannot initialize SLIP decoder")
      set_status(1)
    }
  }
}
