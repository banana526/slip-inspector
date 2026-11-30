///|
fn decimal(value : Int64) -> Json {
  Json::string(value.to_string())
}

///|
fn integer(value : Int32) -> Json {
  Json::number(value.to_double())
}

///|
fn optional_offset(value : Int64?) -> Json {
  match value {
    Some(offset) => decimal(offset)
    None => Json::null()
  }
}

///|
fn optional_length(value : Int32?) -> Json {
  match value {
    Some(length) => integer(length)
    None => Json::null()
  }
}

///|
fn optional_checksum(value : Bool?) -> Json {
  match value {
    Some(valid) => Json::boolean(valid)
    None => Json::null()
  }
}

///|
fn stats_record(stats : @slip.CaptureStats) -> Json {
  let errors = stats.errors
  let lengths = stats.lengths
  {
    "type": "capture_stats",
    "wire_bytes": decimal(stats.wire_bytes),
    "delimiters": decimal(stats.delimiters),
    "valid_frames": decimal(stats.valid_frames),
    "payload_bytes": decimal(stats.payload_bytes),
    "errors": {
      "invalid_escape": decimal(errors.invalid_escapes),
      "too_long": decimal(errors.too_long),
      "incomplete_escape": decimal(errors.incomplete_escapes),
      "missing_delimiter": decimal(errors.missing_delimiters),
      "first_offset": optional_offset(errors.first_offset),
      "last_offset": optional_offset(errors.last_offset),
    },
    "lengths": {
      "shortest": optional_length(lengths.shortest),
      "longest": optional_length(lengths.longest),
      "1_32": decimal(lengths.at_most_32),
      "33_128": decimal(lengths.from_33_to_128),
      "129_512": decimal(lengths.from_129_to_512),
      "513_plus": decimal(lengths.over_512),
    },
  }
}

///|
fn stats_text(stats : @slip.CaptureStats) -> Unit {
  let lengths = stats.lengths
  let errors = stats.errors
  let shortest = match lengths.shortest {
    Some(value) => value.to_string()
    None => "-"
  }
  let longest = match lengths.longest {
    Some(value) => value.to_string()
    None => "-"
  }
  let first_error = match errors.first_offset {
    Some(value) => value.to_string()
    None => "-"
  }
  let last_error = match errors.last_offset {
    Some(value) => value.to_string()
    None => "-"
  }
  println(
    "capture wire_bytes=\{stats.wire_bytes} delimiters=\{stats.delimiters} payload_bytes=\{stats.payload_bytes}",
  )
  println(
    "lengths min=\{shortest} max=\{longest} 1-32=\{lengths.at_most_32} 33-128=\{lengths.from_33_to_128} 129-512=\{lengths.from_129_to_512} 513+=\{lengths.over_512}",
  )
  println(
    "diagnostics invalid_escape=\{errors.invalid_escapes} too_long=\{errors.too_long} incomplete_escape=\{errors.incomplete_escapes} missing_delimiter=\{errors.missing_delimiters} first=\{first_error} last=\{last_error}",
  )
}

///|
fn option_record(scan : @slip.OptionScan) -> Json {
  match scan {
    Options(options) =>
      Json::array(
        options.map(option => {
          "kind": integer(option.kind),
          "offset": integer(option.offset),
          "length": integer(option.length),
        }),
      )
    MissingOptionLength(at) =>
      { "error": Json::string("missing_option_length"), "offset": integer(at) }
    InvalidOptionLength(at, length) =>
      {
        "error": Json::string("invalid_option_length"),
        "offset": integer(at),
        "length": integer(length),
      }
  }
}

///|
fn echo_record(echo : @slip.EchoFields?) -> Json {
  match echo {
    Some(fields) =>
      {
        "identifier": integer(fields.identifier),
        "sequence": integer(fields.sequence),
      }
    None => Json::null()
  }
}

///|
fn transport_record(transport : @slip.Transport) -> Json {
  match transport {
    Tcp(header) =>
      {
        "kind": Json::string("tcp"),
        "source_port": integer(header.source_port),
        "destination_port": integer(header.destination_port),
        "sequence": decimal(header.sequence),
        "acknowledgment": decimal(header.acknowledgment),
        "flags": integer(header.flags),
        "window": integer(header.window),
        "header_length": integer(header.header_length),
        "data_length": integer(header.data_length),
        "checksum_valid": Json::boolean(header.checksum_valid),
        "options": option_record(header.options),
      }
    Udp(header) =>
      {
        "kind": Json::string("udp"),
        "source_port": integer(header.source_port),
        "destination_port": integer(header.destination_port),
        "length": integer(header.length),
        "trailing_bytes": integer(header.trailing_bytes),
        "checksum_valid": optional_checksum(header.checksum_valid),
      }
    Icmp(header) =>
      {
        "kind": Json::string("icmp"),
        "type": integer(header.kind),
        "code": integer(header.code),
        "echo": echo_record(header.echo),
        "checksum_valid": Json::boolean(header.checksum_valid),
      }
    Fragment => { "kind": Json::string("fragment") }
    Unrecognized => { "kind": Json::string("unrecognized") }
    ShortTransportHeader(required, available) =>
      {
        "error": Json::string("short_transport_header"),
        "required": integer(required),
        "available": integer(available),
      }
    InvalidTcpHeaderLength(length, available) =>
      {
        "error": Json::string("invalid_tcp_header_length"),
        "length": integer(length),
        "available": integer(available),
      }
    InvalidUdpLength(length, available) =>
      {
        "error": Json::string("invalid_udp_length"),
        "length": integer(length),
        "available": integer(available),
      }
  }
}

///|
fn ipv4_record(payload : Bytes) -> Json {
  match @slip.inspect_ipv4(payload) {
    Ok(packet) =>
      {
        "source": Json::string(packet.source.to_string()),
        "destination": Json::string(packet.destination.to_string()),
        "header_length": integer(packet.header_length),
        "total_length": integer(packet.total_length),
        "trailing_bytes": integer(packet.trailing_bytes),
        "ttl": integer(packet.ttl),
        "protocol": integer(packet.protocol),
        "dscp": integer(packet.dscp),
        "ecn": integer(packet.ecn),
        "identification": integer(packet.identification),
        "reserved_flag": Json::boolean(packet.reserved_flag),
        "dont_fragment": Json::boolean(packet.dont_fragment),
        "more_fragments": Json::boolean(packet.more_fragments),
        "fragment_offset_bytes": integer(packet.fragment_offset_bytes),
        "checksum_valid": Json::boolean(packet.checksum_valid),
        "options": option_record(packet.options),
        "transport": transport_record(packet.transport),
      }
    Err(EmptyPayload) => { "error": Json::string("empty_payload") }
    Err(WrongVersion(version)) =>
      { "error": Json::string("wrong_version"), "version": integer(version) }
    Err(ShortHeader(available)) =>
      {
        "error": Json::string("short_ipv4_header"),
        "available": integer(available),
      }
    Err(InvalidHeaderLength(length)) =>
      {
        "error": Json::string("invalid_ipv4_header_length"),
        "length": integer(length),
      }
    Err(IncompleteHeader(length, available)) =>
      {
        "error": Json::string("incomplete_ipv4_header"),
        "length": integer(length),
        "available": integer(available),
      }
    Err(InvalidTotalLength(length, header_length)) =>
      {
        "error": Json::string("invalid_ipv4_total_length"),
        "length": integer(length),
        "header_length": integer(header_length),
      }
    Err(IncompletePacket(length, available)) =>
      {
        "error": Json::string("incomplete_ipv4_packet"),
        "length": integer(length),
        "available": integer(available),
      }
  }
}

///|
fn report_frame(at : Int64, payload : Bytes, jsonl : Bool, ipv4 : Bool) -> Unit {
  let data = hex(payload)
  if jsonl {
    let fields : Map[String, Json] = {
      "type": Json::string("frame"),
      "offset": decimal(at),
      "length": integer(payload.length()),
      "hex": Json::string(data),
    }
    if ipv4 {
      fields["ipv4"] = ipv4_record(payload)
    }
    json_line(Json::object(fields))
  } else {
    let detail = if ipv4 {
      " ipv4=\{ipv4_record(payload).stringify()}"
    } else {
      ""
    }
    println(
      "frame offset=\{at} length=\{payload.length()} hex=\{data}\{detail}",
    )
  }
}
