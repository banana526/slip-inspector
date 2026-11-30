///|
let end_byte : Byte = b'\xc0'

///|
let escape_byte : Byte = b'\xdb'

///|
let escaped_end : Byte = b'\xdc'

///|
let escaped_escape : Byte = b'\xdd'

///|
pub(all) enum DecodeEvent {
  Frame(Int64, Bytes)
  InvalidEscape(Int64, Byte)
  TooLong(Int64)
  Unterminated(Int64, Bool)
}

///|
pub(all) suberror ConfigError {
  NonPositiveLimit(Int32)
}

///|
pub struct Decoder {
  sync_on_end : Bool
  limit : Int32
  payload : Array[Byte]
  keep_payload : Bool
  mut payload_length : Int32
  mut offset : Int64
  mut frame_start : Int64
  mut escaping : Bool
  mut discarding : Bool
}

///|
pub fn Decoder::new(
  sync_on_end~ : Bool = false,
  max_frame_size~ : Int32 = 1006,
) -> Decoder raise ConfigError {
  new_decoder(sync_on_end, max_frame_size, true)
}

///|
fn new_decoder(
  sync_on_end : Bool,
  max_frame_size : Int32,
  keep_payload : Bool,
) -> Decoder raise ConfigError {
  if max_frame_size <= 0 {
    raise NonPositiveLimit(max_frame_size)
  }
  {
    sync_on_end,
    limit: max_frame_size,
    payload: [],
    keep_payload,
    payload_length: 0,
    offset: 0L,
    frame_start: 0L,
    escaping: false,
    discarding: sync_on_end,
  }
}

///|
/// Encode one nonempty payload. An empty payload has no wire representation.
pub fn encode(payload : Bytes, leading_end~ : Bool = true) -> Bytes {
  if payload.length() == 0 {
    return b""
  }
  let framed : Array[Byte] = []
  if leading_end {
    framed.push(end_byte)
  }
  for byte in payload {
    if byte == end_byte {
      framed.push(escape_byte)
      framed.push(escaped_end)
    } else if byte == escape_byte {
      framed.push(escape_byte)
      framed.push(escaped_escape)
    } else {
      framed.push(byte)
    }
  }
  framed.push(end_byte)
  Bytes::from_array(framed)
}

///|
fn Decoder::append_payload(
  self : Decoder,
  byte : Byte,
  at : Int64,
  emit : (DecodeEvent) -> Unit,
) -> Unit {
  if self.payload_length == self.limit {
    emit(TooLong(at))
    self.clear_payload()
    self.discarding = true
  } else {
    self.payload_length += 1
    if self.keep_payload {
      self.payload.push(byte)
    }
  }
}

///|
fn Decoder::clear_payload(self : Decoder) -> Unit {
  if self.keep_payload {
    self.payload.clear()
  }
  self.payload_length = 0
}

///|
/// Consume a capture chunk. Offsets count raw bytes from the start of the stream.
pub fn Decoder::feed(self : Decoder, chunk : Bytes) -> Array[DecodeEvent] {
  let events : Array[DecodeEvent] = []
  self.feed_each(chunk, event => events.push(event))
  events
}

///|
/// Deliver events as their wire bytes are consumed. Finish the callback before
/// feeding or resetting this decoder again. Frame payloads are owned snapshots.
pub fn Decoder::feed_each(
  self : Decoder,
  chunk : Bytes,
  emit : (DecodeEvent) -> Unit,
) -> Unit {
  self.scan(
    chunk,
    (at, _) => emit(Frame(at, Bytes::from_array(self.payload))),
    emit,
  )
}

///|
fn Decoder::scan(
  self : Decoder,
  chunk : Bytes,
  frame : (Int64, Int32) -> Unit,
  emit : (DecodeEvent) -> Unit,
) -> Unit {
  for byte in chunk {
    let at = self.offset
    self.offset = self.offset + 1L
    if byte == end_byte {
      if self.escaping {
        emit(InvalidEscape(at, byte))
      } else if !self.discarding && self.payload_length > 0 {
        frame(self.frame_start, self.payload_length)
      }
      self.clear_payload()
      self.escaping = false
      self.discarding = false
      self.frame_start = self.offset
    } else if self.discarding {
      continue
    } else if self.escaping {
      self.escaping = false
      if byte == escaped_end {
        self.append_payload(end_byte, at, emit)
      } else if byte == escaped_escape {
        self.append_payload(escape_byte, at, emit)
      } else {
        emit(InvalidEscape(at, byte))
        self.clear_payload()
        self.discarding = true
      }
    } else if byte == escape_byte {
      self.escaping = true
    } else {
      self.append_payload(byte, at, emit)
    }
  }
}

///|
/// Report any partial final frame and reset this decoder for a new stream.
pub fn Decoder::finish(self : Decoder) -> DecodeEvent? {
  let event = if !self.discarding && (self.escaping || self.payload_length > 0) {
    Some(Unterminated(self.frame_start, self.escaping))
  } else {
    None
  }
  self.clear_payload()
  self.offset = 0L
  self.frame_start = 0L
  self.escaping = false
  self.discarding = self.sync_on_end
  event
}

///|
/// Scans frame lengths and diagnostics without buffering decoded payloads.
pub struct FrameScanner {
  priv decoder : Decoder
}

///|
pub fn FrameScanner::new(
  sync_on_end~ : Bool = false,
  max_frame_size~ : Int32 = 1006,
) -> FrameScanner raise ConfigError {
  { decoder: new_decoder(sync_on_end, max_frame_size, false), }
}

///|
/// Supplies the raw start offset and decoded length for each valid frame.
/// The second callback receives only errors. Complete callbacks before calling
/// the same scanner again.
pub fn FrameScanner::feed_each(
  self : FrameScanner,
  chunk : Bytes,
  frame : (Int64, Int32) -> Unit,
  error : (DecodeEvent) -> Unit,
) -> Unit {
  self.decoder.scan(chunk, frame, error)
}

///|
pub fn FrameScanner::finish(self : FrameScanner) -> DecodeEvent? {
  self.decoder.finish()
}
