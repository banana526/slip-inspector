///|
pub(all) struct FrameLengths {
  shortest : Int32?
  longest : Int32?
  at_most_32 : Int64
  from_33_to_128 : Int64
  from_129_to_512 : Int64
  over_512 : Int64
}

///|
pub(all) struct CaptureErrors {
  invalid_escapes : Int64
  too_long : Int64
  incomplete_escapes : Int64
  missing_delimiters : Int64
  first_offset : Int64?
  last_offset : Int64?
}

///|
pub(all) struct CaptureStats {
  wire_bytes : Int64
  delimiters : Int64
  valid_frames : Int64
  payload_bytes : Int64
  errors : CaptureErrors
  lengths : FrameLengths
}

///|
/// Aggregates capture diagnostics without retaining individual frames.
/// Feed wire bytes and matching decode events in stream order.
pub struct CaptureCounter {
  priv mut wire_bytes : Int64
  priv mut delimiters : Int64
  priv mut valid_frames : Int64
  priv mut payload_bytes : Int64
  priv mut shortest : Int32?
  priv mut longest : Int32?
  priv mut at_most_32 : Int64
  priv mut from_33_to_128 : Int64
  priv mut from_129_to_512 : Int64
  priv mut over_512 : Int64
  priv mut invalid_escapes : Int64
  priv mut too_long : Int64
  priv mut incomplete_escapes : Int64
  priv mut missing_delimiters : Int64
  priv mut first_error : Int64?
  priv mut last_error : Int64?
}

///|
pub fn CaptureCounter::new() -> CaptureCounter {
  {
    wire_bytes: 0L,
    delimiters: 0L,
    valid_frames: 0L,
    payload_bytes: 0L,
    shortest: None,
    longest: None,
    at_most_32: 0L,
    from_33_to_128: 0L,
    from_129_to_512: 0L,
    over_512: 0L,
    invalid_escapes: 0L,
    too_long: 0L,
    incomplete_escapes: 0L,
    missing_delimiters: 0L,
    first_error: None,
    last_error: None,
  }
}

///|
pub fn CaptureCounter::add_wire(self : CaptureCounter, chunk : Bytes) -> Unit {
  self.wire_bytes += chunk.length().to_int64()
  for byte in chunk {
    if byte == end_byte {
      self.delimiters += 1L
    }
  }
}

///|
/// Record one nonempty decoded frame, given just its length.
pub fn CaptureCounter::add_frame(self : CaptureCounter, length : Int32) -> Unit {
  self.valid_frames += 1L
  self.payload_bytes += length.to_int64()
  match self.shortest {
    Some(current) if current <= length => ()
    _ => self.shortest = Some(length)
  }
  match self.longest {
    Some(current) if current >= length => ()
    _ => self.longest = Some(length)
  }
  if length <= 32 {
    self.at_most_32 += 1L
  } else if length <= 128 {
    self.from_33_to_128 += 1L
  } else if length <= 512 {
    self.from_129_to_512 += 1L
  } else {
    self.over_512 += 1L
  }
}

///|
fn CaptureCounter::add_error(self : CaptureCounter, at : Int64) -> Unit {
  if self.first_error is None {
    self.first_error = Some(at)
  }
  self.last_error = Some(at)
}

///|
pub fn CaptureCounter::add_event(
  self : CaptureCounter,
  event : DecodeEvent,
) -> Unit {
  match event {
    Frame(_, payload) => self.add_frame(payload.length())
    InvalidEscape(at, _) => {
      self.invalid_escapes += 1L
      self.add_error(at)
    }
    TooLong(at) => {
      self.too_long += 1L
      self.add_error(at)
    }
    Unterminated(at, true) => {
      self.incomplete_escapes += 1L
      self.add_error(at)
    }
    Unterminated(at, false) => {
      self.missing_delimiters += 1L
      self.add_error(at)
    }
  }
}

///|
pub fn CaptureCounter::snapshot(self : CaptureCounter) -> CaptureStats {
  {
    wire_bytes: self.wire_bytes,
    delimiters: self.delimiters,
    valid_frames: self.valid_frames,
    payload_bytes: self.payload_bytes,
    errors: {
      invalid_escapes: self.invalid_escapes,
      too_long: self.too_long,
      incomplete_escapes: self.incomplete_escapes,
      missing_delimiters: self.missing_delimiters,
      first_offset: self.first_error,
      last_offset: self.last_error,
    },
    lengths: {
      shortest: self.shortest,
      longest: self.longest,
      at_most_32: self.at_most_32,
      from_33_to_128: self.from_33_to_128,
      from_129_to_512: self.from_129_to_512,
      over_512: self.over_512,
    },
  }
}
