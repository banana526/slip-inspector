///|
/// Byte positions in a hexadecimal source are zero-based. Line and column
/// positions are one-based, and columns count bytes in the original file.
pub(all) struct HexPosition {
  offset : Int64
  line : Int64
  column : Int64
}

///|
pub(all) suberror HexInputError {
  InvalidHexCharacter(HexPosition, Byte)
  IncompleteHexByte(HexPosition)
}

///|
priv enum HexState {
  BetweenBytes
  HighDigit(Int32, HexPosition)
  InComment
}

///|
/// Decodes ASCII hexadecimal pairs, with optional ASCII whitespace and
/// line comments introduced by '#'. A pair cannot span whitespace.
pub struct HexInput {
  priv mut state : HexState
  priv mut offset : Int64
  priv mut line : Int64
  priv mut column : Int64
  priv mut after_cr : Bool
}

///|
pub fn HexInput::new() -> HexInput {
  { state: BetweenBytes, offset: 0L, line: 1L, column: 1L, after_cr: false, }
}

///|
fn hex_digit(byte : Byte) -> Int32 {
  let code = byte.to_int()
  if byte >= b'0' && byte <= b'9' {
    code - b'0'.to_int()
  } else if byte >= b'a' && byte <= b'f' {
    code - b'a'.to_int() + 10
  } else if byte >= b'A' && byte <= b'F' {
    code - b'A'.to_int() + 10
  } else {
    -1
  }
}

///|
fn hex_whitespace(byte : Byte) -> Bool {
  byte == b' ' ||
  byte == b'\t' ||
  byte == b'\r' ||
  byte == b'\n' ||
  byte == b'\x0b' ||
  byte == b'\x0c'
}

///|
fn HexInput::advance(self : HexInput, byte : Byte) -> Unit {
  self.offset += 1L
  if byte == b'\r' {
    self.line += 1L
    self.column = 1L
    self.after_cr = true
  } else if byte == b'\n' {
    if !self.after_cr {
      self.line += 1L
    }
    self.column = 1L
    self.after_cr = false
  } else {
    self.column += 1L
    self.after_cr = false
  }
}

///|
fn HexInput::position(self : HexInput) -> HexPosition {
  { offset: self.offset, line: self.line, column: self.column, }
}

///|
/// Emit the decoded prefix before reporting the first malformed byte or pair.
/// Discard this parser after an error.
pub fn HexInput::feed_each(
  self : HexInput,
  source : Bytes,
  consume : (Bytes) -> Unit,
) -> Unit raise HexInputError {
  let decoded : Array[Byte] = []
  errdefer (if !decoded.is_empty() { consume(Bytes::from_array(decoded)) })
  for byte in source {
    match self.state {
      InComment =>
        if byte == b'\r' || byte == b'\n' {
          self.state = BetweenBytes
        }
      BetweenBytes =>
        if byte == b'#' {
          self.state = InComment
        } else if !hex_whitespace(byte) {
          let digit = hex_digit(byte)
          if digit < 0 {
            raise InvalidHexCharacter(self.position(), byte)
          }
          self.state = HighDigit(digit, self.position())
        }
      HighDigit(high, at) => {
        let low = hex_digit(byte)
        if low < 0 {
          if hex_whitespace(byte) || byte == b'#' {
            raise IncompleteHexByte(at)
          }
          raise InvalidHexCharacter(self.position(), byte)
        }
        decoded.push((high * 16 + low).to_byte())
        self.state = BetweenBytes
      }
    }
    self.advance(byte)
  }
  if !decoded.is_empty() {
    consume(Bytes::from_array(decoded))
  }
}

///|
/// Call at end of input to reject a final dangling digit.
pub fn HexInput::finish(self : HexInput) -> Unit raise HexInputError {
  if self.state is HighDigit(_, at) {
    raise IncompleteHexByte(at)
  }
}

///|
pub fn HexPosition::describe(self : HexPosition) -> String {
  "line \{self.line}, column \{self.column}, source byte \{self.offset}"
}

///|
pub fn HexInputError::describe(self : HexInputError) -> String {
  match self {
    InvalidHexCharacter(at, byte) =>
      "invalid hexadecimal character (byte \{byte.to_int()}) at \{at.describe()}"
    IncompleteHexByte(at) => "incomplete hexadecimal byte at \{at.describe()}"
  }
}
