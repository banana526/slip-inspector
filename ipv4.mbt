///|
pub(all) struct InternetAddress {
  first : Byte
  second : Byte
  third : Byte
  fourth : Byte
}

///|
pub fn InternetAddress::to_string(self : InternetAddress) -> String {
  "\{self.first.to_int()}.\{self.second.to_int()}.\{self.third.to_int()}.\{self.fourth.to_int()}"
}

///|
pub(all) struct HeaderOption {
  kind : Int32
  offset : Int32
  length : Int32
}

///|
pub(all) enum OptionScan {
  Options(Array[HeaderOption])
  MissingOptionLength(Int32)
  InvalidOptionLength(Int32, Int32)
}

///|
pub(all) enum Ipv4Error {
  EmptyPayload
  WrongVersion(Int32)
  ShortHeader(Int32)
  InvalidHeaderLength(Int32)
  IncompleteHeader(Int32, Int32)
  InvalidTotalLength(Int32, Int32)
  IncompletePacket(Int32, Int32)
}

///|
pub(all) struct TcpHeader {
  source_port : Int32
  destination_port : Int32
  sequence : Int64
  acknowledgment : Int64
  flags : Int32
  window : Int32
  header_length : Int32
  data_length : Int32
  checksum_valid : Bool
  options : OptionScan
}

///|
pub(all) struct UdpHeader {
  source_port : Int32
  destination_port : Int32
  length : Int32
  trailing_bytes : Int32
  checksum_valid : Bool?
}

///|
pub(all) struct EchoFields {
  identifier : Int32
  sequence : Int32
}

///|
pub(all) struct IcmpHeader {
  kind : Int32
  code : Int32
  echo : EchoFields?
  checksum_valid : Bool
}

///|
pub(all) enum Transport {
  Tcp(TcpHeader)
  Udp(UdpHeader)
  Icmp(IcmpHeader)
  Fragment
  Unrecognized
  ShortTransportHeader(Int32, Int32)
  InvalidTcpHeaderLength(Int32, Int32)
  InvalidUdpLength(Int32, Int32)
}

///|
pub(all) struct Ipv4Packet {
  source : InternetAddress
  destination : InternetAddress
  header_length : Int32
  total_length : Int32
  trailing_bytes : Int32
  ttl : Int32
  protocol : Int32
  dscp : Int32
  ecn : Int32
  identification : Int32
  reserved_flag : Bool
  dont_fragment : Bool
  more_fragments : Bool
  fragment_offset_bytes : Int32
  checksum_valid : Bool
  options : OptionScan
  transport : Transport
}

///|
fn octet(data : Bytes, index : Int32) -> Int32 {
  data[index].to_int()
}

///|
fn be16(data : Bytes, index : Int32) -> Int32 {
  octet(data, index) * 256 + octet(data, index + 1)
}

///|
fn be32(data : Bytes, index : Int32) -> Int64 {
  be16(data, index).to_int64() * 65536L + be16(data, index + 2).to_int64()
}

///|
fn address(data : Bytes, start : Int32) -> InternetAddress {
  {
    first: data[start],
    second: data[start + 1],
    third: data[start + 2],
    fourth: data[start + 3],
  }
}

///|
fn checksum_words(
  data : Bytes,
  start : Int32,
  stop : Int32,
  seed : Int32,
) -> Int32 {
  let mut sum = seed
  let mut index = start
  while index + 1 < stop {
    sum += be16(data, index)
    sum = (sum & 0xffff) + (sum >> 16)
    index += 2
  }
  if index < stop {
    sum += octet(data, index) << 8
  }
  (sum & 0xffff) + (sum >> 16)
}

///|
fn transport_checksum(
  data : Bytes,
  start : Int32,
  length : Int32,
  protocol : Int32,
) -> Bool {
  // Pseudo-header consists of the two on-wire addresses, protocol and length.
  let seed = checksum_words(data, 12, 20, protocol + length)
  checksum_words(data, start, start + length, seed) == 0xffff
}

///|
fn scan_options(data : Bytes, start : Int32, stop : Int32) -> OptionScan {
  let options : Array[HeaderOption] = []
  let mut at = start
  while at < stop {
    let kind = octet(data, at)
    if kind == 0 {
      options.push({ kind, offset: at, length: 1, })
      break
    }
    if kind == 1 {
      options.push({ kind, offset: at, length: 1, })
      at += 1
      continue
    }
    if at + 1 >= stop {
      return MissingOptionLength(at)
    }
    let length = octet(data, at + 1)
    if length < 2 || length > stop - at {
      return InvalidOptionLength(at, length)
    }
    options.push({ kind, offset: at, length, })
    at += length
  }
  Options(options)
}

///|
fn inspect_tcp(data : Bytes, start : Int32, length : Int32) -> Transport {
  if length < 20 {
    return ShortTransportHeader(20, length)
  }
  let control = octet(data, start + 12)
  let header_length = (control >> 4) * 4
  if header_length < 20 || header_length > length {
    return InvalidTcpHeaderLength(header_length, length)
  }
  Tcp({
    source_port: be16(data, start),
    destination_port: be16(data, start + 2),
    sequence: be32(data, start + 4),
    acknowledgment: be32(data, start + 8),
    flags: octet(data, start + 13),
    window: be16(data, start + 14),
    header_length,
    data_length: length - header_length,
    checksum_valid: transport_checksum(data, start, length, 6),
    options: scan_options(data, start + 20, start + header_length),
  })
}

///|
fn inspect_udp(data : Bytes, start : Int32, available : Int32) -> Transport {
  if available < 8 {
    return ShortTransportHeader(8, available)
  }
  let length = be16(data, start + 4)
  if length < 8 || length > available {
    return InvalidUdpLength(length, available)
  }
  let checksum_valid = if be16(data, start + 6) == 0 {
    None
  } else {
    Some(transport_checksum(data, start, length, 17))
  }
  Udp({
    source_port: be16(data, start),
    destination_port: be16(data, start + 2),
    length,
    trailing_bytes: available - length,
    checksum_valid,
  })
}

///|
fn inspect_icmp(data : Bytes, start : Int32, length : Int32) -> Transport {
  if length < 4 {
    return ShortTransportHeader(4, length)
  }
  let kind = octet(data, start)
  let echo = if kind == 0 || kind == 8 {
    if length < 8 {
      return ShortTransportHeader(8, length)
    }
    Some({ identifier: be16(data, start + 4), sequence: be16(data, start + 6), })
  } else {
    None
  }
  Icmp({
    kind,
    code: octet(data, start + 1),
    echo,
    checksum_valid: checksum_words(data, start, start + length, 0) == 0xffff,
  })
}

///|
fn inspect_transport(
  data : Bytes,
  start : Int32,
  length : Int32,
  protocol : Int32,
  fragmented : Bool,
) -> Transport {
  if fragmented {
    return Fragment
  }
  match protocol {
    6 => inspect_tcp(data, start, length)
    17 => inspect_udp(data, start, length)
    1 => inspect_icmp(data, start, length)
    _ => Unrecognized
  }
}

///|
/// Decode a complete IPv4 datagram from one SLIP payload. Damaged checksums and
/// unsupported transports still retain the network-layer information.
pub fn inspect_ipv4(data : Bytes) -> Result[Ipv4Packet, Ipv4Error] {
  let available = data.length()
  if available == 0 {
    return Err(EmptyPayload)
  }
  let version_and_length = octet(data, 0)
  let version = version_and_length >> 4
  if version != 4 {
    return Err(WrongVersion(version))
  }
  if available < 20 {
    return Err(ShortHeader(available))
  }
  let header_length = (version_and_length & 15) * 4
  if header_length < 20 {
    return Err(InvalidHeaderLength(header_length))
  }
  if header_length > available {
    return Err(IncompleteHeader(header_length, available))
  }
  let total_length = be16(data, 2)
  if total_length < header_length {
    return Err(InvalidTotalLength(total_length, header_length))
  }
  if total_length > available {
    return Err(IncompletePacket(total_length, available))
  }
  let traffic = octet(data, 1)
  let fragment = be16(data, 6)
  let more_fragments = (fragment & 0x2000) != 0
  let fragment_offset_bytes = (fragment & 0x1fff) * 8
  let protocol = octet(data, 9)
  Ok({
    source: address(data, 12),
    destination: address(data, 16),
    header_length,
    total_length,
    trailing_bytes: available - total_length,
    ttl: octet(data, 8),
    protocol,
    dscp: traffic >> 2,
    ecn: traffic & 3,
    identification: be16(data, 4),
    reserved_flag: (fragment & 0x8000) != 0,
    dont_fragment: (fragment & 0x4000) != 0,
    more_fragments,
    fragment_offset_bytes,
    checksum_valid: checksum_words(data, 0, header_length, 0) == 0xffff,
    options: scan_options(data, 20, header_length),
    transport: inspect_transport(
      data,
      header_length,
      total_length - header_length,
      protocol,
      more_fragments || fragment_offset_bytes != 0,
    ),
  })
}
