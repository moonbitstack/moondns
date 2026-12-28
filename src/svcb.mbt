// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Strongly typed RFC 9460 / RFC 9461 SvcParam view.
#derive(Eq, Debug)
pub(all) enum SvcParamView {
  Mandatory(Array[Int32]) // Key 0: mandatory SvcParamKey list.
  Alpn(Array[Bytes]) // Key 1: ordered ALPN protocol IDs (e.g. `h3`, `h2`).
  NoDefaultAlpn // Key 2: disallow default ALPN.
  Port(Int32) // Key 3: alternative port number.
  Ipv4Hint(Array[@moonip.Addr]) // Key 4: IPv4 address hints.
  Ech(Bytes) // Key 5: TLS Encrypted Client Hello EchConfigList.
  Ipv6Hint(Array[@moonip.Addr]) // Key 6: IPv6 address hints.
  DohPath(String) // Key 7 (RFC 9461): DoH URI template.
  UnknownParam(key~ : Int32, value~ : Bytes) // Open escape hatch for extension keys.
}

///|
/// Decode a raw `SvcParam` TLV entry into its strongly typed RFC 9460/9461 view.
pub fn SvcParam::decode_view(self : SvcParam) -> SvcParamView raise Refused {
  let raw = self.value
  match self.key & 0xffff {
    0 => {
      if raw.length() % 2 != 0 {
        raise InvalidRData(
          rtype=64,
          reason="mandatory SvcParam length must be even",
        )
      }
      let keys : Array[Int32] = []
      let mut i = 0
      while i < raw.length() {
        keys.push((raw[i].to_int() << 8) | raw[i + 1].to_int())
        i = i + 2
      }
      Mandatory(keys)
    }
    1 => {
      let protos : Array[Bytes] = []
      let mut i = 0
      while i < raw.length() {
        let plen = raw[i].to_int()
        if plen == 0 || i + 1 + plen > raw.length() {
          raise InvalidRData(rtype=64, reason="malformed alpn SvcParam")
        }
        protos.push(raw[i + 1:i + 1 + plen].to_owned())
        i = i + 1 + plen
      }
      Alpn(protos)
    }
    2 => {
      if raw.length() != 0 {
        raise InvalidRData(
          rtype=64,
          reason="no-default-alpn SvcParam must be empty",
        )
      }
      NoDefaultAlpn
    }
    3 => {
      if raw.length() != 2 {
        raise InvalidRData(rtype=64, reason="port SvcParam must be 2 bytes")
      }
      Port((raw[0].to_int() << 8) | raw[1].to_int())
    }
    4 => {
      if raw.length() % 4 != 0 {
        raise InvalidRData(
          rtype=64,
          reason="ipv4hint length must be a multiple of 4",
        )
      }
      let addrs : Array[@moonip.Addr] = []
      let mut i = 0
      while i < raw.length() {
        let addr = @moonip.Addr::decode(raw[i:i + 4]) catch {
          err => raise InvalidRData(rtype=64, reason="\{err}")
        }
        addrs.push(addr)
        i = i + 4
      }
      Ipv4Hint(addrs)
    }
    5 => Ech(raw)
    6 => {
      if raw.length() % 16 != 0 {
        raise InvalidRData(
          rtype=64,
          reason="ipv6hint length must be a multiple of 16",
        )
      }
      let addrs : Array[@moonip.Addr] = []
      let mut i = 0
      while i < raw.length() {
        let addr = @moonip.Addr::decode(raw[i:i + 16]) catch {
          err => raise InvalidRData(rtype=64, reason="\{err}")
        }
        addrs.push(addr)
        i = i + 16
      }
      Ipv6Hint(addrs)
    }
    7 => {
      let s = @utf8.decode(raw[:]) catch {
        _ => raise InvalidRData(rtype=64, reason="dohpath must be valid UTF-8")
      }
      DohPath(s)
    }
    k => UnknownParam(key=k, value=raw)
  }
}

///|
/// Encode a typed `SvcParamView` back into a raw wire `SvcParam`.
pub fn SvcParamView::encode_param(
  self : SvcParamView,
) -> SvcParam raise Refused {
  match self {
    Mandatory(keys) => {
      let buf = Buffer(capacity=keys.length() * 2)
      for k in keys {
        @fixed.write_u16(buf, k & 0xffff)
      }
      { key: 0, value: buf.to_bytes(), }
    }
    Alpn(protos) => {
      let buf = Buffer(capacity=16)
      for p in protos {
        if p.length() == 0 || p.length() > 255 {
          raise InvalidRData(rtype=64, reason="alpn protocol length 1..255")
        }
        buf.write_byte(p.length().to_byte())
        buf.write_bytesview(p[:])
      }
      { key: 1, value: buf.to_bytes(), }
    }
    NoDefaultAlpn => { key: 2, value: b"", }
    Port(port) => {
      let buf = Buffer(capacity=2)
      @fixed.write_u16(buf, port & 0xffff)
      { key: 3, value: buf.to_bytes(), }
    }
    Ipv4Hint(addrs) => {
      let buf = Buffer(capacity=addrs.length() * 4)
      for a in addrs {
        if !a.is_v4() {
          raise InvalidRData(rtype=64, reason="ipv4hint requires IPv4 address")
        }
        buf.write_bytesview(a.encode()[:])
      }
      { key: 4, value: buf.to_bytes(), }
    }
    Ech(cfg) => { key: 5, value: cfg, }
    Ipv6Hint(addrs) => {
      let buf = Buffer(capacity=addrs.length() * 16)
      for a in addrs {
        if !a.is_v6() {
          raise InvalidRData(rtype=64, reason="ipv6hint requires IPv6 address")
        }
        buf.write_bytesview(a.encode()[:])
      }
      { key: 6, value: buf.to_bytes(), }
    }
    DohPath(path) => { key: 7, value: @utf8.encode(path), }
    UnknownParam(key~, value~) => { key: key & 0xffff, value, }
  }
}

///|
/// Extract the raw RFC 9460 `ech` (`EchConfigList`) bytes from an `SVCB`/`HTTPS` param list.
pub fn extract_ech(params : ArrayView[SvcParam]) -> Bytes? {
  for p in params {
    if (p.key & 0xffff) == 5 {
      return Some(p.value)
    }
  }
  None
}

///|
/// Extract the ordered ALPN protocol IDs from an `SVCB`/`HTTPS` param list.
pub fn extract_alpn(params : ArrayView[SvcParam]) -> Array[Bytes] raise Refused {
  for p in params {
    if (p.key & 0xffff) == 1 {
      match p.decode_view() {
        Alpn(list) => return list
        _ => ()
      }
    }
  }
  []
}

///|
fn encode_caa(
  sub : Buffer,
  flags : Int32,
  tag : String,
  value : Bytes,
) -> Unit raise Refused {
  if tag.length() == 0 || tag.length() > 255 {
    raise InvalidRData(rtype=257, reason="CAA tag length must be 1..255")
  }
  sub.write_byte((flags & 0xff).to_byte())
  sub.write_byte(tag.length().to_byte())
  for ch in tag {
    let cp = ch.to_int()
    let ok = (cp >= 'a' && cp <= 'z') ||
      (cp >= 'A' && cp <= 'Z') ||
      (cp >= '0' && cp <= '9')
    if !ok {
      raise InvalidRData(rtype=257, reason="CAA tag must be ASCII alphanumeric")
    }
    sub.write_byte(cp.to_byte())
  }
  sub.write_bytesview(value[:])
}

///|
fn decode_caa(
  cur : @slice.Cursor,
  rdlength : Int32,
  rdata_end : Int32,
) -> RData raise Refused {
  if rdlength < 2 {
    raise InvalidRData(rtype=257, reason="CAA RDLENGTH too short")
  }
  let flags = read_cur_u8(cur)
  let tlen = read_cur_u8(cur)
  if tlen == 0 || cur.pos() + tlen > rdata_end {
    raise InvalidRData(rtype=257, reason="CAA tag length invalid")
  }
  let tag_bytes = read_cur_bytes(cur, tlen)
  let tag_sb = StringBuilder()
  for b in tag_bytes {
    let c = b.to_int()
    let ok = (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9')
    if !ok {
      raise InvalidRData(rtype=257, reason="CAA tag must be ASCII alphanumeric")
    }
    tag_sb.write_char(c.unsafe_to_char())
  }
  let value = read_cur_bytes(cur, rdata_end - cur.pos()).to_owned()
  RData::CAA(flags~, tag=tag_sb.to_string(), value~)
}

///|
fn encode_svcb(
  sub : Buffer,
  rt : Int32,
  priority : Int32,
  target : Name,
  params : Array[SvcParam],
  base_off : Int32,
) -> Unit raise Refused {
  @fixed.write_u16(sub, priority & 0xffff)
  target.encode(sub, None, base_offset=base_off)
  let mut prev_key = -1
  for p in params {
    let k = p.key & 0xffff
    if k <= prev_key {
      raise InvalidRData(
        rtype=rt,
        reason="SVCB/HTTPS SvcParamKey must be strictly increasing",
      )
    }
    prev_key = k
    if p.value.length() > 0xffff {
      raise Exceeded(kind="svcparam", limit=0xffff, got=p.value.length())
    }
    @fixed.write_u16(sub, k)
    @fixed.write_u16(sub, p.value.length())
    sub.write_bytesview(p.value[:])
  }
}

///|
fn decode_svcb(
  data : BytesView,
  cur : @slice.Cursor,
  rtype : RecordType,
  rdlength : Int32,
  rdata_end : Int32,
  limits : Limits,
) -> RData raise Refused {
  let rt = rtype.to_u16()
  if rdlength < 3 {
    raise InvalidRData(rtype=rt, reason="SVCB/HTTPS RDLENGTH too short")
  }
  let priority = read_cur_u16(cur)
  let (target, nxt) = decode_name(data, cur.pos(), limits)
  if nxt > rdata_end {
    raise InvalidRData(
      rtype=rt,
      reason="SVCB/HTTPS target name exceeds RDLENGTH",
    )
  }
  cur.seek(nxt) catch {
    _ => ()
  }
  let params : Array[SvcParam] = []
  let mut prev_key = -1
  while cur.pos() < rdata_end {
    if cur.pos() + 4 > rdata_end {
      raise InvalidRData(rtype=rt, reason="truncated SvcParam header")
    }
    let key = read_cur_u16(cur)
    if key <= prev_key {
      raise InvalidRData(
        rtype=rt,
        reason="SVCB/HTTPS SvcParamKey must be strictly increasing",
      )
    }
    prev_key = key
    let plen = read_cur_u16(cur)
    if cur.pos() + plen > rdata_end {
      raise InvalidRData(rtype=rt, reason="SvcParam value exceeds RDLENGTH")
    }
    let value = read_cur_bytes(cur, plen).to_owned()
    params.push({ key, value, })
  }
  match rtype {
    HTTPS => RData::HTTPS(priority~, target~, params~)
    _ => RData::SVCB(priority~, target~, params~)
  }
}
