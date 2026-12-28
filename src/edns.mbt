// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 7871 EDNS0 Client Subnet (ECS) option.
#derive(Eq, Debug)
pub(all) struct EcsOption {
  prefix : @moonip.Prefix // Masked client network prefix (host bits zeroed per RFC 7871 §6).
  scope_prefix_len : Int32 // Scope prefix length returned by responder (0 in queries).
}

///|
/// Construct a normalized `EcsOption` with host bits masked off.
pub fn EcsOption::new(
  prefix : @moonip.Prefix,
  scope_prefix_len~ : Int32 = 0,
) -> EcsOption raise Refused {
  let max_bits = if prefix.addr().is_v4() { 32 } else { 128 }
  if scope_prefix_len < 0 || scope_prefix_len > max_bits {
    raise InvalidRData(
      rtype=41,
      reason="ECS scope_prefix_len out of range: \{scope_prefix_len}",
    )
  }
  { prefix: prefix.masked(), scope_prefix_len, }
}

///|
/// RFC 7873 DNS Cookie option (8-byte client cookie + optional 8..32-byte server cookie).
#derive(Eq, Debug)
pub(all) struct DnsCookie {
  client : Bytes // Exactly 8 bytes.
  server : Bytes // Empty or 8..32 bytes.
}

///|
/// Construct a validated RFC 7873 `DnsCookie`.
pub fn DnsCookie::new(
  client : Bytes,
  server~ : Bytes = b"",
) -> DnsCookie raise Refused {
  if client.length() != 8 {
    raise InvalidRData(
      rtype=41,
      reason="DNS Cookie client part must be 8 bytes",
    )
  }
  if server.length() != 0 && (server.length() < 8 || server.length() > 32) {
    raise InvalidRData(
      rtype=41,
      reason="DNS Cookie server part must be 0 or 8..32 bytes",
    )
  }
  { client, server, }
}

///|
/// RFC 8914 Extended DNS Error (EDE) option.
#derive(Eq, Debug)
pub(all) struct ExtendedDnsError {
  info_code : Int32 // Sixteen-bit IANA EDE info code (0..65535).
  extra_text : String // Optional UTF-8 diagnostic text.
}

///|
/// Strongly typed EDNS0 option view with open `Raw` escape hatch.
#derive(Eq, Debug)
pub(all) enum EdnsView {
  Ecs(EcsOption) // Option code 8 (RFC 7871).
  Cookie(DnsCookie) // Option code 10 (RFC 7873).
  Padding(Int32) // Option code 12 (RFC 7830): length in zero bytes.
  Ede(ExtendedDnsError) // Option code 15 (RFC 8914).
  Raw(code~ : Int32, data~ : Bytes) // Open escape hatch for unknown/extension options.
}

///|
/// Decode a raw `EdnsOption` TLV into its strongly typed `EdnsView`.
pub fn EdnsOption::decode_view(self : EdnsOption) -> EdnsView raise Refused {
  let code = self.code & 0xffff
  let d = self.data
  match code {
    8 => {
      if d.length() < 4 {
        raise InvalidRData(rtype=41, reason="ECS option too short")
      }
      let family = (d[0].to_int() << 8) | d[1].to_int()
      let src_len = d[2].to_int()
      let scope_len = d[3].to_int()
      let addr_bytes = (src_len + 7) / 8
      if d.length() - 4 != addr_bytes {
        raise InvalidRData(
          rtype=41,
          reason="ECS address length mismatch for source prefix \{src_len}",
        )
      }
      let (full_len, is_v4) = match family {
        1 => (4, true)
        2 => (16, false)
        _ =>
          raise InvalidRData(
            rtype=41,
            reason="unsupported ECS address family \{family}",
          )
      }
      if addr_bytes > full_len || src_len > full_len * 8 {
        raise InvalidRData(rtype=41, reason="ECS source prefix out of range")
      }
      let raw = FixedArray::make(full_len, b'\x00')
      for i in 0..<addr_bytes {
        raw[i] = d[4 + i]
      }
      let addr = @moonip.Addr::decode(Bytes::from_array(raw[:])[:]) catch {
        err => raise InvalidRData(rtype=41, reason="\{err}")
      }
      let _ = is_v4
      let pfx = @moonip.Prefix::new(addr, src_len) catch {
        err => raise InvalidRData(rtype=41, reason="\{err}")
      }
      Ecs(EcsOption::new(pfx, scope_prefix_len=scope_len))
    }
    10 => {
      if d.length() != 8 && (d.length() < 16 || d.length() > 40) {
        raise InvalidRData(
          rtype=41,
          reason="DNS Cookie length must be 8 or 16..40 bytes",
        )
      }
      let client = d[0:8].to_owned()
      let server = if d.length() > 8 { d[8:d.length()].to_owned() } else { b"" }
      Cookie(DnsCookie::new(client, server~))
    }
    12 => Padding(d.length())
    15 => {
      if d.length() < 2 {
        raise InvalidRData(rtype=41, reason="EDE option too short")
      }
      let info_code = (d[0].to_int() << 8) | d[1].to_int()
      let extra_text = if d.length() > 2 {
        @utf8.decode(d[2:d.length()]) catch {
          _ =>
            raise InvalidRData(
              rtype=41,
              reason="EDE extra_text must be valid UTF-8",
            )
        }
      } else {
        ""
      }
      Ede({ info_code, extra_text, })
    }
    _ => Raw(code~, data=d)
  }
}

///|
/// Encode a typed `EdnsView` into a raw wire `EdnsOption`.
pub fn EdnsView::encode_option(self : EdnsView) -> EdnsOption raise Refused {
  match self {
    Ecs(ecs) => {
      let masked = ecs.prefix.masked()
      let addr = masked.addr()
      let src_len = masked.plen
      let family = if addr.is_v4() { 1 } else { 2 }
      let max_bits = if addr.is_v4() { 32 } else { 128 }
      if src_len < 0 || src_len > max_bits {
        raise InvalidRData(rtype=41, reason="ECS source prefix out of range")
      }
      let nbytes = (src_len + 7) / 8
      let encoded = addr.encode()
      let buf = Buffer(capacity=4 + nbytes)
      @fixed.write_u16(buf, family)
      buf.write_byte(src_len.to_byte())
      buf.write_byte((ecs.scope_prefix_len & 0xff).to_byte())
      buf.write_bytesview(encoded[0:nbytes])
      { code: 8, data: buf.to_bytes(), }
    }
    Cookie(cookie) => {
      let valid = DnsCookie::new(cookie.client, server=cookie.server)
      let buf = Buffer(capacity=valid.client.length() + valid.server.length())
      buf.write_bytesview(valid.client[:])
      buf.write_bytesview(valid.server[:])
      { code: 10, data: buf.to_bytes(), }
    }
    Padding(n) => {
      if n < 0 || n > 65535 {
        raise InvalidRData(rtype=41, reason="EDNS0 padding length out of range")
      }
      { code: 12, data: Bytes::from_array(FixedArray::make(n, b'\x00')[:]), }
    }
    Ede(ede) => {
      let txt = @utf8.encode(ede.extra_text)
      let buf = Buffer(capacity=2 + txt.length())
      @fixed.write_u16(buf, ede.info_code & 0xffff)
      buf.write_bytesview(txt[:])
      { code: 15, data: buf.to_bytes(), }
    }
    Raw(code~, data~) => { code: code & 0xffff, data, }
  }
}

///|
/// Compute the RFC 7830 padding option payload length needed so that a message of
/// `msg_len` bytes (plus 4-byte option TLV header) aligns to a multiple of `block_size`.
pub fn pad_length_to_block(msg_len : Int32, block_size : Int32) -> Int32 {
  if block_size <= 1 {
    return 0
  }
  let base = msg_len + 4
  let rem = base % block_size
  if rem == 0 {
    0
  } else {
    block_size - rem
  }
}
