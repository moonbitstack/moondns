// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Encode `msg` with a 2-byte big-endian RFC 1035 §4.2.2 / DoT length prefix.
pub fn encode_tcp_frame(
  msg : Message,
  compress~ : Bool = true,
) -> Bytes raise Refused {
  let body = msg.encode(compress~)
  if body.length() > 65535 {
    raise Exceeded(kind="frame_bytes", limit=65535, got=body.length())
  }
  let out = Buffer(capacity=2 + body.length())
  @fixed.write_u16(out, body.length())
  out.write_bytesview(body[:])
  out.to_bytes()
}

///|
/// Incremental push decoder for 2-byte length-prefixed DNS-over-TCP / DoT streams.
struct TcpFrameDecoder {
  limits : Limits
  mut pending_len : Int32?
  mut len_hi : Int32?
  mut body_buf : Buffer
}

///|
/// Construct a streaming TCP/DoT frame decoder constrained by `limits`.
pub fn TcpFrameDecoder::new(
  limits~ : Limits = Limits::default(),
) -> TcpFrameDecoder {
  { limits, pending_len: None, len_hi: None, body_buf: Buffer(capacity=512), }
}

///|
/// Feed arbitrary bytes and decode every complete DNS message frame in real time,
/// rejecting oversized 2-byte length prefixes before allocating body storage.
pub fn TcpFrameDecoder::push(
  self : TcpFrameDecoder,
  chunk : BytesView,
) -> Array[Message] raise Refused {
  let out : Array[Message] = []
  let len = chunk.length()
  let mut idx = 0
  while idx < len {
    match self.pending_len {
      None => {
        let b = chunk[idx].to_int()
        idx = idx + 1
        match self.len_hi {
          None => self.len_hi = Some(b)
          Some(hi) => {
            let flen = (hi << 8) | b
            self.len_hi = None
            if flen > self.limits.max_frame_bytes {
              raise Exceeded(
                kind="frame_bytes",
                limit=self.limits.max_frame_bytes,
                got=flen,
              )
            }
            if flen == 0 {
              raise InvalidRData(rtype=0, reason="zero-length TCP DNS frame")
            }
            self.pending_len = Some(flen)
            self.body_buf = Buffer(capacity=flen)
          }
        }
      }
      Some(target) => {
        let need = target - self.body_buf.length()
        let avail = len - idx
        let take = if avail < need { avail } else { need }
        self.body_buf.write_bytesview(chunk[idx:idx + take])
        idx = idx + take
        if self.body_buf.length() == target {
          let frame_bytes = self.body_buf.to_bytes()
          self.pending_len = None
          self.body_buf = Buffer(capacity=512)
          out.push(Message::decode(frame_bytes[:], limits=self.limits))
        }
      }
    }
  }
  out
}

///|
fn b64url_char(v : Int32) -> Char {
  if v < 26 {
    (65 + v).unsafe_to_char()
  } else if v < 52 {
    (97 + v - 26).unsafe_to_char()
  } else if v < 62 {
    (48 + v - 52).unsafe_to_char()
  } else if v == 62 {
    '-'
  } else {
    '_'
  }
}

///|
fn b64url_val(c : Int32) -> Int32 {
  if c >= 'A' && c <= 'Z' {
    c - 'A'
  } else if c >= 'a' && c <= 'z' {
    c - 'a' + 26
  } else if c >= '0' && c <= '9' {
    c - '0' + 52
  } else if c == '-' {
    62
  } else if c == '_' {
    63
  } else {
    -1
  }
}

///|
/// Encode a DNS message for RFC 8484 §6 DNS-over-HTTPS GET `dns=` query parameter
/// (unpadded URL-safe Base64, RFC 4648 §5).
pub fn encode_doh_query(
  msg : Message,
  compress~ : Bool = true,
) -> String raise Refused {
  let raw = msg.encode(compress~)
  let out = StringBuilder(capacity=(raw.length() * 4 + 2) / 3)
  let n = raw.length()
  let mut i = 0
  while i + 3 <= n {
    let b0 = raw[i].to_int()
    let b1 = raw[i + 1].to_int()
    let b2 = raw[i + 2].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char(((b0 & 3) << 4) | (b1 >> 4)))
    out.write_char(b64url_char(((b1 & 15) << 2) | (b2 >> 6)))
    out.write_char(b64url_char(b2 & 63))
    i = i + 3
  }
  let rem = n - i
  if rem == 1 {
    let b0 = raw[i].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char((b0 & 3) << 4))
  } else if rem == 2 {
    let b0 = raw[i].to_int()
    let b1 = raw[i + 1].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char(((b0 & 3) << 4) | (b1 >> 4)))
    out.write_char(b64url_char((b1 & 15) << 2))
  }
  out.to_string()
}

///|
/// Decode an RFC 8484 §6 DNS-over-HTTPS GET `dns=` query parameter (unpadded
/// URL-safe Base64) back into a validated DNS `Message`.
pub fn decode_doh_query(
  param : StringView,
  limits~ : Limits = Limits::default(),
) -> Message raise Refused {
  let len = param.length()
  if len == 0 || len % 4 == 1 {
    raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url length")
  }
  let raw_len = len / 4 * 3 +
    (if len % 4 == 2 { 1 } else if len % 4 == 3 { 2 } else { 0 })
  if raw_len > limits.max_frame_bytes {
    raise Exceeded(
      kind="frame_bytes",
      limit=limits.max_frame_bytes,
      got=raw_len,
    )
  }
  let out = FixedArray::make(raw_len, b'\x00')
  let mut i = 0
  let mut o = 0
  while i + 4 <= len {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    let v2 = b64url_val(param[i + 2].to_int())
    let v3 = b64url_val(param[i + 3].to_int())
    if v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url character")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
    out[o + 1] = (((v1 & 15) << 4) | (v2 >> 2)).to_byte()
    out[o + 2] = (((v2 & 3) << 6) | v3).to_byte()
    i = i + 4
    o = o + 3
  }
  let rem = len - i
  if rem == 2 {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    if v0 < 0 || v1 < 0 || (v1 & 15) != 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url tail")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
  } else if rem == 3 {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    let v2 = b64url_val(param[i + 2].to_int())
    if v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 3) != 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url tail")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
    out[o + 1] = (((v1 & 15) << 4) | (v2 >> 2)).to_byte()
  }
  Message::decode(Bytes::from_array(out[:])[:], limits~)
}

///|
/// Validate RFC 9250 §4.2.1 DoQ message invariants: `id == 0` and no `edns-tcp-keepalive` (code 11).
pub fn validate_doq_message(msg : Message) -> Unit raise Refused {
  if msg.header.id != 0 {
    raise InvalidRData(rtype=0, reason="RFC 9250 DoQ message id must be 0")
  }
  for rr in msg.additionals {
    match rr.rdata {
      OPT(options~, ..) =>
        for opt in options {
          if (opt.code & 0xffff) == 11 {
            raise InvalidRData(
              rtype=41,
              reason="edns-tcp-keepalive is forbidden in DoQ (RFC 9250 §5.5.2)",
            )
          }
        }
      _ => ()
    }
  }
}

///|
/// Encode a single-stream RFC 9250 DNS-over-QUIC frame (2-byte big-endian length prefix,
/// enforcing `id == 0` and forbidding `edns-tcp-keepalive`).
pub fn encode_doq_frame(
  msg : Message,
  compress~ : Bool = true,
) -> Bytes raise Refused {
  let normalized : Message = { ..msg, header: { ..msg.header, id: 0, }, }
  validate_doq_message(normalized)
  encode_tcp_frame(normalized, compress~)
}

///|
/// Decode a single-stream RFC 9250 DNS-over-QUIC frame and verify DoQ invariants.
pub fn decode_doq_frame(
  frame : BytesView,
  limits~ : Limits = Limits::default(),
) -> Message raise Refused {
  if frame.length() < 2 {
    raise Truncated(offset=0, need=2, avail=frame.length())
  }
  let flen = (frame[0].to_int() << 8) | frame[1].to_int()
  if flen > limits.max_frame_bytes {
    raise Exceeded(kind="frame_bytes", limit=limits.max_frame_bytes, got=flen)
  }
  if flen == 0 {
    raise InvalidRData(rtype=0, reason="zero-length DoQ DNS frame")
  }
  if frame.length() - 2 < flen {
    raise Truncated(offset=2, need=flen, avail=frame.length() - 2)
  }
  if frame.length() - 2 > flen {
    raise TrailingBytes(frame.length() - 2 - flen)
  }
  let msg = Message::decode(frame[2:2 + flen], limits~)
  validate_doq_message(msg)
  msg
}
