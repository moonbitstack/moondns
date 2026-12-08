// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Root DNS zone (`.`).
pub fn Name::root() -> Name {
  { segs: [], }
}

///|
/// Normalized label strings without root empty label.
pub fn Name::labels(self : Name) -> ArrayView[String] {
  self.segs[:]
}

///|
/// Dotted ASCII representation (`.` for root zone).
pub fn Name::to_ascii(self : Name) -> String {
  if self.segs.length() == 0 {
    "."
  } else {
    self.segs.join(".")
  }
}

///|
/// Uncompressed DNS wire length in octets (sum of `1 + label_len` plus terminal `0` byte).
pub fn Name::wire_len(self : Name) -> Int32 {
  let mut total = 1
  for seg in self.segs {
    total = total + 1 + @utf8.encode(seg).length()
  }
  total
}

///|
fn validate_wire_labels(segs : Array[String]) -> Unit raise Refused {
  let mut wire = 1
  for seg in segs {
    let blen = @utf8.encode(seg).length()
    if blen == 0 {
      raise InvalidDomain("empty label inside domain name")
    }
    if blen > 63 {
      raise LabelTooLong(blen)
    }
    wire = wire + 1 + blen
    if wire > 255 {
      raise NameTooLong(wire)
    }
  }
}

///|
/// Parse a domain name, applying UTS #46 IDNA ASCII mapping via `@moonurl.domain`
/// when `idna` is true, and verifying RFC 1035 label (`<= 63`) and wire (`<= 255`) bounds.
pub fn Name::parse(raw : StringView, idna~ : Bool = true) -> Name raise Refused {
  let s = raw.trim().to_owned()
  if s == "" || s == "." {
    return Name::root()
  }
  let clean = if s.has_suffix(".") { s[0:s.length() - 1].to_owned() } else { s }
  if clean == "" {
    raise InvalidDomain("malformed domain name")
  }
  let normalized = if idna {
    @moonurl.domain(clean, strict=false) catch {
      _ => raise InvalidDomain("invalid domain name: \{raw}")
    }
  } else {
    clean
  }
  let segs : Array[String] = []
  let mut start = 0
  let len = normalized.length()
  for i in 0..<len {
    if normalized[i] == '.' {
      if i == start {
        raise InvalidDomain("empty label in domain name: \{raw}")
      }
      segs.push(normalized[start:i].to_owned())
      start = i + 1
    }
  }
  if start < len {
    segs.push(normalized[start:len].to_owned())
  }
  validate_wire_labels(segs)
  { segs, }
}

///|
/// Compression pointer table mapping lowercase dotted suffixes to prior packet offsets.
pub struct NameCompressor {
  priv offsets : Map[String, Int32]
}

///|
/// Create an empty message-level suffix compression table.
pub fn NameCompressor::new() -> NameCompressor {
  { offsets: Map([]), }
}

///|
fn ascii_lower(s : String) -> String {
  let sb = StringBuilder()
  for ch in s {
    if ch >= 'A' && ch <= 'Z' {
      sb.write_char((ch.to_int() + 32).unsafe_to_char())
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
/// Encode `name` into `buf`, optionally writing an RFC 1035 backward pointer into `comp`.
pub fn Name::encode(
  self : Name,
  buf : Buffer,
  comp : NameCompressor?,
  base_offset~ : Int32 = 0,
) -> Unit {
  if self.segs.length() == 0 {
    buf.write_byte(b'\x00')
    return
  }
  let n = self.segs.length()
  for i in 0..<n {
    let suffix = ascii_lower(self.segs[i:n].to_owned().join("."))
    match comp {
      Some(c) =>
        match c.offsets.get(suffix) {
          Some(off) if off >= 0 && off <= 0x3fff => {
            let ptr = 0xc000 | off
            @fixed.write_u16(buf, ptr)
            return
          }
          _ => {
            let cur_off = base_offset + buf.length()
            if cur_off <= 0x3fff {
              c.offsets.set(suffix, cur_off)
            }
          }
        }
      None => ()
    }
    let lb = @utf8.encode(self.segs[i])
    buf.write_byte((lb.length() & 0x3f).to_byte())
    buf.write_bytesview(lb[:])
  }
  buf.write_byte(b'\x00')
}

///|
/// Decode an RFC 1035 domain name starting at `start`, enforcing strictly backward pointers
/// (`target < current_offset`) and bounded pointer jumps (`limits.max_pointer_hops`).
pub fn decode_name(
  data : BytesView,
  start : Int32,
  limits : Limits,
) -> (Name, Int32) raise Refused {
  if start < 0 || start >= data.length() {
    raise Truncated(offset=start, need=1, avail=0)
  }
  let segs : Array[String] = []
  let mut pos = start
  let mut next_after = start
  let mut jumped = false
  let mut hops = 0
  let mut total_wire = 1
  let mut max_backward_ceiling = start

  while true {
    if pos >= data.length() {
      raise Truncated(offset=pos, need=1, avail=0)
    }
    let b = data[pos].to_int()
    let tag = b & 0xc0
    if tag == 0xc0 {
      if pos + 1 >= data.length() {
        raise Truncated(offset=pos, need=2, avail=data.length() - pos)
      }
      let b2 = data[pos + 1].to_int()
      let ptr = ((b & 0x3f) << 8) | b2
      if ptr == pos {
        raise CompressionLoop(offset=pos, target=ptr)
      }
      if ptr > pos {
        raise ForwardPointer(offset=pos, target=ptr)
      }
      if jumped && ptr >= max_backward_ceiling {
        raise CompressionLoop(offset=pos, target=ptr)
      }
      hops = hops + 1
      if hops > limits.max_pointer_hops {
        raise Exceeded(
          kind="pointer_hops",
          limit=limits.max_pointer_hops,
          got=hops,
        )
      }
      if !jumped {
        next_after = pos + 2
        jumped = true
      }
      max_backward_ceiling = pos
      pos = ptr
      continue
    }
    if tag != 0 {
      raise InvalidDomain("reserved DNS label tag bits at offset \{pos}")
    }
    let lbl_len = b & 0x3f
    if lbl_len == 0 {
      if !jumped {
        next_after = pos + 1
      }
      break
    }
    total_wire = total_wire + 1 + lbl_len
    if total_wire > limits.max_name_wire_bytes {
      raise Exceeded(
        kind="name_wire_bytes",
        limit=limits.max_name_wire_bytes,
        got=total_wire,
      )
    }
    if pos + 1 + lbl_len > data.length() {
      raise Truncated(offset=pos, need=1 + lbl_len, avail=data.length() - pos)
    }
    let label_str = @utf8.decode(data[pos + 1:pos + 1 + lbl_len]) catch {
      _ =>
        raise InvalidDomain("invalid UTF-8 bytes in DNS label at offset \{pos}")
    }
    segs.push(label_str)
    pos = pos + 1 + lbl_len
  }
  ({ segs, }, next_after)
}
