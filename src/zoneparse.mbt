// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn zone_hex_val(ch : Char) -> Int32 {
  if ch >= '0' && ch <= '9' {
    ch.to_int() - '0'.to_int()
  } else if ch >= 'a' && ch <= 'f' {
    ch.to_int() - 'a'.to_int() + 10
  } else if ch >= 'A' && ch <= 'F' {
    ch.to_int() - 'A'.to_int() + 10
  } else {
    -1
  }
}

///|
fn zone_hex_decode(s : StringView) -> Bytes raise Refused {
  let cleaned = StringBuilder()
  for ch in s {
    if ch != ' ' && ch != '\t' {
      cleaned.write_char(ch)
    }
  }
  let h = cleaned.to_string()
  if h.length() % 2 != 0 {
    raise InvalidRData(rtype=0, reason="odd-length hex string in zone file")
  }
  let out = FixedArray::make(h.length() / 2, b'\x00')
  let mut i = 0
  while i < h.length() {
    let hi = zone_hex_val(h[i].to_int().unsafe_to_char())
    let lo = zone_hex_val(h[i + 1].to_int().unsafe_to_char())
    if hi < 0 || lo < 0 {
      raise InvalidRData(rtype=0, reason="invalid hex digit in zone file")
    }
    out[i / 2] = ((hi << 4) | lo).to_byte()
    i = i + 2
  }
  Bytes::from_array(out[:])
}

///|
fn zone_parse_u32(s : String) -> UInt32 raise Refused {
  let mut v : UInt64 = 0UL
  if s.length() == 0 {
    raise InvalidRData(rtype=0, reason="empty integer in zone file")
  }
  for ch in s {
    if ch < '0' || ch > '9' {
      raise InvalidRData(rtype=0, reason="invalid integer: \{s}")
    }
    v = v * 10UL + (ch.to_int() - '0'.to_int()).to_uint64()
    if v > 0xffff_ffffUL {
      raise InvalidRData(rtype=0, reason="integer overflow: \{s}")
    }
  }
  v.to_uint()
}

///|
fn zone_parse_ttl(s : String) -> UInt32? {
  if s.length() == 0 {
    return None
  }
  let mut total : UInt64 = 0UL
  let mut cur : UInt64 = 0UL
  let mut saw_digit = false
  for ch in s {
    if ch >= '0' && ch <= '9' {
      saw_digit = true
      cur = cur * 10UL + (ch.to_int() - '0'.to_int()).to_uint64()
    } else if saw_digit {
      let mult : UInt64 = match ch {
        's' | 'S' => 1UL
        'm' | 'M' => 60UL
        'h' | 'H' => 3600UL
        'd' | 'D' => 86400UL
        'w' | 'W' => 604800UL
        _ => return None
      }
      total = total + cur * mult
      cur = 0UL
      saw_digit = false
    } else {
      return None
    }
  }
  if saw_digit {
    total = total + cur
  }
  if total > 0xffff_ffffUL {
    None
  } else {
    Some(total.to_uint())
  }
}

///|
fn zone_resolve_name(tok : String, origin : Name) -> Name raise Refused {
  if tok == "@" {
    return origin
  }
  if tok.has_suffix(".") {
    return Name::parse(tok[:])
  }
  let orig = origin.to_ascii()
  if orig == "." {
    Name::parse(tok[:])
  } else {
    Name::parse("\{tok}.\{orig}"[:])
  }
}

///|
fn zone_tokenize_line(line : String) -> Array[String] {
  let toks : Array[String] = []
  let len = line.length()
  let mut i = 0
  while i < len {
    let ch = line[i].to_int().unsafe_to_char()
    if ch == ' ' || ch == '\t' || ch == '\r' {
      i = i + 1
      continue
    }
    if ch == ';' {
      break
    }
    if ch == '"' {
      i = i + 1
      let sb = StringBuilder()
      while i < len {
        let c = line[i].to_int().unsafe_to_char()
        if c == '\\' && i + 1 < len {
          i = i + 1
          sb.write_char(line[i].to_int().unsafe_to_char())
          i = i + 1
          continue
        }
        if c == '"' {
          i = i + 1
          break
        }
        sb.write_char(c)
        i = i + 1
      }
      toks.push(sb.to_string())
      continue
    }
    let start = i
    while i < len {
      let c = line[i].to_int().unsafe_to_char()
      if c == ' ' || c == '\t' || c == '\r' || c == ';' {
        break
      }
      i = i + 1
    }
    toks.push(line[start:i].to_owned())
  }
  toks
}

///|
/// Unfold multiline `( ... )` groups while stripping `;` comments outside quotes.
fn zone_logical_lines(text : StringView) -> Array[(Bool, String)] {
  let out : Array[(Bool, String)] = []
  let mut depth = 0
  let mut cur = StringBuilder()
  let mut cur_indented = false
  let mut in_quote = false
  let lines = text.to_owned().split("\n")
  for line_view in lines {
    let line = line_view.to_owned()
    if depth == 0 {
      cur_indented = line.length() > 0 && (line[0] == ' ' || line[0] == '\t')
    }
    let mut i = 0
    while i < line.length() {
      let ch = line[i].to_int().unsafe_to_char()
      if ch == '\\' && in_quote && i + 1 < line.length() {
        cur.write_char(ch)
        i = i + 1
        cur.write_char(line[i].to_int().unsafe_to_char())
        i = i + 1
        continue
      }
      if ch == '"' {
        in_quote = !in_quote
        cur.write_char(ch)
        i = i + 1
        continue
      }
      if !in_quote && ch == ';' {
        break
      }
      if !in_quote && ch == '(' {
        depth = depth + 1
        cur.write_char(' ')
        i = i + 1
        continue
      }
      if !in_quote && ch == ')' && depth > 0 {
        depth = depth - 1
        cur.write_char(' ')
        i = i + 1
        continue
      }
      if ch != '\r' {
        cur.write_char(ch)
      }
      i = i + 1
    }
    if depth == 0 {
      let s = cur.to_string()
      if s.trim() != "" {
        out.push((cur_indented, s))
      }
      cur = StringBuilder()
    } else {
      cur.write_char(' ')
    }
  }
  if cur.to_string().trim() != "" {
    out.push((cur_indented, cur.to_string()))
  }
  out
}

///|
fn zone_parse_class(tok : String) -> RecordClass? {
  match tok.to_upper() {
    "IN" => Some(IN)
    "CS" => Some(CS)
    "CH" => Some(CH)
    "HS" => Some(HS)
    _ => None
  }
}

///|
fn zone_parse_type(tok : String) -> RecordType raise Refused {
  let u = tok.to_upper()
  if u.has_prefix("TYPE") {
    let n = zone_parse_u32(u[4:u.length()].to_owned()).reinterpret_as_int()
    return RecordType::from_u16(n)
  }
  match u {
    "A" => A
    "NS" => NS
    "CNAME" => CNAME
    "SOA" => SOA
    "PTR" => PTR
    "MX" => MX
    "TXT" => TXT
    "AAAA" => AAAA
    "SRV" => SRV
    "NAPTR" => NAPTR
    "CAA" => CAA
    "TLSA" => TLSA
    "SSHFP" => SSHFP
    "URI" => URI
    "DS" => DS
    "RRSIG" => RRSIG
    "NSEC" => NSEC
    "DNSKEY" => DNSKEY
    "NSEC3" => NSEC3
    "NSEC3PARAM" => NSEC3PARAM
    _ => raise InvalidRData(rtype=0, reason="unknown zone RR type: \{tok}")
  }
}
