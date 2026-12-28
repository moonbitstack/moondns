// Hex and JSON plumbing for the browser glue. Only presentation data crosses
// this boundary; every protocol decision stays inside the library.

///|
fn parse_spec(text : String) -> Map[String, Json] {
  let parsed = @json.parse(text) catch { _ => Json::null() }
  match parsed {
    Object(map) => map
    _ => Map([])
  }
}

///|
fn spec_str(map : Map[String, Json], key : String, fallback : String) -> String {
  match map.get(key) {
    Some(String(value)) => value
    _ => fallback
  }
}

///|
fn spec_int(map : Map[String, Json], key : String, fallback : Int32) -> Int32 {
  match map.get(key) {
    Some(Number(value, ..)) => value.to_int()
    _ => fallback
  }
}

///|
fn spec_bool(map : Map[String, Json], key : String, fallback : Bool) -> Bool {
  match map.get(key) {
    Some(True) => true
    Some(False) => false
    _ => fallback
  }
}

///|
fn ascii_upper(text : String) -> String {
  let sb = StringBuilder()
  for ch in text.trim() {
    if ch >= 'a' && ch <= 'z' {
      sb.write_char((ch.to_int() - 32).unsafe_to_char())
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
fn nibble(ch : Char) -> Int32? {
  let code = ch.to_int()
  if code >= 48 && code <= 57 {
    Some(code - 48)
  } else if code >= 97 && code <= 102 {
    Some(code - 87)
  } else if code >= 65 && code <= 70 {
    Some(code - 55)
  } else {
    None
  }
}

///|
fn parse_hex(text : String) -> Bytes? {
  let buf = Buffer(capacity=64)
  let mut high : Int32? = None
  for ch in text {
    if ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t' {
      continue
    }
    match nibble(ch) {
      Some(value) =>
        match high {
          None => high = Some(value)
          Some(prev) => {
            buf.write_byte(((prev << 4) | value).to_byte())
            high = None
          }
        }
      None => return None
    }
  }
  match high {
    Some(_) => None
    None => Some(buf.to_bytes())
  }
}

///|
fn hex_char(value : Int32) -> Char {
  (if value < 10 { 48 + value } else { 87 + value }).unsafe_to_char()
}

///|
fn to_hex(bytes : BytesView) -> String {
  let sb = StringBuilder()
  for i in 0..<bytes.length() {
    let b = bytes[i].to_int() & 0xff
    sb.write_char(hex_char(b >> 4))
    sb.write_char(hex_char(b & 15))
  }
  sb.to_string()
}

///|
fn hex4(value : Int32) -> String {
  let sb = StringBuilder()
  for shift in [12, 8, 4, 0] {
    sb.write_char(hex_char(((value >> shift) & 15).to_int()))
  }
  sb.to_string()
}

///|
fn escape_bytes(bytes : BytesView) -> String {
  let sb = StringBuilder()
  for i in 0..<bytes.length() {
    let b = bytes[i].to_int() & 0xff
    if b >= 0x20 && b <= 0x7e && b != 0x22 && b != 0x5c {
      sb.write_char(b.unsafe_to_char())
    } else {
      sb.write_string("\\x")
      sb.write_char(hex_char(b >> 4))
      sb.write_char(hex_char(b & 15))
    }
  }
  sb.to_string()
}

///|
fn opcode_name(opcode : @moondns.Opcode) -> String {
  match opcode {
    @moondns.Query => "Query"
    @moondns.IQuery => "IQuery"
    @moondns.Status => "Status"
    @moondns.Notify => "Notify"
    @moondns.Update => "Update"
    @moondns.Other(n) => "Opcode(" + n.to_string() + ")"
  }
}

///|
fn rcode_name(rcode : @moondns.RCode) -> String {
  match rcode {
    @moondns.NoError => "NoError"
    @moondns.FormErr => "FormErr"
    @moondns.ServFail => "ServFail"
    @moondns.NXDomain => "NXDomain"
    @moondns.NotImpl => "NotImpl"
    @moondns.RefusedCode => "Refused"
    @moondns.YXDomain => "YXDomain"
    @moondns.YXRRSet => "YXRRSet"
    @moondns.NXRRSet => "NXRRSet"
    @moondns.NotAuth => "NotAuth"
    @moondns.NotZone => "NotZone"
    @moondns.BadVersOrSig => "BadVersOrSig"
    @moondns.Other(n) => "RCode(" + n.to_string() + ")"
  }
}

///|
fn type_name(rtype : @moondns.RecordType) -> String {
  match rtype {
    @moondns.A => "A"
    @moondns.NS => "NS"
    @moondns.CNAME => "CNAME"
    @moondns.SOA => "SOA"
    @moondns.PTR => "PTR"
    @moondns.MX => "MX"
    @moondns.TXT => "TXT"
    @moondns.AAAA => "AAAA"
    @moondns.SRV => "SRV"
    @moondns.NAPTR => "NAPTR"
    @moondns.OPT => "OPT"
    @moondns.DS => "DS"
    @moondns.SSHFP => "SSHFP"
    @moondns.RRSIG => "RRSIG"
    @moondns.NSEC => "NSEC"
    @moondns.DNSKEY => "DNSKEY"
    @moondns.NSEC3 => "NSEC3"
    @moondns.NSEC3PARAM => "NSEC3PARAM"
    @moondns.TLSA => "TLSA"
    @moondns.SVCB => "SVCB"
    @moondns.HTTPS => "HTTPS"
    @moondns.TSIG => "TSIG"
    @moondns.ANY => "ANY"
    @moondns.URI => "URI"
    @moondns.CAA => "CAA"
    @moondns.Unknown(n) => "TYPE" + n.to_string()
  }
}

///|
fn class_name(rclass : @moondns.RecordClass) -> String {
  match rclass {
    @moondns.IN => "IN"
    @moondns.CS => "CS"
    @moondns.CH => "CH"
    @moondns.HS => "HS"
    @moondns.ANY => "ANY"
    @moondns.Unknown(n) => "CLASS" + n.to_string()
  }
}

///|
fn empty_list() -> Array[Json] {
  let items : Array[Json] = []
  items
}

///|
fn empty_map() -> Map[String, Json] {
  Map([])
}
