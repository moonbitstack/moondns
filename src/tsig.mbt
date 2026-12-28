// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Supported RFC 8945 TSIG HMAC algorithms.
#derive(Eq, Debug)
pub(all) enum TsigAlg {
  HmacSha256
  HmacSha384
  HmacSha512
}

///|
/// Canonical DNS algorithm name for `TsigAlg`.
pub fn TsigAlg::to_name(self : TsigAlg) -> Name raise Refused {
  match self {
    HmacSha256 => Name::parse("hmac-sha256.")
    HmacSha384 => Name::parse("hmac-sha384.")
    HmacSha512 => Name::parse("hmac-sha512.")
  }
}

///|
/// Compute HMAC digest using `@mooncrypt/mac/hmac` and `@mooncrypt/hash/sha2`.
fn tsig_hmac(alg : TsigAlg, key : Bytes, data : Bytes) -> Bytes {
  let kind : @sha2.Kind = match alg {
    HmacSha256 => @sha2.Sha256
    HmacSha384 => @sha2.Sha384
    HmacSha512 => @sha2.Sha512
  }
  @hmac.mac(key[:], data[:], fn() { @sha2.Hasher::new(kind~) })
}

///|
fn write_u48_be(buf : Buffer, v : UInt64) -> Unit {
  buf.write_byte(((v >> 40) & 0xffUL).to_byte())
  buf.write_byte(((v >> 32) & 0xffUL).to_byte())
  buf.write_byte(((v >> 24) & 0xffUL).to_byte())
  buf.write_byte(((v >> 16) & 0xffUL).to_byte())
  buf.write_byte(((v >> 8) & 0xffUL).to_byte())
  buf.write_byte((v & 0xffUL).to_byte())
}

///|
fn read_u48_be(b : Bytes, off : Int32) -> UInt64 {
  (b[off].to_int().to_uint64() << 40) |
  (b[off + 1].to_int().to_uint64() << 32) |
  (b[off + 2].to_int().to_uint64() << 24) |
  (b[off + 3].to_int().to_uint64() << 16) |
  (b[off + 4].to_int().to_uint64() << 8) |
  b[off + 5].to_int().to_uint64()
}

///|
fn encode_tsig_rdata(
  alg : Name,
  time_signed : UInt64,
  fudge : Int32,
  mac : Bytes,
  original_id : Int32,
  error : Int32,
  other : Bytes,
) -> Bytes {
  let buf = Buffer(capacity=64 + mac.length())
  alg.encode(buf, None)
  write_u48_be(buf, time_signed)
  @fixed.write_u16(buf, fudge & 0xffff)
  @fixed.write_u16(buf, mac.length() & 0xffff)
  buf.write_bytesview(mac[:])
  @fixed.write_u16(buf, original_id & 0xffff)
  @fixed.write_u16(buf, error & 0xffff)
  @fixed.write_u16(buf, other.length() & 0xffff)
  buf.write_bytesview(other[:])
  buf.to_bytes()
}

///|
fn tsig_digest_input(
  msg_bytes : Bytes,
  key_name : Name,
  alg_name : Name,
  time_signed : UInt64,
  fudge : Int32,
  error : Int32,
  other : Bytes,
) -> Bytes {
  let buf = Buffer(capacity=msg_bytes.length() + 64)
  buf.write_bytesview(msg_bytes[:])
  key_name.encode(buf, None)
  @fixed.write_u16(buf, 255) // CLASS ANY
  @fixed.write_u32(buf, 0U) // TTL 0
  alg_name.encode(buf, None)
  write_u48_be(buf, time_signed)
  @fixed.write_u16(buf, fudge & 0xffff)
  @fixed.write_u16(buf, error & 0xffff)
  @fixed.write_u16(buf, other.length() & 0xffff)
  buf.write_bytesview(other[:])
  buf.to_bytes()
}

///|
fn ct_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// Sign a DNS `Message` by appending an RFC 8945 `TSIG` record to `additionals`.
pub fn sign_tsig(
  msg : Message,
  key_name : Name,
  secret : Bytes,
  alg : TsigAlg,
  time_signed : UInt64,
  fudge~ : Int32 = 300,
) -> Message raise Refused {
  let alg_name = alg.to_name()
  let unsigned_wire = msg.encode(compress=false)
  let digest_in = tsig_digest_input(
    unsigned_wire, key_name, alg_name, time_signed, fudge, 0, b"",
  )
  let mac = tsig_hmac(alg, secret, digest_in)
  let rdata = encode_tsig_rdata(
    alg_name,
    time_signed,
    fudge,
    mac,
    msg.header.id,
    0,
    b"",
  )
  let tsig_rr : ResourceRecord = {
    name: key_name,
    rtype: TSIG,
    rclass: ANY,
    cache_flush: false,
    ttl: 0U,
    rdata: Unknown(rtype=250, data=rdata),
  }
  let additionals = msg.additionals.copy()
  additionals.push(tsig_rr)
  {
    ..msg,
    header: { ..msg.header, arcount: additionals.length(), },
    additionals,
  }
}

///|
/// Verify the trailing RFC 8945 `TSIG` record on `msg` against `secret`, `alg`, and `now_secs`.
pub fn verify_tsig(
  msg : Message,
  key_name : Name,
  secret : Bytes,
  alg : TsigAlg,
  now_secs : UInt64,
) -> Bool raise Refused {
  if msg.additionals.length() == 0 {
    return false
  }
  let last = msg.additionals[msg.additionals.length() - 1]
  if last.rtype != TSIG || last.name != key_name {
    return false
  }
  let raw = match last.rdata {
    Unknown(rtype=250, data~) => data
    _ => return false
  }
  let limits = Limits::default()
  let (alg_name, after_alg) = decode_name(raw[:], 0, limits)
  if alg_name != alg.to_name() {
    return false
  }
  if after_alg + 16 > raw.length() {
    return false
  }
  let time_signed = read_u48_be(raw, after_alg)
  let fudge = (raw[after_alg + 6].to_int() << 8) | raw[after_alg + 7].to_int()
  let mac_len = (raw[after_alg + 8].to_int() << 8) | raw[after_alg + 9].to_int()
  let mac_start = after_alg + 10
  if mac_start + mac_len + 6 > raw.length() {
    return false
  }
  let mac = raw[mac_start:mac_start + mac_len].to_owned()
  let tail = mac_start + mac_len
  let error = (raw[tail + 2].to_int() << 8) | raw[tail + 3].to_int()
  let other_len = (raw[tail + 4].to_int() << 8) | raw[tail + 5].to_int()
  if tail + 6 + other_len > raw.length() {
    return false
  }
  let other = raw[tail + 6:tail + 6 + other_len].to_owned()
  let delta = if now_secs >= time_signed {
    now_secs - time_signed
  } else {
    time_signed - now_secs
  }
  if delta > fudge.to_uint64() {
    return false
  }
  let stripped_add : Array[ResourceRecord] = []
  for i in 0..<(msg.additionals.length() - 1) {
    stripped_add.push(msg.additionals[i])
  }
  let unsigned : Message = {
    ..msg,
    header: { ..msg.header, arcount: stripped_add.length(), },
    additionals: stripped_add,
  }
  let unsigned_wire = unsigned.encode(compress=false)
  let digest_in = tsig_digest_input(
    unsigned_wire, key_name, alg_name, time_signed, fudge, error, other,
  )
  let expected = tsig_hmac(alg, secret, digest_in)
  ct_eq(mac, expected)
}

///|
/// Build an RFC 2136 Dynamic DNS `UPDATE` message for `zone`.
pub fn update_message(id~ : Int32, zone : Name) -> Message {
  {
    header: { ..Header::query(id~, rd=false), opcode: Update, qdcount: 1, },
    questions: [Question::new(zone, SOA)],
    answers: [],
    authorities: [],
    additionals: [],
  }
}

///|
/// Append an RR addition to an RFC 2136 Dynamic DNS `UPDATE` message.
pub fn update_add_rr(msg : Message, rr : ResourceRecord) -> Message {
  let authorities = msg.authorities.copy()
  authorities.push(rr)
  {
    ..msg,
    header: { ..msg.header, nscount: authorities.length(), },
    authorities,
  }
}

///|
/// Append an RRset deletion (`CLASS = ANY, TTL = 0, RDLENGTH = 0`) to an RFC 2136 `UPDATE`.
pub fn update_delete_rrset(
  msg : Message,
  name : Name,
  rtype : RecordType,
) -> Message {
  let authorities = msg.authorities.copy()
  authorities.push({
    name,
    rtype,
    rclass: ANY,
    cache_flush: false,
    ttl: 0U,
    rdata: Unknown(rtype=rtype.to_u16(), data=b""),
  })
  {
    ..msg,
    header: { ..msg.header, nscount: authorities.length(), },
    authorities,
  }
}
