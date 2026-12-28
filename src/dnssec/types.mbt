// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 4034 §2.1 DNSKEY resource record.
#derive(Eq, Debug)
pub(all) struct Dnskey {
  flags : Int32 // 256 = ZSK, 257 = KSK (SEP bit set).
  protocol : Int32 // Must be 3.
  algorithm : Int32 // 8=RSASHA256, 10=RSASHA512, 13=ECDSAP256SHA256, 14=ECDSAP384SHA384, 15=ED25519.
  public_key : Bytes // Raw public key wire octets.
}

///|
/// Encode a `Dnskey` into RFC 4034 RDATA wire format.
pub fn Dnskey::encode(self : Dnskey) -> Bytes {
  let buf = Buffer(capacity=4 + self.public_key.length())
  @fixed.write_u16(buf, self.flags & 0xffff)
  buf.write_byte((self.protocol & 0xff).to_byte())
  buf.write_byte((self.algorithm & 0xff).to_byte())
  buf.write_bytesview(self.public_key[:])
  buf.to_bytes()
}

///|
/// Decode a `Dnskey` from RFC 4034 RDATA wire bytes.
pub fn Dnskey::decode(data : BytesView) -> Dnskey raise @moondns.Refused {
  if data.length() < 5 {
    raise @moondns.InvalidRData(rtype=48, reason="DNSKEY RDATA too short")
  }
  let flags = (data[0].to_int() << 8) | data[1].to_int()
  let protocol = data[2].to_int()
  let algorithm = data[3].to_int()
  let public_key = data[4:data.length()].to_owned()
  { flags, protocol, algorithm, public_key, }
}

///|
/// Compute the RFC 4034 Appendix B key tag for this `Dnskey`.
pub fn Dnskey::key_tag(self : Dnskey) -> Int32 {
  let rdata = self.encode()
  let mut ac : Int64 = 0L
  for i in 0..<rdata.length() {
    let b = rdata[i].to_int().to_int64()
    if (i & 1) == 1 {
      ac = ac + b
    } else {
      ac = ac + (b << 8)
    }
  }
  ac = ac + ((ac >> 16) & 0xffffL)
  (ac & 0xffffL).to_int()
}

///|
/// RFC 4034 §5.1 Delegation Signer (DS) record.
#derive(Eq, Debug)
pub(all) struct Ds {
  key_tag : Int32 // Key tag of referenced DNSKEY.
  algorithm : Int32 // DNSSEC algorithm number.
  digest_type : Int32 // 1=SHA-1, 2=SHA-256, 4=SHA-384.
  digest : Bytes // Raw digest bytes.
}

///|
/// Encode a `Ds` record to wire bytes.
pub fn Ds::encode(self : Ds) -> Bytes {
  let buf = Buffer(capacity=4 + self.digest.length())
  @fixed.write_u16(buf, self.key_tag & 0xffff)
  buf.write_byte((self.algorithm & 0xff).to_byte())
  buf.write_byte((self.digest_type & 0xff).to_byte())
  buf.write_bytesview(self.digest[:])
  buf.to_bytes()
}

///|
/// Decode a `Ds` record from wire bytes.
pub fn Ds::decode(data : BytesView) -> Ds raise @moondns.Refused {
  if data.length() < 5 {
    raise @moondns.InvalidRData(rtype=43, reason="DS RDATA too short")
  }
  let key_tag = (data[0].to_int() << 8) | data[1].to_int()
  let algorithm = data[2].to_int()
  let digest_type = data[3].to_int()
  let digest = data[4:data.length()].to_owned()
  { key_tag, algorithm, digest_type, digest, }
}

///|
/// RFC 4034 §3.1 RRSIG record.
#derive(Eq, Debug)
pub(all) struct Rrsig {
  type_covered : Int32 // Covered RR TYPE code.
  algorithm : Int32 // DNSSEC algorithm number.
  labels : Int32 // Label count used for signing (excluding wildcard `*`).
  original_ttl : UInt32 // Original TTL of covered RRset.
  sig_expiration : UInt32 // Unix epoch expiration timestamp.
  sig_inception : UInt32 // Unix epoch inception timestamp.
  key_tag : Int32 // Signer DNSKEY key tag.
  signer_name : @moondns.Name // Signer zone name.
  signature : Bytes // Raw signature bytes.
}

///|
fn read_u32_be(d : BytesView, off : Int32) -> UInt32 {
  (d[off].to_int().reinterpret_as_uint() << 24) |
  (d[off + 1].to_int().reinterpret_as_uint() << 16) |
  (d[off + 2].to_int().reinterpret_as_uint() << 8) |
  d[off + 3].to_int().reinterpret_as_uint()
}

///|
/// Encode the RFC 4034 §3.1.8.1 RRSIG RDATA prefix (without the signature field).
pub fn Rrsig::encode_prefix(self : Rrsig) -> Bytes {
  let buf = Buffer(capacity=64)
  @fixed.write_u16(buf, self.type_covered & 0xffff)
  buf.write_byte((self.algorithm & 0xff).to_byte())
  buf.write_byte((self.labels & 0xff).to_byte())
  @fixed.write_u32(buf, self.original_ttl)
  @fixed.write_u32(buf, self.sig_expiration)
  @fixed.write_u32(buf, self.sig_inception)
  @fixed.write_u16(buf, self.key_tag & 0xffff)
  self.signer_name.encode(buf, None)
  buf.to_bytes()
}

///|
/// Encode a complete `Rrsig` record into wire bytes.
pub fn Rrsig::encode(self : Rrsig) -> Bytes {
  let prefix = self.encode_prefix()
  let buf = Buffer(capacity=prefix.length() + self.signature.length())
  buf.write_bytesview(prefix[:])
  buf.write_bytesview(self.signature[:])
  buf.to_bytes()
}

///|
/// Decode an `Rrsig` record from wire bytes.
pub fn Rrsig::decode(
  data : BytesView,
  limits~ : @moondns.Limits = @moondns.Limits::default(),
) -> Rrsig raise @moondns.Refused {
  if data.length() < 19 {
    raise @moondns.InvalidRData(rtype=46, reason="RRSIG RDATA too short")
  }
  let type_covered = (data[0].to_int() << 8) | data[1].to_int()
  let algorithm = data[2].to_int()
  let labels = data[3].to_int()
  let original_ttl = read_u32_be(data, 4)
  let sig_expiration = read_u32_be(data, 8)
  let sig_inception = read_u32_be(data, 12)
  let key_tag = (data[16].to_int() << 8) | data[17].to_int()
  let (signer_name, after_name) = @moondns.decode_name(data, 18, limits)
  let signature = data[after_name:data.length()].to_owned()
  {
    type_covered,
    algorithm,
    labels,
    original_ttl,
    sig_expiration,
    sig_inception,
    key_tag,
    signer_name,
    signature,
  }
}

///|
/// RFC 4034 §4.1 NSEC record.
#derive(Eq, Debug)
pub(all) struct Nsec {
  next_domain : @moondns.Name // Next canonical owner name in the zone.
  type_bitmaps : Bytes // Raw RFC 4034 §4.1.2 type bit maps.
}

///|
/// Encode an `Nsec` record to wire bytes.
pub fn Nsec::encode(self : Nsec) -> Bytes {
  let buf = Buffer(capacity=64)
  self.next_domain.encode(buf, None)
  buf.write_bytesview(self.type_bitmaps[:])
  buf.to_bytes()
}

///|
/// Decode an `Nsec` record from wire bytes.
pub fn Nsec::decode(
  data : BytesView,
  limits~ : @moondns.Limits = @moondns.Limits::default(),
) -> Nsec raise @moondns.Refused {
  let (next_domain, after_name) = @moondns.decode_name(data, 0, limits)
  let type_bitmaps = data[after_name:data.length()].to_owned()
  { next_domain, type_bitmaps, }
}

///|
/// RFC 5155 §3.2 NSEC3 record.
#derive(Eq, Debug)
pub(all) struct Nsec3 {
  hash_alg : Int32 // 1 = SHA-1.
  flags : Int32 // Opt-out flag (bit 0).
  iterations : Int32 // Additional hash iterations.
  salt : Bytes // Salt octets.
  next_hashed_owner : Bytes // Next hashed owner name octets.
  type_bitmaps : Bytes // Raw type bit maps.
}

///|
/// Decode an `Nsec3` record from wire bytes.
pub fn Nsec3::decode(data : BytesView) -> Nsec3 raise @moondns.Refused {
  if data.length() < 6 {
    raise @moondns.InvalidRData(rtype=50, reason="NSEC3 RDATA too short")
  }
  let hash_alg = data[0].to_int()
  let flags = data[1].to_int()
  let iterations = (data[2].to_int() << 8) | data[3].to_int()
  let salt_len = data[4].to_int()
  if 5 + salt_len >= data.length() {
    raise @moondns.InvalidRData(rtype=50, reason="NSEC3 salt exceeds RDLENGTH")
  }
  let salt = data[5:5 + salt_len].to_owned()
  let hash_off = 5 + salt_len
  let hash_len = data[hash_off].to_int()
  if hash_off + 1 + hash_len > data.length() {
    raise @moondns.InvalidRData(rtype=50, reason="NSEC3 hash exceeds RDLENGTH")
  }
  let next_hashed_owner = data[hash_off + 1:hash_off + 1 + hash_len].to_owned()
  let type_bitmaps = data[hash_off + 1 + hash_len:data.length()].to_owned()
  { hash_alg, flags, iterations, salt, next_hashed_owner, type_bitmaps, }
}

///|
/// RFC 5155 §4.2 NSEC3PARAM record.
#derive(Eq, Debug)
pub(all) struct Nsec3Param {
  hash_alg : Int32
  flags : Int32
  iterations : Int32
  salt : Bytes
}

///|
/// Decode an `Nsec3Param` record from wire bytes.
pub fn Nsec3Param::decode(
  data : BytesView,
) -> Nsec3Param raise @moondns.Refused {
  if data.length() < 5 {
    raise @moondns.InvalidRData(rtype=51, reason="NSEC3PARAM RDATA too short")
  }
  let hash_alg = data[0].to_int()
  let flags = data[1].to_int()
  let iterations = (data[2].to_int() << 8) | data[3].to_int()
  let salt_len = data[4].to_int()
  if 5 + salt_len != data.length() {
    raise @moondns.InvalidRData(
      rtype=51,
      reason="NSEC3PARAM salt length mismatch",
    )
  }
  let salt = data[5:5 + salt_len].to_owned()
  { hash_alg, flags, iterations, salt, }
}
