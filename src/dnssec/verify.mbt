// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Outcome of deterministic DNSSEC validation.
#derive(Eq, Debug)
pub(all) enum VerifyOutcome {
  Secure
  Insecure
  Bogus(String)
}

///|
/// Open trust-anchor store seam so callers can supply root keys or private enterprise anchors.
pub(open) trait TrustAnchorStore {
  fn lookup_ds(Self, @moondns.Name) -> Array[Ds]
  fn lookup_dnskey(Self, @moondns.Name) -> Array[Dnskey]
}

///|
/// RFC 1982 serial number less-than comparison (32-bit modular arithmetic).
pub fn serial_lt(a : UInt32, b : UInt32) -> Bool {
  a != b && b - a < 0x8000_0000U
}

///|
/// RFC 4034 §5.1.4 DS digest verification for a `Dnskey` owned by `owner`.
pub fn verify_ds(owner : @moondns.Name, key : Dnskey, ds : Ds) -> Bool {
  if key.key_tag() != ds.key_tag || key.algorithm != ds.algorithm {
    return false
  }
  let buf = Buffer(capacity=64)
  owner.encode(buf, None)
  buf.write_bytesview(key.encode()[:])
  let input = buf.to_bytes()
  let computed = match ds.digest_type {
    1 => @sha1.hash(input[:])
    2 => @sha2.hash(input[:], kind=@sha2.Sha256)
    4 => @sha2.hash(input[:], kind=@sha2.Sha384)
    _ => return false
  }
  computed == ds.digest
}

///|
fn bytes_cmp(a : Bytes, b : Bytes) -> Int32 {
  let n = if a.length() < b.length() { a.length() } else { b.length() }
  for i in 0..<n {
    let x = a[i].to_int()
    let y = b[i].to_int()
    if x < y {
      return -1
    }
    if x > y {
      return 1
    }
  }
  if a.length() < b.length() {
    -1
  } else if a.length() > b.length() {
    1
  } else {
    0
  }
}

///|
/// Canonicalize an RR's wire RDATA (used for RFC 4034 §6.3 sorting and signing).
fn canonical_rr_rdata(rr : @moondns.ResourceRecord) -> Bytes {
  match rr.rdata {
    @moondns.Unknown(data~, ..) => data
    _ => {
      let msg : @moondns.Message = {
        header: { ..@moondns.Header::query(id=0, rd=false), ancount: 1, },
        questions: [],
        answers: [rr],
        authorities: [],
        additionals: [],
      }
      let wire = msg.encode(compress=false) catch { _ => return b"" }
      let owner_len = rr.name.wire_len()
      let rdata_off = 12 + owner_len + 10
      if rdata_off <= wire.length() {
        wire[rdata_off:wire.length()].to_owned()
      } else {
        b""
      }
    }
  }
}

///|
/// Build the RFC 4034 §6.2 / §3.1.8.1 canonical signed data buffer for `rrset` under `sig`.
pub fn canonical_signed_data(
  sig : Rrsig,
  rrset : ArrayView[@moondns.ResourceRecord],
) -> Bytes {
  let rdatas : Array[Bytes] = []
  for rr in rrset {
    rdatas.push(canonical_rr_rdata(rr))
  }
  rdatas.sort_by(fn(a, b) { bytes_cmp(a, b) })
  let buf = Buffer(capacity=256)
  buf.write_bytesview(sig.encode_prefix()[:])
  for i in 0..<rrset.length() {
    let rr = rrset[i]
    rr.name.encode(buf, None)
    @fixed.write_u16(buf, rr.rtype.to_u16())
    @fixed.write_u16(buf, rr.rclass.to_u16())
    @fixed.write_u32(buf, sig.original_ttl)
    let rd = rdatas[i]
    @fixed.write_u16(buf, rd.length() & 0xffff)
    buf.write_bytesview(rd[:])
  }
  buf.to_bytes()
}

///|
fn parse_rsa_dnskey(pk : Bytes) -> (Bytes, Bytes)? {
  if pk.length() < 3 {
    return None
  }
  let (exp_len, off) = if pk[0].to_int() == 0 {
    if pk.length() < 4 {
      return None
    }
    ((pk[1].to_int() << 8) | pk[2].to_int(), 3)
  } else {
    (pk[0].to_int(), 1)
  }
  if exp_len == 0 || off + exp_len >= pk.length() {
    return None
  }
  let exp = pk[off:off + exp_len].to_owned()
  let modulus = pk[off + exp_len:pk.length()].to_owned()
  Some((modulus, exp))
}

///|
fn verify_raw_signature(
  key : Dnskey,
  signed_data : Bytes,
  signature : Bytes,
) -> Bool {
  match key.algorithm {
    8 =>
      match parse_rsa_dnskey(key.public_key) {
        Some((n, e)) => {
          let pubk = @rsa.PublicKey::new(n[:], e[:], digest=@rsa.Sha256) catch {
            _ => return false
          }
          pubk.verify(signed_data[:], signature[:])
        }
        None => false
      }
    10 =>
      match parse_rsa_dnskey(key.public_key) {
        Some((n, e)) => {
          let pubk = @rsa.PublicKey::new(n[:], e[:], digest=@rsa.Sha512) catch {
            _ => return false
          }
          pubk.verify(signed_data[:], signature[:])
        }
        None => false
      }
    13 => {
      if key.public_key.length() != 64 {
        return false
      }
      let x = key.public_key[0:32]
      let y = key.public_key[32:64]
      let pubk = @ecdsa.PublicKey::of_xy(x, y, curve=@curve.P256) catch {
        _ => return false
      }
      pubk.verify(signed_data[:], signature[:])
    }
    14 => {
      if key.public_key.length() != 96 {
        return false
      }
      let x = key.public_key[0:48]
      let y = key.public_key[48:96]
      let pubk = @ecdsa.PublicKey::of_xy(x, y, curve=@curve.P384) catch {
        _ => return false
      }
      pubk.verify(signed_data[:], signature[:])
    }
    15 => {
      let pubk = @ed25519.PublicKey::new(key.public_key[:]) catch {
        _ => return false
      }
      pubk.verify(signed_data[:], signature[:])
    }
    _ => false
  }
}

///|
/// Verify an `Rrsig` over `rrset` using `key` at explicit Unix epoch timestamp `now : Int64`.
pub fn verify_rrset(
  rrset : ArrayView[@moondns.ResourceRecord],
  sig : Rrsig,
  key : Dnskey,
  now : Int64,
) -> VerifyOutcome {
  if rrset.length() == 0 {
    return Bogus("empty RRset")
  }
  if key.key_tag() != sig.key_tag || key.algorithm != sig.algorithm {
    return Bogus("key tag or algorithm mismatch")
  }
  let now_u32 = (now & 0xffff_ffffL).to_uint()
  if serial_lt(now_u32, sig.sig_inception) {
    return Bogus("signature not yet valid")
  }
  if serial_lt(sig.sig_expiration, now_u32) {
    return Bogus("signature expired")
  }
  let signed_data = canonical_signed_data(sig, rrset)
  if verify_raw_signature(key, signed_data, sig.signature) {
    Secure
  } else {
    Bogus("cryptographic signature verification failed")
  }
}

///|
/// Compute the RFC 5155 NSEC3 SHA-1 iterated hash for `owner`.
pub fn nsec3_hash(
  owner : @moondns.Name,
  salt : Bytes,
  iterations : Int32,
) -> Bytes {
  let buf = Buffer(capacity=64)
  owner.encode(buf, None)
  buf.write_bytesview(salt[:])
  let mut h = @sha1.hash(buf.to_bytes()[:])
  for _ in 0..<iterations {
    let step = Buffer(capacity=h.length() + salt.length())
    step.write_bytesview(h[:])
    step.write_bytesview(salt[:])
    h = @sha1.hash(step.to_bytes()[:])
  }
  h
}

///|
/// Check whether `hashed_owner` falls strictly inside the circular NSEC3 interval `(start, stop)`.
pub fn nsec3_covers(start : Bytes, stop : Bytes, hashed_owner : Bytes) -> Bool {
  let s_lt_e = bytes_cmp(start, stop) < 0
  let s_lt_t = bytes_cmp(start, hashed_owner) < 0
  let t_lt_e = bytes_cmp(hashed_owner, stop) < 0
  if s_lt_e {
    s_lt_t && t_lt_e
  } else {
    s_lt_t || t_lt_e
  }
}

///|
/// Check whether a DNSSEC type bitmap (RFC 4034 §4.1.2) contains `rtype`.
pub fn bitmap_contains_type(bitmaps : BytesView, rtype : Int32) -> Bool {
  let target_win = (rtype >> 8) & 0xff
  let target_byte = (rtype & 0xff) / 8
  let target_bit = 1 << (7 - (rtype & 0xff) % 8)
  let mut i = 0
  while i + 2 <= bitmaps.length() {
    let win = bitmaps[i].to_int()
    let len = bitmaps[i + 1].to_int()
    if i + 2 + len > bitmaps.length() {
      return false
    }
    if win == target_win && target_byte < len {
      return (bitmaps[i + 2 + target_byte].to_int() & target_bit) != 0
    }
    i = i + 2 + len
  }
  false
}
