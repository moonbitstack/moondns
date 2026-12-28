// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "DNSSEC key_tag, DS, and Ed25519 RRSIG verification" {
  let owner = @moondns.Name::parse("example.com")
  let seed = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20"
  let sk = @ed25519.PrivateKey::of_secret(seed[:])
  let pk = sk.public()
  let dnskey : @dnssec.Dnskey = {
    flags: 257,
    protocol: 3,
    algorithm: 15,
    public_key: pk.bytes(),
  }
  let encoded_key = dnskey.encode()
  assert_eq(@dnssec.Dnskey::decode(encoded_key[:]), dnskey)

  let buf = Buffer(capacity=64)
  owner.encode(buf, None)
  buf.write_bytesview(encoded_key[:])
  let ds : @dnssec.Ds = {
    key_tag: dnskey.key_tag(),
    algorithm: 15,
    digest_type: 2,
    digest: @sha2.hash(buf.to_bytes()[:], kind=@sha2.Sha256),
  }
  assert_true(@dnssec.verify_ds(owner, dnskey, ds))
  assert_eq(@dnssec.Ds::decode(ds.encode()[:]), ds)

  let rr : @moondns.ResourceRecord = {
    name: owner,
    rtype: @moondns.A,
    rclass: @moondns.IN,
    cache_flush: false,
    ttl: 300U,
    rdata: @moondns.A(@moonip.Addr::v4(93, 184, 216, 34)),
  }
  let base_sig : @dnssec.Rrsig = {
    type_covered: 1,
    algorithm: 15,
    labels: 2,
    original_ttl: 300U,
    sig_expiration: 2000000000U,
    sig_inception: 1600000000U,
    key_tag: dnskey.key_tag(),
    signer_name: owner,
    signature: b"",
  }
  let to_sign = @dnssec.canonical_signed_data(base_sig, [rr][:])
  let real_sig : @dnssec.Rrsig = { ..base_sig, signature: sk.sign(to_sign[:]), }
  assert_eq(@dnssec.Rrsig::decode(real_sig.encode()[:]), real_sig)
  assert_eq(
    @dnssec.verify_rrset([rr][:], real_sig, dnskey, 1700000000L),
    @dnssec.Secure,
  )
  // Expired timestamp must return Bogus.
  assert_true(
    @dnssec.verify_rrset([rr][:], real_sig, dnskey, 2100000000L)
    is @dnssec.Bogus(_),
  )
  // Tampered RR must return Bogus.
  let bad_rr : @moondns.ResourceRecord = {
    ..rr,
    rdata: @moondns.A(@moonip.Addr::v4(6, 6, 6, 6)),
  }
  assert_true(
    @dnssec.verify_rrset([bad_rr][:], real_sig, dnskey, 1700000000L)
    is @dnssec.Bogus(_),
  )
}

///|
test "RFC 1982 serial comparison and NSEC3 interval coverage" {
  assert_true(@dnssec.serial_lt(0xffff_fff0U, 0x0000_0010U))
  assert_false(@dnssec.serial_lt(0x0000_0010U, 0xffff_fff0U))
  assert_false(@dnssec.serial_lt(10U, 10U))

  let name = @moondns.Name::parse("example.com")
  let h = @dnssec.nsec3_hash(name, b"\xaa\xbb", 1)
  assert_eq(h.length(), 20)
  assert_true(@dnssec.nsec3_covers(b"\x10", b"\x30", b"\x20"))
  assert_false(@dnssec.nsec3_covers(b"\x10", b"\x30", b"\x40"))
  // Wrap-around interval.
  assert_true(@dnssec.nsec3_covers(b"\xf0", b"\x10", b"\x05"))
  assert_true(@dnssec.bitmap_contains_type(b"\x00\x01\x40"[:], 1)) // A = bit 1 -> 0x40
  assert_false(@dnssec.bitmap_contains_type(b"\x00\x01\x40"[:], 28))
}
