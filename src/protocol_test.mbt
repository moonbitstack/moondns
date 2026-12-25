// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "HTTPS and unknown record types keep opaque RDATA across a roundtrip" {
  let qname = @moondns.Name::parse("example.com")
  let query = @moondns.Message::query(id=0x0041, qname, @moondns.HTTPS)
  assert_eq(query.questions[0].qtype, @moondns.HTTPS)
  assert_eq(@moondns.RecordType::HTTPS.to_u16(), 65)
  let decoded_query = @moondns.Message::decode(query.encode()[:])
  assert_eq(decoded_query, query)

  let svc_payload = b"\x00\x01\x00\x00\x01\x00\x03\x02h3\x00\x04\x00\x04\xc0\x00\x02\x01"
  let response : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x0041, rd=true),
      qr: true,
      aa: true,
      ra: true,
      qdcount: 1,
      ancount: 2,
      arcount: 1,
    },
    questions: [@moondns.Question::new(qname, @moondns.HTTPS)],
    answers: [
      {
        name: qname,
        rtype: @moondns.HTTPS,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.HTTPS(priority=1, target=@moondns.Name::root(), params=[
          { key: 1, value: b"\x02h3", },
          { key: 4, value: b"\xc0\x00\x02\x01", },
        ]),
      },
      {
        name: qname,
        rtype: @moondns.Unknown(65001),
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.Unknown(rtype=65001, data=b"\xde\xad\xbe\xef"),
      },
    ],
    authorities: [],
    additionals: [
      {
        name: @moondns.Name::root(),
        rtype: @moondns.OPT,
        rclass: @moondns.Unknown(1232),
        cache_flush: false,
        ttl: 0U,
        rdata: @moondns.OPT(
          udp_payload_size=1232,
          extended_rcode=0,
          version=0,
          dnssec_ok=true,
          options=[{ code: 10, data: b"\x01\x02\x03\x04\x05\x06\x07\x08", }],
        ),
      },
    ],
  }
  let compact = response.encode(compress=true)
  let plain = response.encode(compress=false)
  assert_true(compact.length() < plain.length())
  // Wire bytes of structured HTTPS RDATA match raw RFC 9460 vector byte-for-byte.
  let raw_response : @moondns.Message = {
    ..response,
    answers: [
      {
        ..response.answers[0],
        rdata: @moondns.Unknown(rtype=65, data=svc_payload),
      },
      response.answers[1],
    ],
  }
  assert_eq(compact, raw_response.encode(compress=true))
  let parsed = @moondns.Message::decode(compact[:])
  assert_eq(parsed, response)
  match parsed.answers[0].rdata {
    @moondns.HTTPS(priority=1, params~, ..) => assert_eq(params.length(), 2)
    _ => fail("unexpected HTTPS rdata variant")
  }
  match parsed.answers[1].rdata {
    @moondns.Unknown(rtype=65001, data~) => assert_eq(data, b"\xde\xad\xbe\xef")
    _ => fail("unexpected unknown rdata variant")
  }
}

///|
test "Name helpers, IDNA mapping and label bounds" {
  let root = @moondns.Name::root()
  assert_eq(root.to_ascii(), ".")
  assert_eq(root.labels().length(), 0)
  assert_eq(root.wire_len(), 1)

  let www = @moondns.Name::parse("www.example.com.")
  assert_eq(www.to_ascii(), "www.example.com")
  assert_eq(www.labels().length(), 3)
  assert_eq(www.labels()[0], "www")
  assert_eq(www.wire_len(), 17)

  let idn = @moondns.Name::parse("münchen.example")
  assert_eq(idn.to_ascii(), "xn--mnchen-3ya.example")
  let ascii = @moondns.Name::parse("dns.example.", idna=false)
  assert_eq(ascii.to_ascii(), "dns.example")

  let long_label = "a".repeat(64)
  try {
    let _ = @moondns.Name::parse(long_label)
    fail("expected LabelTooLong")
  } catch {
    @moondns.LabelTooLong(64) => ()
    other => fail("unexpected: \{other}")
  }

  try {
    let _ = @moondns.Name::parse("a..b")
    fail("expected InvalidDomain")
  } catch {
    @moondns.InvalidDomain(_) => ()
    other => fail("unexpected: \{other}")
  }

  let long_name = "\{long_label[0:63]}.\{long_label[0:63]}.\{long_label[0:63]}.\{long_label[0:63]}"
  try {
    let _ = @moondns.Name::parse(long_name)
    fail("expected NameTooLong")
  } catch {
    @moondns.NameTooLong(_) => ()
    other => fail("unexpected: \{other}")
  }
}

///|
test "Compression pointers reuse suffixes and decode_name follows bounded chains" {
  let buf = Buffer(capacity=64)
  let comp = @moondns.NameCompressor::new()
  let first = @moondns.Name::parse("www.example.com")
  let second = @moondns.Name::parse("mail.example.com")
  first.encode(buf, Some(comp))
  second.encode(buf, Some(comp))
  let wire = buf.to_bytes()
  assert_true(wire.length() < first.wire_len() + second.wire_len())
  let (n1, next1) = @moondns.decode_name(wire[:], 0, @moondns.Limits::default())
  assert_eq(n1, first)
  let (n2, next2) = @moondns.decode_name(
    wire[:],
    next1,
    @moondns.Limits::default(),
  )
  assert_eq(n2, second)
  assert_eq(next2, wire.length())

  // Three strictly backward hops: 5 -> 3 -> 1 -> 0.
  let chain = b"\x00\xc0\x00\xc0\x01\xc0\x03"
  let (resolved, after) = @moondns.decode_name(
    chain[:],
    5,
    @moondns.Limits::default(),
  )
  assert_eq(resolved, @moondns.Name::root())
  assert_eq(after, 7)
  let tight = { ..@moondns.Limits::default(), max_pointer_hops: 2, }
  try {
    let _ = @moondns.decode_name(chain[:], 5, tight)
    fail("expected Exceeded pointer_hops")
  } catch {
    @moondns.Exceeded(kind="pointer_hops", limit=2, got=3) => ()
    other => fail("unexpected: \{other}")
  }

  try {
    let _ = @moondns.decode_name(b"\xc0\x00"[:], 0, @moondns.Limits::default())
    fail("expected CompressionLoop")
  } catch {
    @moondns.CompressionLoop(offset=0, target=0) => ()
    other => fail("unexpected: \{other}")
  }

  try {
    let _ = @moondns.decode_name(
      b"\x00\xc0\x02"[:],
      1,
      @moondns.Limits::default(),
    )
    fail("expected ForwardPointer")
  } catch {
    @moondns.ForwardPointer(offset=1, target=2) => ()
    other => fail("unexpected: \{other}")
  }

  let short_names = { ..@moondns.Limits::default(), max_name_wire_bytes: 3, }
  try {
    let _ = @moondns.decode_name(b"\x03abc\x00"[:], 0, short_names)
    fail("expected Exceeded name_wire_bytes")
  } catch {
    @moondns.Exceeded(kind="name_wire_bytes", limit=3, got=5) => ()
    other => fail("unexpected: \{other}")
  }
}

///|
test "Header flags, opcodes and rcodes roundtrip through every bit" {
  let header : @moondns.Header = {
    ..@moondns.Header::query(id=0xbeef, rd=true),
    qr: true,
    opcode: @moondns.Update,
    aa: true,
    tc: true,
    ra: true,
    z: true,
    ad: true,
    cd: true,
    rcode: @moondns.NXDomain,
  }
  let message : @moondns.Message = {
    header,
    questions: [],
    answers: [],
    authorities: [],
    additionals: [],
  }
  let wire = message.encode()
  assert_eq(wire.length(), 12)
  assert_eq(wire[0].to_int(), 0xbe)
  assert_eq(wire[1].to_int(), 0xef)
  // QR | Update<<11 | AA | TC | RD | RA | Z | AD | CD | NXDomain.
  assert_eq(wire[2].to_int(), 0xaf)
  assert_eq(wire[3].to_int(), 0xf3)
  let parsed = @moondns.Message::decode(wire[:])
  assert_eq(parsed, message)
  assert_eq(parsed.header.opcode, @moondns.Update)
  assert_eq(parsed.header.rcode, @moondns.NXDomain)

  assert_eq(@moondns.Opcode::from_int(0), @moondns.Query)
  assert_eq(@moondns.Opcode::from_int(4), @moondns.Notify)
  assert_eq(@moondns.Opcode::from_int(9), @moondns.Other(9))
  assert_eq(@moondns.Opcode::Other(9).to_int(), 9)
  assert_eq(@moondns.RCode::from_int(16), @moondns.BadVersOrSig)
  assert_eq(@moondns.RCode::from_int(11), @moondns.Other(11))
  assert_eq(@moondns.RCode::Other(0x1234).to_int(), 0x234)
  assert_eq(@moondns.RecordType::from_u16(65), @moondns.HTTPS)
  let ns_type : @moondns.RecordType = @moondns.NS
  assert_eq(ns_type.to_u16(), 2)
  assert_eq(@moondns.RecordType::from_u16(65000), @moondns.Unknown(65000))
  assert_eq(@moondns.RecordClass::from_u16(1), @moondns.IN)
  assert_eq(@moondns.RecordClass::from_u16(0x8001), @moondns.IN)
  assert_eq(@moondns.RecordClass::from_u16(255), @moondns.ANY)
  assert_eq(@moondns.RecordClass::Unknown(3).to_u16(), 3)
}

///|
test "Malformed records and limits report typed Refused variants" {
  // A record whose RDLENGTH is 3 rather than 4.
  let bad_a = b"\x12\x34\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x03\x01\x02\x03"
  try {
    let _ = @moondns.Message::decode(bad_a[:])
    fail("expected InvalidRData")
  } catch {
    @moondns.InvalidRData(rtype=1, ..) => ()
    other => fail("unexpected: \{other}")
  }

  let chunk = Buffer(capacity=256)
  for _ in 0..<256 {
    chunk.write_byte(b'\x00')
  }
  let big_txt : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=1, rd=true),
      qr: true,
      qdcount: 0,
      ancount: 1,
    },
    questions: [],
    answers: [
      {
        name: @moondns.Name::root(),
        rtype: @moondns.TXT,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.TXT([chunk.to_bytes()]),
      },
    ],
    authorities: [],
    additionals: [],
  }
  try {
    let _ = big_txt.encode()
    fail("expected InvalidRData for TXT chunk")
  } catch {
    @moondns.InvalidRData(rtype=16, ..) => ()
    other => fail("unexpected: \{other}")
  }

  try {
    let _ = @moondns.Message::decode(b"\x00\x01\x01\x00"[:])
    fail("expected Truncated")
  } catch {
    @moondns.Truncated(..) => ()
    other => fail("unexpected: \{other}")
  }

  let query = @moondns.Message::query(
    id=7,
    @moondns.Name::parse("example.com"),
    @moondns.A,
  )
  let wire = query.encode(compress=false)
  let with_tail = Buffer(capacity=wire.length() + 1)
  with_tail.write_bytesview(wire[:])
  with_tail.write_byte(b'\x00')
  try {
    let _ = @moondns.Message::decode(with_tail.to_bytes()[:])
    fail("expected TrailingBytes")
  } catch {
    @moondns.TrailingBytes(1) => ()
    other => fail("unexpected: \{other}")
  }

  let record_flood = b"\x00\x01\x81\x80\x00\x00\x00\x02\x00\x00\x00\x00"
  try {
    let _ = @moondns.Message::decode(record_flood[:], limits={
      ..@moondns.Limits::default(),
      max_records: 1,
    })
    fail("expected Exceeded records")
  } catch {
    @moondns.Exceeded(kind="records", limit=1, got=2) => ()
    other => fail("unexpected: \{other}")
  }

  try {
    let _ = @moondns.Message::decode(wire[:], limits={
      ..@moondns.Limits::default(),
      max_questions: 0,
    })
    fail("expected Exceeded questions")
  } catch {
    @moondns.Exceeded(kind="questions", limit=0, got=1) => ()
    other => fail("unexpected: \{other}")
  }
}

///|
test "TCP framing coalesces, splits and rejects invalid frames" {
  let first = @moondns.Message::query(
    id=0x0101,
    @moondns.Name::parse("one.example"),
    @moondns.A,
  )
  let second = @moondns.Message::query(
    id=0x0202,
    @moondns.Name::parse("two.example"),
    @moondns.AAAA,
    edns_udp_size=1232,
  )
  let frame1 = @moondns.encode_tcp_frame(first)
  let frame2 = @moondns.encode_tcp_frame(second)
  let body1 = first.encode()
  assert_eq(frame1[0].to_int(), (body1.length() >> 8) & 0xff)
  assert_eq(frame1[1].to_int(), body1.length() & 0xff)
  assert_eq(frame1[2:].to_owned(), body1)

  let stream = Buffer(capacity=frame1.length() + frame2.length())
  stream.write_bytesview(frame1[:])
  stream.write_bytesview(frame2[:])
  let both = stream.to_bytes()
  let decoder = @moondns.TcpFrameDecoder::new()
  assert_eq(decoder.push(both[:]), [first, second])

  let byte_decoder = @moondns.TcpFrameDecoder::new()
  let seen : Array[@moondns.Message] = []
  for i in 0..<both.length() {
    for message in byte_decoder.push(both[i:i + 1]) {
      seen.push(message)
    }
  }
  assert_eq(seen, [first, second])

  try {
    let _ = @moondns.TcpFrameDecoder::new().push(b"\x00\x00"[:])
    fail("expected zero-length frame rejection")
  } catch {
    @moondns.InvalidRData(rtype=0, ..) => ()
    other => fail("unexpected: \{other}")
  }

  let limited = @moondns.TcpFrameDecoder::new(limits={
    ..@moondns.Limits::default(),
    max_frame_bytes: 512,
  })
  try {
    let _ = limited.push(b"\x02\x01"[:])
    fail("expected Exceeded frame_bytes")
  } catch {
    @moondns.Exceeded(kind="frame_bytes", limit=512, got=513) => ()
    other => fail("unexpected: \{other}")
  }
}

///|
test "mDNS QU and cache-flush flags survive alongside multi-chunk TXT records" {
  let record_name = @moondns.Name::parse("printer._ipp._tcp.local")
  let message : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qr: true,
      aa: true,
      qdcount: 1,
      ancount: 1,
    },
    questions: [
      @moondns.Question::new(
        @moondns.Name::parse("_ipp._tcp.local"),
        @moondns.PTR,
        unicast_response=true,
      ),
    ],
    answers: [
      {
        name: record_name,
        rtype: @moondns.TXT,
        rclass: @moondns.IN,
        cache_flush: true,
        ttl: 4500U,
        rdata: @moondns.TXT([b"txtvers=1", b"qtotal=1", b"rp=print"]),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let wire = message.encode()
  let parsed = @moondns.Message::decode(
    wire[:],
    limits=@moondns.Limits::default(),
  )
  assert_eq(parsed, message)
  assert_true(parsed.questions[0].unicast_response)
  assert_true(parsed.answers[0].cache_flush)
  match parsed.answers[0].rdata {
    @moondns.TXT(chunks) => {
      assert_eq(chunks.length(), 3)
      assert_eq(chunks[0], b"txtvers=1")
      assert_eq(chunks[2], b"rp=print")
    }
    _ => fail("unexpected TXT rdata variant")
  }

  // PTR, NS and MX share the name-bearing RDATA encoder.
  let zone = @moondns.Name::parse("example.com")
  let pointer = @moondns.Name::parse("www.example.com")
  let name_records : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=9, rd=true),
      qr: true,
      qdcount: 0,
      ancount: 4,
    },
    questions: [],
    answers: [
      {
        name: zone,
        rtype: @moondns.NS,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 3600U,
        rdata: @moondns.NS(@moondns.Name::parse("ns1.example.com")),
      },
      {
        name: zone,
        rtype: @moondns.MX,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 3600U,
        rdata: @moondns.MX(
          preference=10,
          exchange=@moondns.Name::parse("mail.example.com"),
        ),
      },
      {
        name: pointer,
        rtype: @moondns.PTR,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 600U,
        rdata: @moondns.PTR(zone),
      },
      {
        name: @moondns.Name::parse("10.2.0.192.in-addr.arpa"),
        rtype: @moondns.PTR,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 600U,
        rdata: @moondns.PTR(pointer),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let encoded = name_records.encode()
  assert_eq(@moondns.Message::decode(encoded[:]), name_records)
}

///|
test "RFC 8659 CAA, RFC 9460 SVCB/HTTPS and RFC 8484 DoH roundtrip and validation" {
  let target = @moondns.Name::parse("svc.example.com")
  let root_target = @moondns.Name::root()
  let msg : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x4242, rd=true),
      qr: true,
      qdcount: 1,
      ancount: 4,
    },
    questions: [
      @moondns.Question::new(
        @moondns.Name::parse("example.com"),
        @moondns.HTTPS,
      ),
    ],
    answers: [
      {
        name: @moondns.Name::parse("example.com"),
        rtype: @moondns.CAA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 3600U,
        rdata: @moondns.CAA(flags=128, tag="issue", value=b"letsencrypt.org"),
      },
      {
        name: @moondns.Name::parse("_dns.example.com"),
        rtype: @moondns.SVCB,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.SVCB(priority=0, target~, params=[]),
      },
      {
        name: @moondns.Name::parse("example.com"),
        rtype: @moondns.HTTPS,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.HTTPS(priority=1, target=root_target, params=[
          { key: 1, value: b"\x02h3\x02h2", }, // alpn
          { key: 3, value: b"\x01\xbb", }, // port 443
          { key: 4, value: b"\xc0\x00\x02\x01", }, // ipv4hint 192.0.2.1
        ]),
      },
      {
        name: @moondns.Name::parse("example.com"),
        rtype: @moondns.SVCB,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.SVCB(priority=2, target~, params=[
          { key: 3, value: b"\x20\xfb", },
        ]),
      },
    ],
    authorities: [],
    additionals: [],
  }
  assert_eq(@moondns.RecordType::from_u16(64), @moondns.SVCB)
  assert_eq(@moondns.RecordType::from_u16(257), @moondns.CAA)
  let wire = msg.encode()
  assert_eq(@moondns.Message::decode(wire[:]), msg)

  // RFC 8484 DoH GET base64url roundtrip (unpadded)
  let doh = @moondns.encode_doh_query(msg)
  assert_true(!doh.contains("="))
  assert_true(!doh.contains("+"))
  assert_true(!doh.contains("/"))
  assert_eq(@moondns.decode_doh_query(doh[:]), msg)

  // Out-of-order SvcParamKey must be rejected on encode and decode (RFC 9460 §2.2)
  let bad_order : @moondns.Message = {
    header: { ..@moondns.Header::query(id=1, rd=true), qr: true, ancount: 1, },
    questions: [],
    answers: [
      {
        name: @moondns.Name::parse("example.com"),
        rtype: @moondns.HTTPS,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.HTTPS(priority=1, target=root_target, params=[
          { key: 4, value: b"\xc0\x00\x02\x01", },
          { key: 1, value: b"\x02h2", },
        ]),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let enc_rejected = try {
    ignore(bad_order.encode())
    false
  } catch {
    @moondns.InvalidRData(rtype=65, ..) => true
    _ => false
  }
  assert_true(enc_rejected)

  // Wire-level out-of-order SvcParamKey rejected on decode
  let raw_bad_svcb = b"\x00\x01\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x41\x00\x01\x00\x00\x00\x3c\x00\x0d\x00\x01\x00\x00\x03\x00\x01\x00\x00\x01\x00\x01\x00"
  let dec_rejected = try {
    ignore(@moondns.Message::decode(raw_bad_svcb[:]))
    false
  } catch {
    @moondns.InvalidRData(rtype=65, ..) => true
    _ => false
  }
  assert_true(dec_rejected)

  // Invalid CAA tag (non-alphanumeric) rejected
  let bad_caa : @moondns.Message = {
    header: { ..@moondns.Header::query(id=2, rd=true), qr: true, ancount: 1, },
    questions: [],
    answers: [
      {
        name: @moondns.Name::root(),
        rtype: @moondns.CAA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.CAA(flags=0, tag="bad-tag", value=b"x"),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let caa_rejected = try {
    ignore(bad_caa.encode())
    false
  } catch {
    @moondns.InvalidRData(rtype=257, ..) => true
    _ => false
  }
  assert_true(caa_rejected)
}
