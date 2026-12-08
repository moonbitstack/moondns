// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "RFC 1035 real wire query and compressed multi-record response" {
  let raw_query = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
  let q_msg = @moondns.Message::decode(raw_query[:])
  assert_eq(q_msg.header.id, 0x1337)
  assert_false(q_msg.header.qr)
  assert_true(q_msg.header.rd)
  assert_eq(q_msg.questions.length(), 1)
  assert_eq(q_msg.questions[0].name.to_ascii(), "example.com")
  assert_eq(q_msg.questions[0].qtype, @moondns.A)
  assert_eq(q_msg.questions[0].qclass, @moondns.IN)

  let built_q = @moondns.Message::query(
    id=0x1337,
    @moondns.Name::parse("example.com"),
    @moondns.A,
  )
  assert_eq(built_q.encode(), raw_query)

  let example = @moondns.Name::parse("example.com")
  let www = @moondns.Name::parse("www.example.com")
  let cdn = @moondns.Name::parse("cdn.example.com")
  let mail = @moondns.Name::parse("mail.example.com")
  let resp : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0xabcd, rd=true),
      qr: true,
      aa: true,
      ra: true,
      qdcount: 1,
      ancount: 5,
      nscount: 1,
      arcount: 1,
    },
    questions: [@moondns.Question::new(www, @moondns.A)],
    answers: [
      {
        name: www,
        rtype: @moondns.CNAME,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.CNAME(cdn),
      },
      {
        name: cdn,
        rtype: @moondns.A,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.A(@moonip.Addr::v4(93, 184, 216, 34)),
      },
      {
        name: cdn,
        rtype: @moondns.AAAA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.AAAA(
          @moonip.Addr::v6(0x2606_2800_0220_0001UL, 0x0248_1893_25c8_1946UL),
        ),
      },
      {
        name: example,
        rtype: @moondns.MX,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 3600U,
        rdata: @moondns.MX(preference=10, exchange=mail),
      },
      {
        name: example,
        rtype: @moondns.TXT,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.TXT([b"v=spf1 -all"]),
      },
    ],
    authorities: [
      {
        name: example,
        rtype: @moondns.SOA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 900U,
        rdata: @moondns.SOA(
          mname=@moondns.Name::parse("ns1.example.com"),
          rname=@moondns.Name::parse("hostmaster.example.com"),
          serial=2026120801U,
          refresh=7200,
          retry=900,
          expire=1209600,
          minimum=300U,
        ),
      },
    ],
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
  let comp_wire = resp.encode(compress=true)
  let raw_wire = resp.encode(compress=false)
  assert_true(comp_wire.length() < raw_wire.length())
  let decoded = @moondns.Message::decode(comp_wire[:])
  assert_eq(decoded, resp)
}

///|
test "mDNS QU and cache-flush bitpacking plus EDNS0 OPT full 16-bit UDP size" {
  let svc = @moondns.Name::parse("_http._tcp.local")
  let target = @moondns.Name::parse("nas.local")
  let mdns : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qr: true,
      aa: true,
      qdcount: 1,
      ancount: 1,
      arcount: 1,
    },
    questions: [
      @moondns.Question::new(svc, @moondns.PTR, unicast_response=true),
    ],
    answers: [
      {
        name: target,
        rtype: @moondns.SRV,
        rclass: @moondns.IN,
        cache_flush: true,
        ttl: 120U,
        rdata: @moondns.SRV(priority=0, weight=5, port=8080, target~),
      },
    ],
    authorities: [],
    additionals: [
      {
        name: @moondns.Name::root(),
        rtype: @moondns.OPT,
        rclass: @moondns.Unknown(4096),
        cache_flush: false,
        ttl: 0U,
        rdata: @moondns.OPT(
          udp_payload_size=4096,
          extended_rcode=1,
          version=0,
          dnssec_ok=true,
          options=[],
        ),
      },
    ],
  }
  let wire = mdns.encode()
  let parsed = @moondns.Message::decode(wire[:])
  assert_true(parsed.questions[0].unicast_response)
  assert_eq(parsed.questions[0].qclass, @moondns.IN)
  assert_true(parsed.answers[0].cache_flush)
  assert_eq(parsed.answers[0].rclass, @moondns.IN)
  match parsed.additionals[0].rdata {
    @moondns.OPT(
      udp_payload_size=4096,
      extended_rcode=1,
      version=0,
      dnssec_ok=true,
      ..
    ) => ()
    _ => fail("unexpected OPT payload")
  }
}

///|
test "Compression loops, forward pointers, IDNA, and DoT TCP framing bounds" {
  // Self-referencing pointer at byte 12 (0x0c -> 0x0c) must raise CompressionLoop.
  let loop_pkt = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
  try {
    let _ = @moondns.Message::decode(loop_pkt[:])
    fail("expected CompressionLoop")
  } catch {
    @moondns.CompressionLoop(offset=12, target=12) => ()
    e => fail("unexpected: \{e}")
  }

  // Forward pointer at byte 12 pointing to byte 24 (0x18) must raise ForwardPointer.
  let fwd_pkt = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x18\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00"
  try {
    let _ = @moondns.Message::decode(fwd_pkt[:])
    fail("expected ForwardPointer")
  } catch {
    @moondns.ForwardPointer(offset=12, target=24) => ()
    e => fail("unexpected: \{e}")
  }

  // Mutual 2-pointer cycle (at 12 -> 14, at 14 -> 12).
  let two_cycle = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0e\xc0\x0c\x00\x01\x00\x01"
  try {
    let _ = @moondns.Message::decode(two_cycle[:])
    fail("expected pointer loop or forward rejection")
  } catch {
    @moondns.ForwardPointer(_) | @moondns.CompressionLoop(_) => ()
    e => fail("unexpected: \{e}")
  }

  // IDNA conversion via @moonurl.domain.
  let idn = @moondns.Name::parse("münchen.example")
  assert_eq(idn.to_ascii(), "xn--mnchen-3ya.example")

  // Real-time Limits cutoff on header counts before allocating arrays.
  let flood = b"\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"
  try {
    let _ = @moondns.Message::decode(flood[:])
    fail("expected Exceeded for questions")
  } catch {
    @moondns.Exceeded(kind="questions", limit=128, got=256) => ()
    e => fail("unexpected: \{e}")
  }

  // DoT 2-byte TCP framing split into 3-byte chunks + frame size cutoff before buffering.
  let msg = @moondns.Message::query(
    id=0x55aa,
    @moondns.Name::parse("dns.google"),
    @moondns.AAAA,
  )
  let frame = @moondns.encode_tcp_frame(msg)
  let dec = @moondns.TcpFrameDecoder::new()
  let out : Array[@moondns.Message] = []
  let mut off = 0
  while off < frame.length() {
    let end = if off + 3 < frame.length() { off + 3 } else { frame.length() }
    for m in dec.push(frame[off:end]) {
      out.push(m)
    }
    off = end
  }
  assert_eq(out, [msg])

  let small_dec = @moondns.TcpFrameDecoder::new(limits={
    ..@moondns.Limits::default(),
    max_frame_bytes: 20,
  })
  try {
    let _ = small_dec.push(b"\x04\x00"[:])
    fail("expected Exceeded for frame_bytes")
  } catch {
    @moondns.Exceeded(kind="frame_bytes", limit=20, got=1024) => ()
    e => fail("unexpected: \{e}")
  }
}
