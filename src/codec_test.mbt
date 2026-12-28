// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "NAPTR TLSA SSHFP URI wire round-trip" {
  let owner = @moondns.Name::parse("svc.example.com")
  let repl = @moondns.Name::parse("sip.example.com")
  let msg : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x4242, rd=true),
      qr: true,
      ancount: 4,
    },
    questions: [],
    answers: [
      {
        name: owner,
        rtype: @moondns.NAPTR,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.NAPTR(
          order=100,
          preference=10,
          flags=b"s",
          services=b"SIP+D2U",
          regexp=b"",
          replacement=repl,
        ),
      },
      {
        name: owner,
        rtype: @moondns.TLSA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.TLSA(
          cert_usage=3,
          selector=1,
          matching_type=1,
          cert_data=b"\xab\xcd\xef\x01",
        ),
      },
      {
        name: owner,
        rtype: @moondns.SSHFP,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.SSHFP(
          algorithm=4,
          fp_type=2,
          fingerprint=b"\x01\x02\x03\x04",
        ),
      },
      {
        name: owner,
        rtype: @moondns.URI,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 300U,
        rdata: @moondns.URI(
          priority=10,
          weight=1,
          target=b"https://example.com/resource",
        ),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let wire = msg.encode(compress=false)
  let decoded = @moondns.Message::decode(wire[:])
  assert_eq(decoded, msg)
}

///|
test "SVCB SvcParamView ECH and ALPN extraction" {
  let alpn_p = @moondns.SvcParamView::Alpn([b"h3", b"h2"]).encode_param()
  let ech_bytes = b"\x00\x10\xfe\x0d\x00\x0c"
  let ech_p = @moondns.SvcParamView::Ech(ech_bytes).encode_param()
  let doh_p = @moondns.SvcParamView::DohPath("/dns-query{?dns}").encode_param()
  let port_p = @moondns.SvcParamView::Port(8443).encode_param()
  let v4_p = @moondns.SvcParamView::Ipv4Hint([@moonip.Addr::v4(1, 1, 1, 1)]).encode_param()

  let params = [alpn_p, port_p, v4_p, ech_p, doh_p]
  assert_eq(@moondns.extract_ech(params[:]), Some(ech_bytes))
  assert_eq(@moondns.extract_alpn(params[:]), [b"h3", b"h2"])
  assert_eq(port_p.decode_view(), @moondns.SvcParamView::Port(8443))
  assert_eq(
    doh_p.decode_view(),
    @moondns.SvcParamView::DohPath("/dns-query{?dns}"),
  )
}

///|
test "DoQ RFC 9250 framing invariants" {
  let name = @moondns.Name::parse("example.com")
  let q = @moondns.Message::query(id=0x1234, name, @moondns.AAAA)
  let frame = @moondns.encode_doq_frame(q)
  let decoded = @moondns.decode_doq_frame(frame[:])
  assert_eq(decoded.header.id, 0)
  assert_eq(decoded.questions[0].qtype, @moondns.AAAA)

  // Forbidden edns-tcp-keepalive (code 11) must fail DoQ validation.
  let bad : @moondns.Message = {
    header: { ..@moondns.Header::query(id=0, rd=true), qdcount: 1, arcount: 1, },
    questions: [@moondns.Question::new(name, @moondns.A)],
    answers: [],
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
          dnssec_ok=false,
          options=[{ code: 11, data: b"", }],
        ),
      },
    ],
  }
  let res : Result[Bytes, @moondns.Refused] = Ok(@moondns.encode_doq_frame(bad)) catch {
    err => Err(err)
  }
  assert_true(res is Err(_))
}

///|
test "Limits moonknob resolve and moonward ErrorClassified" {
  let lim = @moondns.Limits::resolve(max_questions=4, max_pointer_hops=2)
  assert_eq(lim.max_questions, 4)
  assert_eq(lim.max_pointer_hops, 2)
  assert_eq(lim.max_records, 1024)
  let err1 : @moondns.Refused = @moondns.Exceeded(
    kind="questions",
    limit=4,
    got=5,
  )
  let err2 : @moondns.Refused = @moondns.CompressionLoop(offset=12, target=12)
  assert_eq(@moonward.ErrorClassified::error_class(err1), @moonward.Exceeded)
  assert_eq(@moonward.ErrorClassified::error_class(err2), @moonward.Refused)
}

///|
test "EDNS0 typed ECS Cookie Padding EDE round-trip" {
  let pfx = @moonip.Prefix::parse("192.0.2.123/24", strict=false)
  let ecs = @moondns.EcsOption::new(pfx, scope_prefix_len=24)
  assert_eq(ecs.prefix.addr().to_string(), "192.0.2.0")
  let ecs_opt = @moondns.EdnsView::Ecs(ecs).encode_option()
  assert_eq(ecs_opt.decode_view(), @moondns.EdnsView::Ecs(ecs))

  let cookie = @moondns.DnsCookie::new(
    b"\x01\x02\x03\x04\x05\x06\x07\x08",
    server=b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11",
  )
  let cookie_opt = @moondns.EdnsView::Cookie(cookie).encode_option()
  assert_eq(cookie_opt.decode_view(), @moondns.EdnsView::Cookie(cookie))

  let pad_len = @moondns.pad_length_to_block(50, 128)
  assert_eq((50 + 4 + pad_len) % 128, 0)
  let pad_opt = @moondns.EdnsView::Padding(pad_len).encode_option()
  assert_eq(pad_opt.decode_view(), @moondns.EdnsView::Padding(pad_len))

  let ede : @moondns.ExtendedDnsError = {
    info_code: 6,
    extra_text: "DNSSEC Bogus",
  }
  let ede_opt = @moondns.EdnsView::Ede(ede).encode_option()
  assert_eq(ede_opt.decode_view(), @moondns.EdnsView::Ede(ede))
}

///|
test "Master Zone parse and round-trip" {
  let zone_text =
    #|$ORIGIN example.com.
    #|$TTL 300
    #|@ IN SOA ns1.example.com. admin.example.com. (
    #|  2026122701 ; serial
    #|  7200       ; refresh
    #|  900        ; retry
    #|  1209600    ; expire
    #|  300 )      ; minimum
    #|www 600 IN A 93.184.216.34
    #|    IN AAAA 2606:2800:220:1:248:1893:25c8:1946
    #|@ IN TXT "v=spf1 -all"
    #|@ IN TYPE65530 \# 2 dead
  let rrs = @moondns.parse_zone(zone_text[:])
  assert_eq(rrs.length(), 5)
  assert_eq(rrs[1].name.to_ascii(), "www.example.com")
  assert_eq(rrs[1].ttl, 600U)
  assert_eq(rrs[2].name.to_ascii(), "www.example.com")
  let printed = rrs.map(fn(r) { r.to_zone_string() }).join("\n")
  let reparsed = @moondns.parse_zone(printed[:])
  assert_eq(reparsed, rrs)
}

///|
test "HostsTable and ResolvConf parsing" {
  let hosts_text =
    #|# Local hosts
    #|127.0.0.1 localhost localhost.localdomain # loopback
    #|::1 localhost ip6-localhost
    #|10.0.0.5 api.internal API
  let ht = @moondns.HostsTable::parse(hosts_text[:])
  assert_eq(ht.lookup("LOCALHOST").length(), 2)
  assert_eq(ht.lookup("api").length(), 1)
  assert_true(
    ht.lookup_addr(@moonip.Addr::v4(127, 0, 0, 1)).contains("localhost"),
  )

  let resolv_text =
    #|nameserver 1.1.1.1
    #|nameserver 2606:4700:4700::1111
    #|search corp.example internal.example
    #|options ndots:2 timeout:3 attempts:4
  let rc = @moondns.ResolvConf::parse(resolv_text[:])
  assert_eq(rc.nameservers.length(), 2)
  assert_eq(rc.ndots, 2)
  assert_eq(rc.timeout, 3)
  assert_eq(rc.attempts, 4)
  assert_eq(rc.expand_names("web"), [
    "web.corp.example", "web.internal.example", "web",
  ])
  assert_eq(rc.expand_names("a.b.c"), [
    "a.b.c", "a.b.c.corp.example", "a.b.c.internal.example",
  ])
}

///|
test "TSIG RFC 8945 sign verify and Dynamic UPDATE" {
  let zone = @moondns.Name::parse("example.com")
  let key_name = @moondns.Name::parse("acme-key.example.com")
  let secret = b"super-secret-hmac-key-0123456789"
  let rr : @moondns.ResourceRecord = {
    name: @moondns.Name::parse("_acme-challenge.example.com"),
    rtype: @moondns.TXT,
    rclass: @moondns.IN,
    cache_flush: false,
    ttl: 60U,
    rdata: @moondns.TXT([b"challenge-token"]),
  }
  let upd = @moondns.update_add_rr(
    @moondns.update_delete_rrset(
      @moondns.update_message(id=0x5555, zone),
      rr.name,
      @moondns.TXT,
    ),
    rr,
  )
  let signed = @moondns.sign_tsig(
    upd,
    key_name,
    secret,
    @moondns.HmacSha256,
    1700000000UL,
  )
  let wire = signed.encode(compress=false)
  let decoded = @moondns.Message::decode(wire[:])
  assert_true(
    @moondns.verify_tsig(
      decoded,
      key_name,
      secret,
      @moondns.HmacSha256,
      1700000100UL,
    ),
  )
  // Expired timestamp must fail verification.
  assert_false(
    @moondns.verify_tsig(
      decoded,
      key_name,
      secret,
      @moondns.HmacSha256,
      1700001000UL,
    ),
  )
  // Wrong secret must fail verification.
  assert_false(
    @moondns.verify_tsig(
      decoded,
      key_name,
      b"wrong-secret",
      @moondns.HmacSha256,
      1700000100UL,
    ),
  )
}
