// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "mDNS probe tie-breaking and known-answer suppression" {
  let name = @moondns.Name::parse("host.local")
  let rr_low : @moondns.ResourceRecord = {
    name,
    rtype: @moondns.A,
    rclass: @moondns.IN,
    cache_flush: false,
    ttl: 120U,
    rdata: @moondns.A(@moonip.Addr::v4(192, 168, 1, 10)),
  }
  let rr_high : @moondns.ResourceRecord = {
    name,
    rtype: @moondns.A,
    rclass: @moondns.IN,
    cache_flush: false,
    ttl: 120U,
    rdata: @moondns.A(@moonip.Addr::v4(192, 168, 1, 20)),
  }
  assert_eq(@mdns.resolve_probe_tie(rr_high, rr_low), @mdns.WeWin)
  assert_eq(@mdns.resolve_probe_tie(rr_low, rr_high), @mdns.TheyWin)
  assert_eq(@mdns.resolve_probe_tie(rr_low, rr_low), @mdns.Identical)

  let q = @mdns.mdns_query(name, @moondns.A, unicast_response=true)
  assert_eq(q.header.id, 0)
  assert_true(q.questions[0].unicast_response)

  let p = @mdns.mdns_probe([rr_low])
  assert_eq(p.authorities.length(), 1)
  let ann = @mdns.mdns_announce([rr_low])
  assert_true(ann.answers[0].cache_flush)
  let bye = @mdns.mdns_goodbye([rr_low])
  assert_eq(bye.answers[0].ttl, 0U)

  // Known answer with TTL >= half suppresses candidate.
  let kept = @mdns.suppress_known_answers(
    [rr_low, rr_high][:],
    [{ ..rr_low, ttl: 60U, }][:],
  )
  assert_eq(kept.length(), 1)
  assert_eq(kept[0].rdata, rr_high.rdata)
}

///|
test "DNS-SD TXT parsing and ServiceDirectory lifecycle" {
  let kv = @mdns.parse_txt_kv([b"txtvers=1", b"path=/api", b"flag"][:])
  assert_eq(kv.get("txtvers"), Some("1"))
  assert_eq(kv.get("path"), Some("/api"))
  assert_eq(kv.get("flag"), Some(""))

  let svc_type = @moondns.Name::parse("_http._tcp.local")
  let inst = @moondns.Name::parse("Demo._http._tcp.local")
  let target = @moondns.Name::parse("demo.local")
  let resp : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qr: true,
      aa: true,
      ancount: 3,
    },
    questions: [],
    answers: [
      {
        name: svc_type,
        rtype: @moondns.PTR,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 120U,
        rdata: @moondns.PTR(inst),
      },
      {
        name: inst,
        rtype: @moondns.SRV,
        rclass: @moondns.IN,
        cache_flush: true,
        ttl: 120U,
        rdata: @moondns.SRV(priority=0, weight=0, port=8080, target~),
      },
      {
        name: inst,
        rtype: @moondns.TXT,
        rclass: @moondns.IN,
        cache_flush: true,
        ttl: 120U,
        rdata: @moondns.TXT([b"ver=2"]),
      },
    ],
    authorities: [],
    additionals: [],
  }
  let dir = @mdns.ServiceDirectory::new()
  dir.ingest(resp)
  let found = dir.get(inst)
  assert_true(found is Some(_))
  match found {
    Some(s) => {
      assert_eq(s.port, 8080)
      assert_eq(s.txt.get("ver"), Some("2"))
    }
    None => ()
  }
  // Goodbye removes instance.
  dir.ingest(@mdns.mdns_goodbye([resp.answers[0]]))
  assert_eq(dir.list().length(), 0)
}
