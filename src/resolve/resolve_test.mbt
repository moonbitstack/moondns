// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "QueryMachine Bailiwick filtering, TC upgrade, CNAME chase, and NXDomain" {
  let victim = @moondns.Name::parse("a.victim.com")
  let zone = @moondns.Name::parse("victim.com")
  let in_glue = @moondns.Name::parse("ns1.victim.com")
  let out_glue = @moondns.Name::parse("ns.bank.com")
  let (qm, q) = @resolve.QueryMachine::new(
    txid=0x1111,
    victim,
    @moondns.A,
    zone~,
  )
  assert_eq(q.header.id, 0x1111)

  let poisoned : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x1111, rd=true),
      qr: true,
      qdcount: 1,
      ancount: 1,
      arcount: 2,
    },
    questions: q.questions,
    answers: [
      {
        name: victim,
        rtype: @moondns.A,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.A(@moonip.Addr::v4(1, 2, 3, 4)),
      },
    ],
    authorities: [],
    additionals: [
      {
        name: in_glue,
        rtype: @moondns.A,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.A(@moonip.Addr::v4(1, 2, 3, 5)),
      },
      {
        name: out_glue,
        rtype: @moondns.A,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.A(@moonip.Addr::v4(6, 6, 6, 6)),
      },
    ],
  }
  match qm.on_response(poisoned) {
    @resolve.Answered(records~, glue~) => {
      assert_eq(records.length(), 1)
      assert_eq(glue.length(), 1)
      assert_eq(glue[0].name, in_glue)
    }
    _ => assert_true(false)
  }

  // TC=1 upgrades to TCP retry.
  let tc_resp : @moondns.Message = {
    ..poisoned,
    header: { ..poisoned.header, tc: true, },
  }
  assert_true(qm.on_response(tc_resp) is @resolve.RetryTcp(_))

  // CNAME chase + loop detection.
  let alias_name = @moondns.Name::parse("www.victim.com")
  let (qm2, q2) = @resolve.QueryMachine::new(
    txid=0x2222,
    alias_name,
    @moondns.A,
    zone~,
  )
  let cname_resp : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x2222, rd=true),
      qr: true,
      qdcount: 1,
      ancount: 1,
    },
    questions: q2.questions,
    answers: [
      {
        name: alias_name,
        rtype: @moondns.CNAME,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 60U,
        rdata: @moondns.CNAME(victim),
      },
    ],
    authorities: [],
    additionals: [],
  }
  assert_true(
    qm2.on_response(cname_resp, next_txid=0x3333) is @resolve.FollowCname(..),
  )

  // NXDOMAIN negative TTL extraction.
  let (qm3, q3) = @resolve.QueryMachine::new(
    txid=0x4444,
    victim,
    @moondns.A,
    zone~,
  )
  let nx : @moondns.Message = {
    header: {
      ..@moondns.Header::query(id=0x4444, rd=true),
      qr: true,
      rcode: @moondns.NXDomain,
      qdcount: 1,
      nscount: 1,
    },
    questions: q3.questions,
    answers: [],
    authorities: [
      {
        name: zone,
        rtype: @moondns.SOA,
        rclass: @moondns.IN,
        cache_flush: false,
        ttl: 900U,
        rdata: @moondns.SOA(
          mname=in_glue,
          rname=zone,
          serial=1U,
          refresh=60,
          retry=60,
          expire=60,
          minimum=180U,
        ),
      },
    ],
    additionals: [],
  }
  assert_eq(
    qm3.on_response(nx),
    @resolve.Negative(rcode=@moondns.NXDomain, ttl=180U),
  )
}

///|
test "HappyEyeballs v2 dual-stack race timers" {
  let v6 = @moonip.Addr::v6(0x2606_2800_0220_0001UL, 1UL)
  let v4 = @moonip.Addr::v4(93, 184, 216, 34)
  let ordered = @resolve.sort_and_interleave([v4, v6][:])
  assert_eq(ordered, [v6, v4])

  // IPv6 blackhole triggers IPv4 attempt at exactly 250ms.
  let he = @resolve.HappyEyeballs::new(
    resolution_delay_ms=50L,
    attempt_delay_ms=250L,
  )
  he.feed_addresses([v6, v4][:], 0L)
  assert_eq(he.poll(0L), [@resolve.Attempt(v6), @resolve.Wait(250L)])
  assert_eq(he.poll(100L), [@resolve.Wait(150L)])
  assert_eq(he.poll(250L), [@resolve.Attempt(v4)])
  assert_eq(he.on_connected(v4), @resolve.Connected(v4))

  // IPv4-only waits 50ms resolution delay before dialing.
  let he2 = @resolve.HappyEyeballs::new(
    resolution_delay_ms=50L,
    attempt_delay_ms=250L,
  )
  he2.feed_addresses([v4][:], 0L)
  assert_eq(he2.poll(0L), [@resolve.Wait(50L)])
  assert_eq(he2.poll(50L), [@resolve.Attempt(v4)])
  assert_eq(he2.on_failed(v4, 60L), [@resolve.Failed])
}
