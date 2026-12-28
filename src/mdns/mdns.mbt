// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Outcome of RFC 6762 §8.2 lexicographical probe tie-breaking.
#derive(Eq, Debug)
pub(all) enum ProbeTie {
  WeWin
  TheyWin
  Identical
}

///|
/// Build an mDNS query message (RFC 6762: ID = 0, RD = false, optional `QU` unicast bit).
pub fn mdns_query(
  name : @moondns.Name,
  qtype : @moondns.RecordType,
  unicast_response~ : Bool = false,
  known_answers~ : Array[@moondns.ResourceRecord] = [],
) -> @moondns.Message {
  let answers = known_answers.copy()
  {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qdcount: 1,
      ancount: answers.length(),
    },
    questions: [@moondns.Question::new(name, qtype, unicast_response~)],
    answers,
    authorities: [],
    additionals: [],
  }
}

///|
/// Build an mDNS probe message (RFC 6762 §8.1: ANY query with proposed record in authority section).
pub fn mdns_probe(
  proposed : Array[@moondns.ResourceRecord],
) -> @moondns.Message {
  let questions : Array[@moondns.Question] = []
  for rr in proposed {
    questions.push(
      @moondns.Question::new(rr.name, @moondns.ANY, unicast_response=true),
    )
  }
  {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qdcount: questions.length(),
      nscount: proposed.length(),
    },
    questions,
    answers: [],
    authorities: proposed.copy(),
    additionals: [],
  }
}

///|
/// Build an mDNS unsolicited announcement message (`QR = true, AA = true, cache_flush = true`).
pub fn mdns_announce(
  records : Array[@moondns.ResourceRecord],
) -> @moondns.Message {
  let answers : Array[@moondns.ResourceRecord] = []
  for rr in records {
    answers.push({ ..rr, cache_flush: true, })
  }
  {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qr: true,
      aa: true,
      ancount: answers.length(),
    },
    questions: [],
    answers,
    authorities: [],
    additionals: [],
  }
}

///|
/// Build an mDNS Goodbye message (`TTL = 0`) announcing service/record departure (RFC 6762 §10.1).
pub fn mdns_goodbye(
  records : Array[@moondns.ResourceRecord],
) -> @moondns.Message {
  let answers : Array[@moondns.ResourceRecord] = []
  for rr in records {
    answers.push({ ..rr, ttl: 0U, cache_flush: false, })
  }
  {
    header: {
      ..@moondns.Header::query(id=0, rd=false),
      qr: true,
      aa: true,
      ancount: answers.length(),
    },
    questions: [],
    answers,
    authorities: [],
    additionals: [],
  }
}

///|
/// Suppress answers already known by the querier with TTL >= half of the responder's TTL (RFC 6762 §7.1).
pub fn suppress_known_answers(
  candidate : ArrayView[@moondns.ResourceRecord],
  known : ArrayView[@moondns.ResourceRecord],
) -> Array[@moondns.ResourceRecord] {
  let out : Array[@moondns.ResourceRecord] = []
  for rr in candidate {
    let mut suppressed = false
    for k in known {
      if k.name == rr.name &&
        k.rtype == rr.rtype &&
        k.rclass == rr.rclass &&
        k.rdata == rr.rdata &&
        k.ttl >= rr.ttl / 2U {
        suppressed = true
        break
      }
    }
    if !suppressed {
      out.push(rr)
    }
  }
  out
}

///|
/// Lexicographically compare two records' raw wire RDATA for RFC 6762 §8.2 probe conflict tie-breaking.
fn rr_wire_bytes(rr : @moondns.ResourceRecord) -> Bytes {
  let msg : @moondns.Message = {
    header: { ..@moondns.Header::query(id=0, rd=false), ancount: 1, },
    questions: [],
    answers: [rr],
    authorities: [],
    additionals: [],
  }
  msg.encode(compress=false) catch {
    _ => b""
  }
}

///|
/// Resolve a simultaneous mDNS probe conflict per RFC 6762 §8.2:
/// lexicographically greater `(class, type, rdata)` wins.
pub fn resolve_probe_tie(
  ours : @moondns.ResourceRecord,
  theirs : @moondns.ResourceRecord,
) -> ProbeTie {
  let c1 = ours.rclass.to_u16()
  let c2 = theirs.rclass.to_u16()
  if c1 > c2 {
    return WeWin
  }
  if c1 < c2 {
    return TheyWin
  }
  let t1 = ours.rtype.to_u16()
  let t2 = theirs.rtype.to_u16()
  if t1 > t2 {
    return WeWin
  }
  if t1 < t2 {
    return TheyWin
  }
  let b1 = rr_wire_bytes(ours)
  let b2 = rr_wire_bytes(theirs)
  let n = if b1.length() < b2.length() { b1.length() } else { b2.length() }
  for i in 0..<n {
    let x = b1[i].to_int()
    let y = b2[i].to_int()
    if x > y {
      return WeWin
    }
    if x < y {
      return TheyWin
    }
  }
  if b1.length() > b2.length() {
    WeWin
  } else if b1.length() < b2.length() {
    TheyWin
  } else {
    Identical
  }
}
