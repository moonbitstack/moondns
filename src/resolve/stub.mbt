// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Outcome produced by `QueryMachine::on_response`.
#derive(Eq, Debug)
pub(all) enum QueryStep {
  RetryTcp(@moondns.Message) // UDP response had TC=1; resend over TCP/DoT.
  FollowCname(next~ : @moondns.Name, query~ : @moondns.Message) // Chase CNAME target.
  Answered(
    records~ : Array[@moondns.ResourceRecord],
    glue~ : Array[@moondns.ResourceRecord],
  ) // Validated answers + in-bailiwick glue.
  Negative(rcode~ : @moondns.RCode, ttl~ : UInt32) // RFC 2308 NXDOMAIN / NODATA negative cache TTL.
  Rejected(String) // TxID mismatch, wrong question, CNAME loop, or depth exceeded.
}

///|
/// Check whether `owner` is strictly inside or equal to `zone` (Bailiwick check).
pub fn in_bailiwick(owner : @moondns.Name, zone : @moondns.Name) -> Bool {
  let z_labels = zone.labels()
  if z_labels.length() == 0 {
    return true
  }
  let o_labels = owner.labels()
  if o_labels.length() < z_labels.length() {
    return false
  }
  let offset = o_labels.length() - z_labels.length()
  for i in 0..<z_labels.length() {
    if o_labels[offset + i].to_lower() != z_labels[i].to_lower() {
      return false
    }
  }
  true
}

///|
/// Filter additional glue records (`A`/`AAAA`) to keep only those strictly in `zone` bailiwick.
pub fn filter_bailiwick_glue(
  additionals : ArrayView[@moondns.ResourceRecord],
  zone : @moondns.Name,
) -> Array[@moondns.ResourceRecord] {
  let out : Array[@moondns.ResourceRecord] = []
  for rr in additionals {
    match rr.rtype {
      @moondns.A | @moondns.AAAA =>
        if in_bailiwick(rr.name, zone) {
          out.push(rr)
        }
      _ => out.push(rr)
    }
  }
  out
}

///|
/// Extract RFC 2308 negative cache TTL from the authority section's SOA record.
pub fn negative_cache_ttl(
  authorities : ArrayView[@moondns.ResourceRecord],
) -> UInt32 {
  for rr in authorities {
    match rr.rdata {
      @moondns.SOA(minimum~, ..) =>
        return if rr.ttl < minimum { rr.ttl } else { minimum }
      _ => ()
    }
  }
  0U
}

///|
/// Pure Sans-I/O stub query state machine enforcing TxID check, TCP truncation upgrade,
/// bounded CNAME chasing with loop detection, Bailiwick glue filtering, and RFC 2308 negative TTL.
pub struct QueryMachine {
  mut txid : Int32
  mut current : @moondns.Name
  qtype : @moondns.RecordType
  zone : @moondns.Name
  max_cnames : Int32
  visited : Array[String]
}

///|
/// Create a new `QueryMachine` for `(name, qtype)` scoped to `zone` bailiwick.
pub fn QueryMachine::new(
  txid~ : Int32,
  name : @moondns.Name,
  qtype : @moondns.RecordType,
  zone? : @moondns.Name,
  max_cnames~ : Int32 = 8,
) -> (QueryMachine, @moondns.Message) {
  let b_zone = match zone {
    Some(z) => z
    None => name
  }
  let qm : QueryMachine = {
    txid: txid & 0xffff,
    current: name,
    qtype,
    zone: b_zone,
    max_cnames,
    visited: [name.to_ascii().to_lower()],
  }
  let msg = @moondns.Message::query(id=qm.txid, name, qtype)
  (qm, msg)
}

///|
/// Process an incoming DNS response message with an explicit `next_txid` for follow-up queries.
pub fn QueryMachine::on_response(
  self : QueryMachine,
  resp : @moondns.Message,
  next_txid~ : Int32 = 0,
) -> QueryStep {
  if !resp.header.qr {
    return Rejected("expected response (QR=1)")
  }
  if resp.header.id != self.txid {
    return Rejected("transaction ID mismatch")
  }
  if resp.questions.length() != 1 ||
    resp.questions[0].qtype != self.qtype ||
    resp.questions[0].name.to_ascii().to_lower() !=
    self.current.to_ascii().to_lower() {
    return Rejected("question section mismatch")
  }
  if resp.header.tc {
    return RetryTcp(
      @moondns.Message::query(id=self.txid, self.current, self.qtype),
    )
  }
  if resp.header.rcode == @moondns.NXDomain {
    return Negative(
      rcode=@moondns.NXDomain,
      ttl=negative_cache_ttl(resp.authorities[:]),
    )
  }
  if resp.header.rcode != @moondns.NoError {
    return Rejected("server returned rcode=\{resp.header.rcode.to_int()}")
  }
  let matching : Array[@moondns.ResourceRecord] = []
  let mut cname_target : @moondns.Name? = None
  for rr in resp.answers {
    if rr.name.to_ascii().to_lower() == self.current.to_ascii().to_lower() {
      if rr.rtype == self.qtype {
        matching.push(rr)
      } else if rr.rtype == @moondns.CNAME {
        match rr.rdata {
          @moondns.CNAME(t) => cname_target = Some(t)
          _ => ()
        }
      }
    }
  }
  if matching.length() > 0 {
    let glue = filter_bailiwick_glue(resp.additionals[:], self.zone)
    return Answered(records=matching, glue~)
  }
  match cname_target {
    Some(target) => {
      if self.qtype == @moondns.CNAME {
        let glue = filter_bailiwick_glue(resp.additionals[:], self.zone)
        return Answered(records=resp.answers.copy(), glue~)
      }
      let key = target.to_ascii().to_lower()
      if self.visited.contains(key) {
        return Rejected("CNAME loop detected at \{key}")
      }
      if self.visited.length() > self.max_cnames {
        return Rejected("CNAME chain exceeded max_cnames=\{self.max_cnames}")
      }
      self.visited.push(key)
      self.current = target
      self.txid = next_txid & 0xffff
      FollowCname(
        next=target,
        query=@moondns.Message::query(id=self.txid, target, self.qtype),
      )
    }
    None =>
      Negative(
        rcode=@moondns.NoError,
        ttl=negative_cache_ttl(resp.authorities[:]),
      )
  }
}
