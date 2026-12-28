// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 6724 §2.1 default policy table precedence (higher = preferred).
pub fn rfc6724_precedence(addr : @moonip.Addr) -> Int32 {
  if addr.is_loopback() {
    50
  } else if addr.is_v4() {
    35
  } else if addr.is_v4_mapped() {
    35
  } else if addr.is_ula() {
    3
  } else if addr.is_global() {
    40
  } else {
    30
  }
}

///|
/// Sort candidate addresses by RFC 6724 precedence descending, then interleave IPv6 and IPv4
/// per RFC 8305 §4 (`first_family_count = 1`).
pub fn sort_and_interleave(
  candidates : ArrayView[@moonip.Addr],
) -> Array[@moonip.Addr] {
  let v6 : Array[@moonip.Addr] = []
  let v4 : Array[@moonip.Addr] = []
  for a in candidates {
    if a.is_v6() && !a.is_v4_mapped() {
      v6.push(a)
    } else {
      v4.push(a)
    }
  }
  v6.sort_by(fn(a, b) { rfc6724_precedence(b) - rfc6724_precedence(a) })
  v4.sort_by(fn(a, b) { rfc6724_precedence(b) - rfc6724_precedence(a) })
  let out : Array[@moonip.Addr] = []
  let mut i6 = 0
  let mut i4 = 0
  while i6 < v6.length() || i4 < v4.length() {
    if i6 < v6.length() {
      out.push(v6[i6])
      i6 = i6 + 1
    }
    if i4 < v4.length() {
      out.push(v4[i4])
      i4 = i4 + 1
    }
  }
  out
}

///|
/// Action emitted by the Sans-I/O RFC 8305 Happy Eyeballs v2 state machine.
#derive(Eq, Debug)
pub(all) enum EyeballAction {
  Attempt(@moonip.Addr) // Start non-blocking TCP/QUIC connect to `addr`.
  Wait(Int64) // Sleep/arm timer for `ms` milliseconds.
  Connected(@moonip.Addr) // Race won; cancel all other in-flight attempts.
  Failed // All candidate addresses failed.
}

///|
/// Pure Sans-I/O RFC 8305 Happy Eyeballs v2 dual-stack connection race state machine.
pub struct HappyEyeballs {
  resolution_delay_ms : Int64 // RFC 8305 default: 50ms.
  attempt_delay_ms : Int64 // RFC 8305 default: 250ms.
  queue : Array[@moonip.Addr]
  in_flight : Array[@moonip.Addr]
  mut next_idx : Int32
  mut next_attempt_at_ms : Int64
  mut done : Bool
  mut aaaa_ready : Bool
  mut a_ready : Bool
  mut first_a_at_ms : Int64?
}

///|
/// Create a new `HappyEyeballs` race machine with RFC 8305 default timers (50ms / 250ms).
pub fn HappyEyeballs::new(
  resolution_delay_ms~ : Int64 = 50L,
  attempt_delay_ms~ : Int64 = 250L,
) -> HappyEyeballs {
  {
    resolution_delay_ms,
    attempt_delay_ms,
    queue: [],
    in_flight: [],
    next_idx: 0,
    next_attempt_at_ms: 0L,
    done: false,
    aaaa_ready: false,
    a_ready: false,
    first_a_at_ms: None,
  }
}

///|
/// Feed newly resolved candidate addresses into the race machine at virtual clock `now_ms`.
pub fn HappyEyeballs::feed_addresses(
  self : HappyEyeballs,
  addrs : ArrayView[@moonip.Addr],
  now_ms : Int64,
) -> Unit {
  if self.done {
    return
  }
  for a in addrs {
    if a.is_v6() && !a.is_v4_mapped() {
      self.aaaa_ready = true
    } else {
      if !self.a_ready {
        self.first_a_at_ms = Some(now_ms)
      }
      self.a_ready = true
    }
  }
  let merged : Array[@moonip.Addr] = []
  for i in self.next_idx..<self.queue.length() {
    merged.push(self.queue[i])
  }
  for a in addrs {
    if !self.in_flight.contains(a) && !merged.contains(a) {
      merged.push(a)
    }
  }
  let ordered = sort_and_interleave(merged[:])
  let kept : Array[@moonip.Addr] = []
  for i in 0..<self.next_idx {
    kept.push(self.queue[i])
  }
  for a in ordered {
    kept.push(a)
  }
  self.queue.clear()
  for a in kept {
    self.queue.push(a)
  }
}

///|
/// Advance the virtual clock to `now_ms` and return the next action(s) to execute.
pub fn HappyEyeballs::poll(
  self : HappyEyeballs,
  now_ms : Int64,
) -> Array[EyeballAction] {
  if self.done {
    return []
  }
  if self.next_idx >= self.queue.length() {
    if self.in_flight.length() == 0 {
      self.done = true
      return [Failed]
    }
    return []
  }
  // RFC 8305 §5: if only IPv4 arrived and no AAAA yet, wait `resolution_delay_ms`.
  if !self.aaaa_ready && self.a_ready && self.in_flight.length() == 0 {
    match self.first_a_at_ms {
      Some(t0) => {
        let ready_at = t0 + self.resolution_delay_ms
        if now_ms < ready_at {
          return [Wait(ready_at - now_ms)]
        }
      }
      None => ()
    }
  }
  if now_ms < self.next_attempt_at_ms {
    return [Wait(self.next_attempt_at_ms - now_ms)]
  }
  let addr = self.queue[self.next_idx]
  self.next_idx = self.next_idx + 1
  self.in_flight.push(addr)
  self.next_attempt_at_ms = now_ms + self.attempt_delay_ms
  let actions : Array[EyeballAction] = [Attempt(addr)]
  if self.next_idx < self.queue.length() {
    actions.push(Wait(self.attempt_delay_ms))
  }
  actions
}

///|
/// Report that a connection attempt to `addr` succeeded.
pub fn HappyEyeballs::on_connected(
  self : HappyEyeballs,
  addr : @moonip.Addr,
) -> EyeballAction {
  self.done = true
  self.in_flight.clear()
  Connected(addr)
}

///|
/// Report that a connection attempt to `addr` failed; triggers immediate fallback if queued.
pub fn HappyEyeballs::on_failed(
  self : HappyEyeballs,
  addr : @moonip.Addr,
  now_ms : Int64,
) -> Array[EyeballAction] {
  if self.done {
    return []
  }
  let kept : Array[@moonip.Addr] = []
  for a in self.in_flight {
    if a != addr {
      kept.push(a)
    }
  }
  self.in_flight.clear()
  for a in kept {
    self.in_flight.push(a)
  }
  // Failure removes the stagger timer so the next candidate starts immediately.
  self.next_attempt_at_ms = now_ms
  self.poll(now_ms)
}
