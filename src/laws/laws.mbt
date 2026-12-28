///|
/// Clamp an EDNS0 UDP payload size to `[512, 4096]` bytes.
pub fn clamp_edns_payload(
  size : Int32,
) -> Int32 where {
  proof_ensure: r => valid_edns_payload(r),
} {
  if size < 512 {
    512
  } else if size > 4096 {
    4096
  } else {
    size
  }
}

///|
/// Compute the remaining DNS wire bytes from `pos` to `len`.
pub fn remaining_dns_bytes(
  pos : Int32,
  len : Int32,
) -> Int32 where {
  proof_require: pos >= 0 && len >= 0 && pos <= len,
  proof_ensure: r => r >= 0 && pos + r == len,
} {
  len - pos
}

///|
/// Verify that a DNS label length lies in `[1, 63]` octets.
pub fn valid_dns_label_len(
  len : Int32,
) -> Bool where {
  proof_require: len >= 1 && len <= 63,
  proof_ensure: r => r,
} {
  len >= 1 && len <= 63
}

///|
/// Verify that an RFC 1035 backward compression pointer strictly decreases the offset.
pub fn compression_step_decreases(
  offset : Int32,
  target : Int32,
) -> Int32 where {
  proof_require: offset > 0 && target >= 0 && target < offset,
  proof_ensure: r => {
    r >= 1 && target + r == offset && valid_pointer_step(offset, target)
  },
} {
  offset - target
}

///|
/// Verify that RFC 9460 SvcParamKey ordering is strictly increasing (no duplicates or inversions).
pub fn strict_svc_param_order(
  prev : Int32,
  curr : Int32,
) -> Bool where {
  proof_require: prev >= -1 && curr >= 0 && curr <= 65535 && curr > prev,
  proof_ensure: r => r,
} {
  curr > prev && !(curr <= prev)
}

///|
/// Verify that the bounded compression hop counter remains strictly within `[1, max_hops]`.
pub fn next_pointer_hop(
  hops : Int32,
  max_hops : Int32,
) -> Int32 where {
  proof_require: hops >= 0 && max_hops >= 1 && hops < max_hops,
  proof_ensure: r => r >= 1 && r <= max_hops && r == hops + 1,
} {
  hops + 1
}

///|
/// Verify that the Happy Eyeballs v2 next attempt deadline strictly advances.
pub fn next_eyeball_deadline(
  now_ms : Int32,
  delay_ms : Int32,
) -> Int32 where {
  proof_require: now_ms >= 0 &&
  delay_ms > 0 &&
  now_ms <= 1000000 &&
  delay_ms <= 60000,
  proof_ensure: r => r > now_ms && r == now_ms + delay_ms,
} {
  now_ms + delay_ms
}
