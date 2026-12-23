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
