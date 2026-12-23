///|
test "moondns formal laws" {
  assert_eq(@laws.clamp_edns_payload(128), 512)
  assert_eq(@laws.clamp_edns_payload(8192), 4096)
  assert_eq(@laws.clamp_edns_payload(1232), 1232)
  assert_eq(@laws.remaining_dns_bytes(12, 512), 500)
  assert_true(@laws.valid_dns_label_len(16))
}
