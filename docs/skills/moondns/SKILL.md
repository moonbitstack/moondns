---
name: moondns
description: "Encode and decode Sans-IO DNS messages (RFC 1035 name compression, EDNS0 OPT, mDNS QU/cache-flush, A/AAAA/MX/TXT/SRV/SOA, and 2-byte DoT/TCP framing) in MoonBit with moonbitstack/moondns."
---

# moondns

```bash
moon add moonbitstack/moondns
```

Sans-IO DNS wire protocol codec built over `moonvar`, `moonip`, and `moonurl`.

## Query roundtrip and DoT framing

```moonbit
test "dns roundtrip" {
  let msg = @moondns.Message::query(id=42, @moondns.Name::parse("dns.example"), @moondns.AAAA)
  let wire = msg.encode()
  assert_eq(@moondns.Message::decode(wire[:]), msg)
  let dec = @moondns.TcpFrameDecoder::new()
  assert_eq(dec.push(@moondns.encode_tcp_frame(msg)[:]), [msg])
}
```

## Pointer-loop defense

```moonbit
test "reject loop" {
  let bad = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
  let mut blocked = false
  try {
    let _ = @moondns.Message::decode(bad[:])
  } catch {
    @moondns.CompressionLoop(_) | @moondns.ForwardPointer(_) => blocked = true
    _ => ()
  }
  assert_true(blocked)
}
```
