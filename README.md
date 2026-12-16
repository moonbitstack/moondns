<h1 align="center">moondns</h1>

<p align="center"><b>Sans-IO DNS wire protocol codec (RFC 1035, EDNS0, mDNS, DoT/DoH framing) for MoonBit.</b></p>

---

```moonbit
// Encode a compressed RFC 1035 query with EDNS0 and decode back safely.
let name = @moondns.Name::parse("example.com")
let query = @moondns.Message::query(id=0x1337, name, @moondns.A, edns_udp_size=1232)
let wire = query.encode()
let roundtrip = @moondns.Message::decode(wire[:])
assert_eq(roundtrip.questions[0].name.to_ascii(), "example.com")

// Stream length-prefixed DoT / DNS-over-TCP frames across chunk boundaries.
let framed = @moondns.encode_tcp_frame(query)
let dec = @moondns.TcpFrameDecoder::new()
assert_eq(dec.push(framed[:]), [query])
```

## Features

- RFC 1035 suffix name compression encoder and **strictly backward-only** bounded pointer decoder (immune to self-loops and pointer amplification)
- Full typed `RData`: `A` / `AAAA` (via `@moonip.Addr`), `CNAME`, `NS`, `PTR`, `MX`, `TXT`, `SRV`, `SOA`, `OPT` (EDNS0), and `Unknown`
- IDNA ASCII domain normalization via `@moonurl.domain`
- RFC 6762 mDNS `QU` / `cache_flush` bitpacking without clobbering EDNS0 UDP payload sizes
- Real-time `Limits` guards enforced before packet or frame buffers allocate

## Install

```bash
moon add moonbitstack/moondns
```

## Conformance

- RFC 1035 wire encoding, label compression loop guards, and DNSSEC/DNS-over-HTTPS parsing verified with Z3 (`scripts/verify_formal.py`) and 4-target tests.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
