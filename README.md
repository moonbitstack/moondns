<p align="center">
  <img src="docs/assets/logo.svg" alt="moondns logo" width="80" height="80">
</p>

<h1 align="center">moondns</h1>

<p align="center"><b>Sans-IO DNS wire protocol codec for MoonBit.</b><br>
RFC 1035 messages, backward-only name compression, EDNS0, mDNS flags, typed resource records, and DoT/TCP stream framing.</p>

<p align="center">
  <a href="https://moonbitstack.github.io/moondns/"><b>Home</b></a> &nbsp;&middot;&nbsp;
  <a href="https://moonbitstack.github.io/moondns/guide.html"><b>Guide</b></a> &nbsp;&middot;&nbsp;
  <a href="https://moonbitstack.github.io/moondns/api.html"><b>API</b></a> &nbsp;&middot;&nbsp;
  <a href="https://mooncakes.io/docs/moonbitstack/moondns"><b>Mooncakes</b></a>
</p>

---

```moonbit
// Encode a compressed RFC 1035 query with EDNS0 and decode it back.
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

- RFC 1035 message header, question, answer, authority and additional sections
- Suffix name compression on encode and **strictly backward-only** bounded pointer decoding on decode: self-loops raise `CompressionLoop`, forward pointers raise `ForwardPointer`, and long chains raise `Exceeded`
- Typed `RData`: `A` / `AAAA` (via `@moonip.Addr`), `CNAME`, `NS`, `PTR`, `MX`, `TXT`, `SRV`, `SOA`, `OPT` (EDNS0) and `Unknown` for every other record type
- EDNS0 OPT records with a full 16-bit UDP payload size, extended response code, version, DNSSEC OK flag and TLV options
- RFC 6762 mDNS `QU` and `cache_flush` bit packing that never collides with EDNS0 or the class number
- IDNA domain normalization through `@moonurl.domain`
- Real-time `Limits` guards checked before section arrays or frame buffers allocate
- Streaming 2-byte length-prefixed framing for DNS over TCP and TLS with `encode_tcp_frame` and `TcpFrameDecoder`

## Record types

| Type | Code | `RData` variant |
|:--|--:|:--|
| A | 1 | `A(@moonip.Addr)` |
| NS | 2 | `NS(Name)` |
| CNAME | 5 | `CNAME(Name)` |
| SOA | 6 | `SOA(mname~, rname~, serial~, refresh~, retry~, expire~, minimum~)` |
| PTR | 12 | `PTR(Name)` |
| MX | 15 | `MX(preference~, exchange~)` |
| TXT | 16 | `TXT(Array[Bytes])` |
| AAAA | 28 | `AAAA(@moonip.Addr)` |
| SRV | 33 | `SRV(priority~, weight~, port~, target~)` |
| OPT | 41 | `OPT(udp_payload_size~, extended_rcode~, version~, dnssec_ok~, options~)` |
| HTTPS | 65 | query type supported; RDATA is preserved in `Unknown(rtype=65, data)` |

## Limits

`Limits::default()` allows 128 questions, 1024 records in total, 255 wire octets per name, 16 compression pointer hops per name, and 65535 bytes per framed message. Pass a modified record to `Message::decode` or `TcpFrameDecoder::new` to tighten any bound.

## Install

```bash
moon add moonbitstack/moondns
```

## Conformance

CI verifies all targets on `ubuntu-26.04`, `macos-26`, and `windows-2025`, and runs a parallel `conformance` job covering `scripts/verify_formal.py`, `moon test` conformance suite.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
