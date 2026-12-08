// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn main {
  try {
    let name = @moondns.Name::parse("moonbit.example")
    let msg = @moondns.Message::query(
      id=0x2026,
      name,
      @moondns.AAAA,
      edns_udp_size=1232,
    )
    let wire = msg.encode()
    let framed = @moondns.encode_tcp_frame(msg)
    let decoded = @moondns.Message::decode(wire[:])
    println(
      "dns id=\{decoded.header.id} q=\{decoded.questions[0].name} wire=\{wire.length()} frame=\{framed.length()}",
    )
  } catch {
    err => println("error: \{err}")
  }
}
