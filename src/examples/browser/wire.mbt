// Turns library values into the JSON the pages draw, and annotates every wire
// byte with the field it carries. The annotation walker only labels spans; the
// values themselves always come from the library's own decoded message.

///|
fn token(
  tokens : Array[Json],
  start : Int32,
  end : Int32,
  kind : String,
  field : String,
  label : String,
  group : String,
) -> Unit {
  if end > start {
    tokens.push(
      Json({
        "start": Json(start),
        "end": Json(end),
        "kind": Json(kind),
        "field": Json(field),
        "label": Json(label),
        "group": Json(group),
      }),
    )
  }
}

///|
fn bit_name(bit : Int32) -> (String, String) {
  match bit {
    15 => ("QR", "qr")
    14 => ("Opcode 3", "opcode")
    13 => ("Opcode 2", "opcode")
    12 => ("Opcode 1", "opcode")
    11 => ("Opcode 0", "opcode")
    10 => ("AA", "aa")
    9 => ("TC", "tc")
    8 => ("RD", "rd")
    7 => ("RA", "ra")
    6 => ("Z", "z")
    5 => ("AD", "ad")
    4 => ("CD", "cd")
    3 => ("RCODE 3", "rcode")
    2 => ("RCODE 2", "rcode")
    1 => ("RCODE 1", "rcode")
    0 => ("RCODE 0", "rcode")
    _ => ("bit", "other")
  }
}

///|
fn header_json(header : @moondns.Header, wire : BytesView) -> Json {
  let flags = if wire.length() >= 4 {
    ((wire[2].to_int() & 0xff) << 8) | (wire[3].to_int() & 0xff)
  } else {
    0
  }
  let bits : Array[Json] = []
  let mut bit = 15
  while bit >= 0 {
    let (name, role) = bit_name(bit)
    let byte = if bit >= 8 { 2 } else { 3 }
    let mask = 1 << (bit - bit / 8 * 8)
    let value = ((flags >> bit) & 1) == 1
    bits.push(
      Json({
        "bit": Json(bit),
        "byte": Json(byte),
        "mask": Json(mask),
        "name": Json(name),
        "role": Json(role),
        "value": Json(value),
      }),
    )
    bit = bit - 1
  }
  Json({
    "id": Json(header.id),
    "qr": Json(header.qr),
    "opcode": Json(opcode_name(header.opcode)),
    "aa": Json(header.aa),
    "tc": Json(header.tc),
    "rd": Json(header.rd),
    "ra": Json(header.ra),
    "z": Json(header.z),
    "ad": Json(header.ad),
    "cd": Json(header.cd),
    "rcode": Json(rcode_name(header.rcode)),
    "qdcount": Json(header.qdcount),
    "ancount": Json(header.ancount),
    "nscount": Json(header.nscount),
    "arcount": Json(header.arcount),
    "flagsWord": Json(flags),
    "flagBits": Json(bits),
  })
}

///|
fn question_json(question : @moondns.Question) -> Json {
  Json({
    "name": Json(question.name.to_ascii()),
    "type": Json(type_name(question.qtype)),
    "typeCode": Json(question.qtype.to_u16()),
    "class": Json(class_name(question.qclass)),
    "classCode": Json(question.qclass.to_u16()),
    "unicast": Json(question.unicast_response),
  })
}

///|
fn rdata_json(rdata : @moondns.RData) -> Json {
  match rdata {
    @moondns.A(addr) =>
      Json({
        "kind": Json("A"),
        "text": Json(addr.to_string()),
        "hex": Json(to_hex(addr.encode()[:])),
      })
    @moondns.AAAA(addr) =>
      Json({
        "kind": Json("AAAA"),
        "text": Json(addr.to_string()),
        "hex": Json(to_hex(addr.encode()[:])),
      })
    @moondns.CNAME(name) =>
      Json({ "kind": Json("CNAME"), "text": Json(name.to_ascii()) })
    @moondns.NS(name) =>
      Json({ "kind": Json("NS"), "text": Json(name.to_ascii()) })
    @moondns.PTR(name) =>
      Json({ "kind": Json("PTR"), "text": Json(name.to_ascii()) })
    @moondns.CAA(flags~, tag~, value~) =>
      Json({
        "kind": Json("CAA"),
        "text": Json("\{flags} \{tag}"),
        "flags": Json(flags),
        "tag": Json(tag),
        "hex": Json(to_hex(value[:])),
      })
    @moondns.SVCB(priority~, target~, params~) =>
      Json({
        "kind": Json("SVCB"),
        "text": Json(
          "\{priority} \{target.to_ascii()} (\{params.length()} params)",
        ),
        "priority": Json(priority),
        "target": Json(target.to_ascii()),
      })
    @moondns.HTTPS(priority~, target~, params~) =>
      Json({
        "kind": Json("HTTPS"),
        "text": Json(
          "\{priority} \{target.to_ascii()} (\{params.length()} params)",
        ),
        "priority": Json(priority),
        "target": Json(target.to_ascii()),
      })
    @moondns.MX(preference~, exchange~) =>
      Json({
        "kind": Json("MX"),
        "text": Json("\{preference} \{exchange.to_ascii()}"),
        "preference": Json(preference),
        "exchange": Json(exchange.to_ascii()),
      })
    @moondns.TXT(chunks) => {
      let parts : Array[Json] = []
      let joined = StringBuilder()
      let mut first = true
      for chunk in chunks {
        if !first {
          joined.write_string(" / ")
        }
        joined.write_string("\"" + escape_bytes(chunk[:]) + "\"")
        parts.push(Json(to_hex(chunk[:])))
        first = false
      }
      Json({
        "kind": Json("TXT"),
        "text": Json(joined.to_string()),
        "chunks": Json(parts),
      })
    }
    @moondns.SRV(priority~, weight~, port~, target~) =>
      Json({
        "kind": Json("SRV"),
        "text": Json("\{priority} \{weight} \{port} \{target.to_ascii()}"),
        "priority": Json(priority),
        "weight": Json(weight),
        "port": Json(port),
        "target": Json(target.to_ascii()),
      })
    @moondns.SOA(mname~, rname~, serial~, refresh~, retry~, expire~, minimum~) =>
      Json({
        "kind": Json("SOA"),
        "text": Json(
          "\{mname.to_ascii()} \{rname.to_ascii()} serial=\{serial} refresh=\{refresh} retry=\{retry} expire=\{expire} min=\{minimum}",
        ),
        "mname": Json(mname.to_ascii()),
        "rname": Json(rname.to_ascii()),
      })
    @moondns.OPT(
      udp_payload_size~,
      extended_rcode~,
      version~,
      dnssec_ok~,
      options~,
    ) => {
      let opts : Array[Json] = []
      for option in options {
        opts.push(
          Json({
            "code": Json(option.code),
            "hex": Json(to_hex(option.data[:])),
          }),
        )
      }
      Json({
        "kind": Json("OPT"),
        "text": Json(
          "UDP=\{udp_payload_size} ext=\{extended_rcode} ver=\{version} DO=\{dnssec_ok}",
        ),
        "udpPayloadSize": Json(udp_payload_size),
        "extendedRcode": Json(extended_rcode),
        "version": Json(version),
        "dnssecOk": Json(dnssec_ok),
        "options": Json(opts),
      })
    }
    @moondns.NAPTR(order~, preference~, replacement~, ..) =>
      Json({
        "kind": Json("NAPTR"),
        "text": Json("\{order} \{preference} \{replacement.to_ascii()}"),
      })
    @moondns.TLSA(cert_usage~, selector~, matching_type~, cert_data~) =>
      Json({
        "kind": Json("TLSA"),
        "text": Json("\{cert_usage} \{selector} \{matching_type}"),
        "hex": Json(to_hex(cert_data[:])),
      })
    @moondns.SSHFP(algorithm~, fp_type~, fingerprint~) =>
      Json({
        "kind": Json("SSHFP"),
        "text": Json("\{algorithm} \{fp_type}"),
        "hex": Json(to_hex(fingerprint[:])),
      })
    @moondns.URI(priority~, weight~, target~) =>
      Json({
        "kind": Json("URI"),
        "text": Json("\{priority} \{weight} \{label_text(target[:])}"),
      })
    @moondns.Unknown(rtype~, data~) =>
      Json({
        "kind": Json("Unknown"),
        "rtype": Json(rtype),
        "text": Json("\{data.length()} bytes"),
        "hex": Json(to_hex(data[:])),
      })
  }
}

///|
fn record_json(record : @moondns.ResourceRecord) -> Json {
  Json({
    "name": Json(record.name.to_ascii()),
    "type": Json(type_name(record.rtype)),
    "typeCode": Json(record.rtype.to_u16()),
    "class": Json(class_name(record.rclass)),
    "classCode": Json(record.rclass.to_u16()),
    "cacheFlush": Json(record.cache_flush),
    "ttl": Json(record.ttl.reinterpret_as_int()),
    "rdata": rdata_json(record.rdata),
  })
}

///|
fn label_text(bytes : BytesView) -> String {
  @utf8.decode(bytes) catch {
    _ => to_hex(bytes)
  }
}

///|
fn walk_name(
  wire : BytesView,
  start : Int32,
  tokens : Array[Json],
  pointers : Array[Json],
  group : String,
) -> Int32 {
  let len = wire.length()
  if start < 0 || start >= len {
    return start
  }
  let mut pos = start
  let mut next_after = start
  let mut jumped = false
  while pos < len {
    let b = wire[pos].to_int() & 0xff
    let tag = b & 0xc0
    if tag == 0xc0 {
      if pos + 1 >= len {
        token(
          tokens, pos, len, "name-bad", "Pointer", "dangling pointer", group,
        )
        return if jumped { next_after } else { len }
      }
      let target = ((b & 0x3f) << 8) | (wire[pos + 1].to_int() & 0xff)
      token(
        tokens,
        pos,
        pos + 2,
        "pointer",
        "Compression pointer",
        "pointer -> 0x" + hex4(target),
        group,
      )
      let chain : Array[Json] = [Json(pos), Json(target)]
      let mut at = target
      let mut hops = 0
      while hops < 32 && at + 1 < len && (wire[at].to_int() & 0xc0) == 0xc0 {
        let next = ((wire[at].to_int() & 0x3f) << 8) |
          (wire[at + 1].to_int() & 0xff)
        if next >= at || next == pos {
          break
        }
        chain.push(Json(next))
        at = next
        hops = hops + 1
      }
      pointers.push(
        Json({
          "at": Json(pos),
          "target": Json(target),
          "chain": Json(chain),
          "group": Json(group),
        }),
      )
      if !jumped {
        next_after = pos + 2
        jumped = true
      }
      return next_after
    }
    if tag != 0 {
      token(
        tokens,
        pos,
        pos + 1,
        "name-bad",
        "Reserved label tag",
        "reserved bits 0x" + hex4(b),
        group,
      )
      return if jumped { next_after } else { pos + 1 }
    }
    let label_len = b & 0x3f
    if label_len == 0 {
      token(
        tokens,
        pos,
        pos + 1,
        "name-root",
        "Name terminator",
        "root (0x00)",
        group,
      )
      return if jumped { next_after } else { pos + 1 }
    }
    if pos + 1 + label_len > len {
      token(
        tokens, pos, len, "name-len", "Label length", "truncated label", group,
      )
      return if jumped { next_after } else { len }
    }
    let text = label_text(wire[pos + 1:pos + 1 + label_len])
    token(
      tokens,
      pos,
      pos + 1,
      "name-len",
      "Label length",
      "len \{label_len}",
      group,
    )
    token(
      tokens,
      pos + 1,
      pos + 1 + label_len,
      "name-label",
      "Label",
      "\"" + text + "\"",
      group,
    )
    pos = pos + 1 + label_len
  }
  if jumped {
    next_after
  } else {
    pos
  }
}

///|
fn rdata_caption(rtype : @moondns.RecordType) -> String {
  match rtype {
    @moondns.A => "IPv4 address"
    @moondns.AAAA => "IPv6 address"
    @moondns.CNAME => "CNAME target"
    @moondns.NS => "NS name server"
    @moondns.PTR => "PTR target"
    @moondns.MX => "MX preference + exchange"
    @moondns.TXT => "TXT character-strings"
    @moondns.SRV => "SRV priority, weight, port, target"
    @moondns.NAPTR => "NAPTR rewrite rule"
    @moondns.SOA => "SOA mname, rname, timers"
    @moondns.OPT => "EDNS0 OPT payload"
    @moondns.DS => "DNSSEC delegation signer"
    @moondns.SSHFP => "SSHFP host fingerprint"
    @moondns.RRSIG => "DNSSEC signature"
    @moondns.NSEC => "DNSSEC next secure"
    @moondns.DNSKEY => "DNSSEC public key"
    @moondns.NSEC3 => "DNSSEC NSEC3 hash"
    @moondns.NSEC3PARAM => "DNSSEC NSEC3 params"
    @moondns.TLSA => "DANE TLSA certificate"
    @moondns.SVCB => "SVCB service binding"
    @moondns.HTTPS => "HTTPS / SVCB payload"
    @moondns.TSIG => "TSIG transaction signature"
    @moondns.ANY => "ANY payload"
    @moondns.URI => "URI target"
    @moondns.CAA => "CAA issuer policy"
    @moondns.Unknown(_) => "opaque RDATA"
  }
}

///|
fn walk_records(
  wire : BytesView,
  start : Int32,
  count : Int32,
  prefix : String,
  tokens : Array[Json],
  pointers : Array[Json],
) -> Int32 {
  let len = wire.length()
  let mut pos = start
  let mut index = 0
  while index < count && pos < len {
    let group = prefix + index.to_string()
    pos = walk_name(wire, pos, tokens, pointers, group)
    if pos + 10 > len {
      token(
        tokens, pos, len, "truncated", "Resource record", "truncated record", group,
      )
      return len
    }
    let rtype_raw = ((wire[pos].to_int() & 0xff) << 8) |
      (wire[pos + 1].to_int() & 0xff)
    let rclass_raw = ((wire[pos + 2].to_int() & 0xff) << 8) |
      (wire[pos + 3].to_int() & 0xff)
    let rtype = @moondns.RecordType::from_u16(rtype_raw)
    let ttl = (
        ((wire[pos + 4].to_int() & 0xff) << 24) |
        ((wire[pos + 5].to_int() & 0xff) << 16) |
        ((wire[pos + 6].to_int() & 0xff) << 8) |
        (wire[pos + 7].to_int() & 0xff)
      ) &
      0xffffffff
    let rdlen = ((wire[pos + 8].to_int() & 0xff) << 8) |
      (wire[pos + 9].to_int() & 0xff)
    token(tokens, pos, pos + 2, "rr-type", "TYPE", type_name(rtype), group)
    let class_label = if rtype == @moondns.OPT {
      "UDP payload \{rclass_raw}"
    } else if (rclass_raw & 0x8000) != 0 {
      "CLASS\{rclass_raw & 0x7fff} + cache-flush"
    } else {
      class_name(@moondns.RecordClass::from_u16(rclass_raw))
    }
    token(tokens, pos + 2, pos + 4, "rr-class", "CLASS", class_label, group)
    token(tokens, pos + 4, pos + 8, "rr-ttl", "TTL", "\{ttl} s", group)
    token(
      tokens,
      pos + 8,
      pos + 10,
      "rr-rdlength",
      "RDLENGTH",
      "\{rdlen} bytes",
      group,
    )
    pos = pos + 10
    let rdata_end = if pos + rdlen <= len { pos + rdlen } else { len }
    if pos < rdata_end {
      token(
        tokens,
        pos,
        rdata_end,
        "rr-rdata",
        "RDATA",
        rdata_caption(rtype),
        group,
      )
      match rtype {
        @moondns.CNAME | @moondns.NS | @moondns.PTR => {
          let _ = walk_name(wire, pos, tokens, pointers, group)
        }
        @moondns.MX =>
          if pos + 2 < rdata_end {
            let _ = walk_name(wire, pos + 2, tokens, pointers, group)
          }
        @moondns.SRV =>
          if pos + 6 < rdata_end {
            let _ = walk_name(wire, pos + 6, tokens, pointers, group)
          }
        @moondns.SOA => {
          let after = walk_name(wire, pos, tokens, pointers, group)
          if after < rdata_end {
            let _ = walk_name(wire, after, tokens, pointers, group)
          }
        }
        _ => ()
      }
    } else if rdlen > 0 {
      token(tokens, pos, len, "truncated", "RDATA", "truncated RDATA", group)
    }
    pos = rdata_end
    index = index + 1
  }
  pos
}

///|
fn header_tokens(wire : BytesView, tokens : Array[Json]) -> Unit {
  let len = wire.length()
  if len >= 12 {
    token(tokens, 0, 2, "header-id", "Transaction ID", "ID", "header")
    token(tokens, 2, 4, "header-flags", "Flags", "flags", "header")
    token(tokens, 4, 6, "header-count", "QDCOUNT", "questions", "header")
    token(tokens, 6, 8, "header-count", "ANCOUNT", "answers", "header")
    token(tokens, 8, 10, "header-count", "NSCOUNT", "authority", "header")
    token(tokens, 10, 12, "header-count", "ARCOUNT", "additional", "header")
  } else {
    token(tokens, 0, len, "truncated", "Header", "short header", "header")
  }
}

///|
fn annotate(wire : BytesView) -> Json {
  let tokens : Array[Json] = []
  let pointers : Array[Json] = []
  let len = wire.length()
  header_tokens(wire, tokens)
  if len >= 12 {
    let qdcount = ((wire[4].to_int() & 0xff) << 8) | (wire[5].to_int() & 0xff)
    let ancount = ((wire[6].to_int() & 0xff) << 8) | (wire[7].to_int() & 0xff)
    let nscount = ((wire[8].to_int() & 0xff) << 8) | (wire[9].to_int() & 0xff)
    let arcount = ((wire[10].to_int() & 0xff) << 8) | (wire[11].to_int() & 0xff)
    let mut pos = 12
    let mut qi = 0
    while qi < qdcount && pos < len {
      let group = "q" + qi.to_string()
      pos = walk_name(wire, pos, tokens, pointers, group)
      if pos + 4 <= len {
        let qtype = @moondns.RecordType::from_u16(
          ((wire[pos].to_int() & 0xff) << 8) | (wire[pos + 1].to_int() & 0xff),
        )
        let qclass_raw = ((wire[pos + 2].to_int() & 0xff) << 8) |
          (wire[pos + 3].to_int() & 0xff)
        token(
          tokens,
          pos,
          pos + 2,
          "question-type",
          "QTYPE",
          type_name(qtype),
          group,
        )
        token(
          tokens,
          pos + 2,
          pos + 4,
          "question-class",
          "QCLASS",
          if (qclass_raw & 0x8000) != 0 {
            "CLASS\{qclass_raw & 0x7fff} + QU"
          } else {
            class_name(@moondns.RecordClass::from_u16(qclass_raw))
          },
          group,
        )
        pos = pos + 4
      } else {
        token(
          tokens, pos, len, "truncated", "Question", "truncated question", group,
        )
        pos = len
      }
      qi = qi + 1
    }
    pos = walk_records(wire, pos, ancount, "a", tokens, pointers)
    pos = walk_records(wire, pos, nscount, "ns", tokens, pointers)
    pos = walk_records(wire, pos, arcount, "ar", tokens, pointers)
    if pos < len {
      token(
        tokens,
        pos,
        len,
        "trailing",
        "Trailing bytes",
        "\{len - pos} trailing byte(s)",
        "trailing",
      )
    }
  }
  Json({ "tokens": Json(tokens), "pointers": Json(pointers) })
}
