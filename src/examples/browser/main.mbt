// JSON entry points the documentation pages call. Every function returns a
// JSON string built from real library values: the pages never encode, decode
// or guard a packet on their own.

///|
fn empty_bytes() -> Bytes {
  Buffer(capacity=0).to_bytes()
}

///|
fn error_json(error : @moondns.Refused) -> Json {
  let detail = "\{error}"
  match error {
    @moondns.Truncated(offset~, need~, avail~) =>
      Json({
        "kind": Json("Truncated"),
        "title": Json("The packet ended before a field was complete"),
        "detail": Json(detail),
        "fields": Json({
          "offset": Json(offset),
          "need": Json(need),
          "avail": Json(avail),
        }),
        "highlight": Json([Json(offset)]),
      })
    @moondns.CompressionLoop(offset~, target~) =>
      Json({
        "kind": Json("CompressionLoop"),
        "title": Json("A compression pointer returned to its own offset"),
        "detail": Json(detail),
        "fields": Json({ "offset": Json(offset), "target": Json(target) }),
        "highlight": Json([Json(offset), Json(target)]),
      })
    @moondns.ForwardPointer(offset~, target~) =>
      Json({
        "kind": Json("ForwardPointer"),
        "title": Json("A compression pointer pointed forward"),
        "detail": Json(detail),
        "fields": Json({ "offset": Json(offset), "target": Json(target) }),
        "highlight": Json([Json(offset), Json(target)]),
      })
    @moondns.LabelTooLong(length) =>
      Json({
        "kind": Json("LabelTooLong"),
        "title": Json("A single label exceeded 63 octets"),
        "detail": Json(detail),
        "fields": Json({ "length": Json(length) }),
        "highlight": Json(empty_list()),
      })
    @moondns.NameTooLong(length) =>
      Json({
        "kind": Json("NameTooLong"),
        "title": Json("A name exceeded 255 wire octets"),
        "detail": Json(detail),
        "fields": Json({ "length": Json(length) }),
        "highlight": Json(empty_list()),
      })
    @moondns.InvalidDomain(message) =>
      Json({
        "kind": Json("InvalidDomain"),
        "title": Json("The domain name is not valid"),
        "detail": Json(detail),
        "fields": Json({ "message": Json(message) }),
        "highlight": Json(empty_list()),
      })
    @moondns.InvalidRData(rtype~, reason~) =>
      Json({
        "kind": Json("InvalidRData"),
        "title": Json("The RDATA did not match its record type"),
        "detail": Json(detail),
        "fields": Json({ "rtype": Json(rtype), "reason": Json(reason) }),
        "highlight": Json(empty_list()),
      })
    @moondns.TrailingBytes(count) =>
      Json({
        "kind": Json("TrailingBytes"),
        "title": Json("Bytes followed the last section"),
        "detail": Json(detail),
        "fields": Json({ "count": Json(count) }),
        "highlight": Json(empty_list()),
      })
    @moondns.Exceeded(kind~, limit~, got~) =>
      Json({
        "kind": Json("Exceeded"),
        "title": Json("A configured limit stopped the decode"),
        "detail": Json(detail),
        "fields": Json({
          "what": Json(kind),
          "limit": Json(limit),
          "got": Json(got),
        }),
        "highlight": Json(empty_list()),
      })
  }
}

///|
fn layout_of(wire : BytesView) -> Json {
  let tokens : Array[Json] = []
  let pointers : Array[Json] = []
  header_tokens(wire, tokens)
  Json({ "tokens": Json(tokens), "pointers": Json(pointers) })
}

///|
fn refusal_json(error : @moondns.Refused, wire : BytesView) -> Json {
  Json({
    "ok": Json(false),
    "wire": Json(to_hex(wire)),
    "length": Json(wire.length()),
    "error": error_json(error),
    "layout": layout_of(wire),
  })
}

///|
fn bad_hex_json() -> Json {
  Json({
    "ok": Json(false),
    "wire": Json(""),
    "length": Json(0),
    "error": Json({
      "kind": Json("BadHex"),
      "title": Json("The wire input is not hexadecimal"),
      "detail": Json("Use pairs of hex digits, optionally separated by spaces."),
      "fields": Json(empty_map()),
      "highlight": Json(empty_list()),
    }),
    "layout": Json({
      "tokens": Json(empty_list()),
      "pointers": Json(empty_list()),
    }),
  })
}

///|
fn analyze_wire(wire : BytesView) -> Json {
  let decoded = @moondns.Message::decode(wire) catch {
    error => return refusal_json(error, wire)
  }
  let message = decoded
  let identity = message.encode(compress=false) catch { _ => empty_bytes() }
  let frame = @moondns.encode_tcp_frame(message) catch { _ => empty_bytes() }
  let questions : Array[Json] = []
  for question in message.questions {
    questions.push(question_json(question))
  }
  let answers : Array[Json] = []
  for record in message.answers {
    answers.push(record_json(record))
  }
  let authorities : Array[Json] = []
  for record in message.authorities {
    authorities.push(record_json(record))
  }
  let additionals : Array[Json] = []
  for record in message.additionals {
    additionals.push(record_json(record))
  }
  Json({
    "ok": Json(true),
    "wire": Json(to_hex(wire)),
    "length": Json(wire.length()),
    "uncompressedHex": Json(to_hex(identity[:])),
    "uncompressedLength": Json(identity.length()),
    "saved": Json(identity.length() - wire.length()),
    "tcpHex": Json(to_hex(frame[:])),
    "tcpLength": Json(frame.length()),
    "header": header_json(message.header, wire),
    "questions": Json(questions),
    "answers": Json(answers),
    "authorities": Json(authorities),
    "additionals": Json(additionals),
    "layout": annotate(wire),
  })
}

///|
fn qtype_of(text : String) -> @moondns.RecordType {
  match ascii_upper(text) {
    "AAAA" => @moondns.AAAA
    "CNAME" => @moondns.CNAME
    "NS" => @moondns.NS
    "PTR" => @moondns.PTR
    "MX" => @moondns.MX
    "TXT" => @moondns.TXT
    "SRV" => @moondns.SRV
    "SOA" => @moondns.SOA
    "OPT" => @moondns.OPT
    "HTTPS" => @moondns.HTTPS
    "ANY" => @moondns.ANY
    _ => @moondns.A
  }
}

///|
fn query_json(spec_text : String) -> Json {
  let spec = parse_spec(spec_text)
  let id = spec_int(spec, "id", 0x1337) & 0xffff
  let name_text = spec_str(spec, "name", "www.example.com")
  let qtype = qtype_of(spec_str(spec, "type", "A"))
  let rd = spec_bool(spec, "rd", true)
  let edns = spec_bool(spec, "edns", false)
  let udp_size = spec_int(spec, "udpSize", 1232) & 0xffff
  let compress = spec_bool(spec, "compress", true)
  let name = @moondns.Name::parse(name_text) catch {
    error => return refusal_json(error, b"")
  }
  let message = if edns {
    @moondns.Message::query(id~, name, qtype, rd~, edns_udp_size=udp_size)
  } else {
    @moondns.Message::query(id~, name, qtype, rd~)
  }
  let wire = message.encode(compress~) catch {
    error => return refusal_json(error, b"")
  }
  analyze_wire(wire[:])
}

///|
fn zone_of(name_text : String) -> String {
  let labels : Array[String] = []
  let parsed = @moondns.Name::parse(name_text) catch {
    _ => return "example.com"
  }
  for label in parsed.labels() {
    labels.push(label)
  }
  let count = labels.length()
  if count >= 2 {
    labels[count - 2] + "." + labels[count - 1]
  } else if count == 1 {
    labels[0]
  } else {
    "example.com"
  }
}

///|
fn name_or_root(text : String) -> @moondns.Name {
  @moondns.Name::parse(text) catch {
    _ => @moondns.Name::root()
  }
}

///|
fn make_record(
  name : @moondns.Name,
  rtype : @moondns.RecordType,
  ttl : Int32,
  rdata : @moondns.RData,
) -> @moondns.ResourceRecord {
  {
    name,
    rtype,
    rclass: @moondns.IN,
    cache_flush: false,
    ttl: ttl.reinterpret_as_uint(),
    rdata,
  }
}

///|
fn opt_record(udp_size : Int32, dnssec_ok : Bool) -> @moondns.ResourceRecord {
  let options : Array[@moondns.EdnsOption] = [
    { code: 10, data: b"\x01\x02\x03\x04\x05\x06\x07\x08", },
  ]
  {
    name: @moondns.Name::root(),
    rtype: @moondns.OPT,
    rclass: @moondns.Unknown(udp_size & 0xffff),
    cache_flush: false,
    ttl: 0U,
    rdata: @moondns.OPT(
      udp_payload_size=udp_size & 0xffff,
      extended_rcode=0,
      version=0,
      dnssec_ok~,
      options~,
    ),
  }
}

///|
fn https_rdata() -> Bytes {
  let buf = Buffer(capacity=32)
  // SvcPriority = 1, TargetName = root.
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x01')
  buf.write_byte(b'\x00')
  // alpn="h3": key 1, length 3, ALPN value length 2 + "h3".
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x01')
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x03')
  buf.write_byte(b'\x02')
  buf.write_byte(b'\x68')
  buf.write_byte(b'\x33')
  // ipv4hint=192.0.2.1: key 4, length 4.
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x04')
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x04')
  buf.write_byte(b'\xc0')
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x02')
  buf.write_byte(b'\x01')
  buf.to_bytes()
}

///|
fn response_json(spec_text : String) -> Json {
  let spec = parse_spec(spec_text)
  let scenario = spec_str(spec, "kind", "A")
  let id = spec_int(spec, "id", 0xabcd) & 0xffff
  let name_text = spec_str(spec, "name", "www.example.com")
  let edns = spec_bool(spec, "edns", true)
  let udp_size = spec_int(spec, "udpSize", 1232) & 0xffff
  let compress = spec_bool(spec, "compress", true)
  let qname = @moondns.Name::parse(name_text) catch {
    error => return refusal_json(error, b"")
  }
  let zone = zone_of(name_text)
  let zone_name = name_or_root(zone)
  let edge_name = name_or_root("edge." + zone)
  let ns_name = name_or_root("ns1." + zone)
  let service_name = name_or_root("svc1." + zone)
  let (qtype, answers, authorities, additionals) : (
    @moondns.RecordType,
    Array[@moondns.ResourceRecord],
    Array[@moondns.ResourceRecord],
    Array[@moondns.ResourceRecord],
  ) = match scenario {
    "AAAA" => {
      let answers : Array[@moondns.ResourceRecord] = [
        make_record(
          qname,
          @moondns.AAAA,
          60,
          @moondns.AAAA(
            @moonip.Addr::v6(0x2606_2800_0220_0001UL, 0x0248_1893_25c8_1946UL),
          ),
        ),
        make_record(
          qname,
          @moondns.AAAA,
          60,
          @moondns.AAAA(
            @moonip.Addr::v6(0x2001_0db8_0000_0000UL, 0x0000_0000_0000_0001UL),
          ),
        ),
      ]
      let authorities : Array[@moondns.ResourceRecord] = [
        make_record(zone_name, @moondns.NS, 3600, @moondns.NS(ns_name)),
      ]
      let additionals : Array[@moondns.ResourceRecord] = [
        make_record(
          ns_name,
          @moondns.A,
          3600,
          @moondns.A(@moonip.Addr::v4(198, 51, 100, 53)),
        ),
      ]
      (@moondns.AAAA, answers, authorities, additionals)
    }
    "SRV" => {
      let answers : Array[@moondns.ResourceRecord] = [
        make_record(
          qname,
          @moondns.SRV,
          120,
          @moondns.SRV(priority=10, weight=5, port=8443, target=service_name),
        ),
      ]
      let additionals : Array[@moondns.ResourceRecord] = [
        make_record(
          service_name,
          @moondns.A,
          60,
          @moondns.A(@moonip.Addr::v4(192, 0, 2, 44)),
        ),
        make_record(
          service_name,
          @moondns.AAAA,
          60,
          @moondns.AAAA(
            @moonip.Addr::v6(0x2001_0db8_0000_0000UL, 0x0000_0000_0000_0044UL),
          ),
        ),
      ]
      let authorities : Array[@moondns.ResourceRecord] = []
      (@moondns.SRV, answers, authorities, additionals)
    }
    "HTTPS" => {
      let answers : Array[@moondns.ResourceRecord] = [
        make_record(
          qname,
          @moondns.HTTPS,
          300,
          @moondns.Unknown(rtype=65, data=https_rdata()),
        ),
      ]
      let authorities : Array[@moondns.ResourceRecord] = [
        make_record(zone_name, @moondns.NS, 3600, @moondns.NS(ns_name)),
      ]
      let additionals : Array[@moondns.ResourceRecord] = [
        make_record(
          ns_name,
          @moondns.A,
          3600,
          @moondns.A(@moonip.Addr::v4(198, 51, 100, 53)),
        ),
      ]
      (@moondns.HTTPS, answers, authorities, additionals)
    }
    _ => {
      let answers : Array[@moondns.ResourceRecord] = [
        make_record(qname, @moondns.CNAME, 300, @moondns.CNAME(edge_name)),
        make_record(
          edge_name,
          @moondns.A,
          60,
          @moondns.A(@moonip.Addr::v4(203, 0, 113, 10)),
        ),
        make_record(
          edge_name,
          @moondns.A,
          60,
          @moondns.A(@moonip.Addr::v4(203, 0, 113, 11)),
        ),
      ]
      let authorities : Array[@moondns.ResourceRecord] = [
        make_record(zone_name, @moondns.NS, 3600, @moondns.NS(ns_name)),
      ]
      let additionals : Array[@moondns.ResourceRecord] = [
        make_record(
          ns_name,
          @moondns.A,
          3600,
          @moondns.A(@moonip.Addr::v4(198, 51, 100, 53)),
        ),
      ]
      (@moondns.A, answers, authorities, additionals)
    }
  }
  if edns {
    additionals.push(opt_record(udp_size, true))
  }
  let header : @moondns.Header = {
    ..@moondns.Header::query(id~, rd=true),
    qr: true,
    aa: true,
    ra: true,
    rcode: @moondns.NoError,
    qdcount: 1,
    ancount: answers.length(),
    nscount: authorities.length(),
    arcount: additionals.length(),
  }
  let message : @moondns.Message = {
    header,
    questions: [@moondns.Question::new(qname, qtype)],
    answers,
    authorities,
    additionals,
  }
  let wire = message.encode(compress~) catch {
    error => return refusal_json(error, b"")
  }
  analyze_wire(wire[:])
}

///|
fn attack_bytes(kind : String) -> Bytes {
  match kind {
    "forward" =>
      b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x18\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00"
    "cycle" =>
      b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0e\xc0\x0c\x00\x01\x00\x01"
    "truncated" => b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07exam"
    "badlabel" =>
      b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x40\x00\x00\x01\x00\x01"
    "trailing" =>
      b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x99"
    "badrdlength" =>
      b"\x12\x34\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x03\x01\x02\x03"
    _ =>
      b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
  }
}

///|
#export_name("analyze")
pub fn analyze(hex : String) -> String {
  match parse_hex(hex) {
    Some(bytes) => analyze_wire(bytes[:]).stringify()
    None => bad_hex_json().stringify()
  }
}

///|
#export_name("query")
pub fn query(spec_text : String) -> String {
  query_json(spec_text).stringify()
}

///|
#export_name("response")
pub fn response(spec_text : String) -> String {
  response_json(spec_text).stringify()
}

///|
#export_name("attack")
pub fn attack(kind : String) -> String {
  let bytes = attack_bytes(kind)
  analyze_wire(bytes[:]).stringify()
}
