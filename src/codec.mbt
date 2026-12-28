// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Build a standard query message with optional EDNS0 OPT pseudo-record.
pub fn Message::query(
  id~ : Int32,
  name : Name,
  qtype : RecordType,
  rd~ : Bool = true,
  edns_udp_size? : Int32,
) -> Message {
  let additionals : Array[ResourceRecord] = []
  match edns_udp_size {
    Some(sz) =>
      additionals.push({
        name: Name::root(),
        rtype: OPT,
        rclass: Unknown(sz & 0xffff),
        cache_flush: false,
        ttl: 0U,
        rdata: OPT(
          udp_payload_size=sz & 0xffff,
          extended_rcode=0,
          version=0,
          dnssec_ok=false,
          options=[],
        ),
      })
    None => ()
  }
  {
    header: {
      ..Header::query(id~, rd~),
      qdcount: 1,
      arcount: additionals.length(),
    },
    questions: [Question::new(name, qtype)],
    answers: [],
    authorities: [],
    additionals,
  }
}

///|
fn encode_flags(h : Header) -> Int32 {
  let mut w = 0
  if h.qr {
    w = w | 0x8000
  }
  w = w | ((h.opcode.to_int() & 0x0f) << 11)
  if h.aa {
    w = w | 0x0400
  }
  if h.tc {
    w = w | 0x0200
  }
  if h.rd {
    w = w | 0x0100
  }
  if h.ra {
    w = w | 0x0080
  }
  if h.z {
    w = w | 0x0040
  }
  if h.ad {
    w = w | 0x0020
  }
  if h.cd {
    w = w | 0x0010
  }
  w = w | (h.rcode.to_int() & 0x0f)
  w
}

///|
fn encode_header(
  buf : Buffer,
  h : Header,
  qd : Int32,
  an : Int32,
  ns : Int32,
  ar : Int32,
) -> Unit {
  @fixed.write_u16(buf, h.id & 0xffff)
  @fixed.write_u16(buf, encode_flags(h))
  @fixed.write_u16(buf, qd)
  @fixed.write_u16(buf, an)
  @fixed.write_u16(buf, ns)
  @fixed.write_u16(buf, ar)
}

///|
fn encode_rr(
  buf : Buffer,
  rr : ResourceRecord,
  comp : NameCompressor?,
) -> Unit raise Refused {
  rr.name.encode(buf, comp)
  @fixed.write_u16(buf, rr.rtype.to_u16())
  match rr.rdata {
    OPT(udp_payload_size~, extended_rcode~, version~, dnssec_ok~, options~) => {
      // RFC 6891 stores UDP payload size in CLASS and extended flags in TTL.
      @fixed.write_u16(buf, udp_payload_size & 0xffff)
      let ttl_bits = ((extended_rcode & 0xff) << 24) |
        ((version & 0xff) << 16) |
        (if dnssec_ok { 0x8000 } else { 0 })
      @fixed.write_u32(buf, ttl_bits.reinterpret_as_uint())
      let sub = Buffer(capacity=16)
      for opt in options {
        @fixed.write_u16(sub, opt.code & 0xffff)
        @fixed.write_u16(sub, opt.data.length() & 0xffff)
        sub.write_bytesview(opt.data[:])
      }
      let payload = sub.to_bytes()
      @fixed.write_u16(buf, payload.length())
      buf.write_bytesview(payload[:])
      return
    }
    _ => {
      let cls = rr.rclass.to_u16() | (if rr.cache_flush { 0x8000 } else { 0 })
      @fixed.write_u16(buf, cls)
      @fixed.write_u32(buf, rr.ttl)
    }
  }
  let sub = Buffer(capacity=32)
  let base_off = buf.length() + 2
  encode_rdata(sub, rr.rdata, comp, base_off)
  let rdata_bytes = sub.to_bytes()
  if rdata_bytes.length() > 0xffff {
    raise Exceeded(kind="rdlength", limit=0xffff, got=rdata_bytes.length())
  }
  @fixed.write_u16(buf, rdata_bytes.length())
  buf.write_bytesview(rdata_bytes[:])
}

///|
/// Serialize a DNS `Message` into wire octets, optionally compressing domain suffixes.
pub fn Message::encode(
  self : Message,
  compress~ : Bool = true,
) -> Bytes raise Refused {
  let buf = Buffer(capacity=128)
  let comp : NameCompressor? = if compress {
    Some(NameCompressor::new())
  } else {
    None
  }
  encode_header(
    buf,
    self.header,
    self.questions.length(),
    self.answers.length(),
    self.authorities.length(),
    self.additionals.length(),
  )
  for q in self.questions {
    q.name.encode(buf, comp)
    @fixed.write_u16(buf, q.qtype.to_u16())
    let qc = q.qclass.to_u16() | (if q.unicast_response { 0x8000 } else { 0 })
    @fixed.write_u16(buf, qc)
  }
  for rr in self.answers {
    encode_rr(buf, rr, comp)
  }
  for rr in self.authorities {
    encode_rr(buf, rr, comp)
  }
  for rr in self.additionals {
    encode_rr(buf, rr, comp)
  }
  buf.to_bytes()
}

///|
fn read_cur_u8(cur : @slice.Cursor) -> Int32 raise Refused {
  cur.read_u8() catch {
    @slice.OutOfBounds(offset~, need~, avail~) =>
      raise Truncated(offset~, need~, avail~)
    err => raise InvalidRData(rtype=0, reason="\{err}")
  }
}

///|
fn read_cur_u16(cur : @slice.Cursor) -> Int32 raise Refused {
  cur.read_u16(order=Big) catch {
    @slice.OutOfBounds(offset~, need~, avail~) =>
      raise Truncated(offset~, need~, avail~)
    @slice.NegativeLength(n) => raise Truncated(offset=n, need=2, avail=0)
    err => raise InvalidRData(rtype=0, reason="\{err}")
  }
}

///|
fn read_cur_u32(cur : @slice.Cursor) -> UInt32 raise Refused {
  cur.read_u32(order=Big) catch {
    @slice.OutOfBounds(offset~, need~, avail~) =>
      raise Truncated(offset~, need~, avail~)
    err => raise InvalidRData(rtype=0, reason="\{err}")
  }
}

///|
fn read_cur_i32(cur : @slice.Cursor) -> Int32 raise Refused {
  cur.read_i32(order=Big) catch {
    @slice.OutOfBounds(offset~, need~, avail~) =>
      raise Truncated(offset~, need~, avail~)
    err => raise InvalidRData(rtype=0, reason="\{err}")
  }
}

///|
fn read_cur_bytes(cur : @slice.Cursor, n : Int32) -> BytesView raise Refused {
  cur.read_bytes(n) catch {
    @slice.OutOfBounds(offset~, need~, avail~) =>
      raise Truncated(offset~, need~, avail~)
    err => raise InvalidRData(rtype=0, reason="\{err}")
  }
}

///|
fn decode_rr(
  data : BytesView,
  cur : @slice.Cursor,
  limits : Limits,
) -> ResourceRecord raise Refused {
  let (name, after_name) = decode_name(data, cur.pos(), limits)
  cur.seek(after_name) catch {
    _ => ()
  }
  let rtype = RecordType::from_u16(read_cur_u16(cur))
  let raw_rclass = read_cur_u16(cur)
  let ttl = read_cur_u32(cur)
  let rdlength = read_cur_u16(cur)
  let rdata = decode_rdata(data, cur, rtype, raw_rclass, ttl, rdlength, limits)
  let cache_flush = if rtype == OPT {
    false
  } else {
    (raw_rclass & 0x8000) != 0
  }
  let rclass = if rtype == OPT {
    RecordClass::Unknown(raw_rclass & 0xffff)
  } else {
    RecordClass::from_u16(raw_rclass)
  }
  let norm_ttl = if rtype == OPT { 0U } else { ttl }
  { name, rtype, rclass, cache_flush, ttl: norm_ttl, rdata, }
}

///|
/// Decode a complete DNS wire packet enforcing RFC 1035 bounds, backward-only name
/// compression pointers, and real-time `Limits` caps before allocating section arrays.
pub fn Message::decode(
  data : BytesView,
  limits~ : Limits = Limits::default(),
) -> Message raise Refused {
  let cur = @slice.Cursor::of(data)
  let id = read_cur_u16(cur)
  let flags = read_cur_u16(cur)
  let qdcount = read_cur_u16(cur)
  let ancount = read_cur_u16(cur)
  let nscount = read_cur_u16(cur)
  let arcount = read_cur_u16(cur)
  if qdcount > limits.max_questions {
    raise Exceeded(kind="questions", limit=limits.max_questions, got=qdcount)
  }
  let total_rr = ancount + nscount + arcount
  if total_rr > limits.max_records {
    raise Exceeded(kind="records", limit=limits.max_records, got=total_rr)
  }
  let header : Header = {
    id,
    qr: (flags & 0x8000) != 0,
    opcode: Opcode::from_int((flags >> 11) & 0x0f),
    aa: (flags & 0x0400) != 0,
    tc: (flags & 0x0200) != 0,
    rd: (flags & 0x0100) != 0,
    ra: (flags & 0x0080) != 0,
    z: (flags & 0x0040) != 0,
    ad: (flags & 0x0020) != 0,
    cd: (flags & 0x0010) != 0,
    rcode: RCode::from_int(flags & 0x0f),
    qdcount,
    ancount,
    nscount,
    arcount,
  }
  let questions : Array[Question] = []
  for _ in 0..<qdcount {
    let (name, nxt) = decode_name(data, cur.pos(), limits)
    cur.seek(nxt) catch {
      _ => ()
    }
    let qtype = RecordType::from_u16(read_cur_u16(cur))
    let raw_qc = read_cur_u16(cur)
    questions.push({
      name,
      qtype,
      qclass: RecordClass::from_u16(raw_qc),
      unicast_response: (raw_qc & 0x8000) != 0,
    })
  }
  let answers : Array[ResourceRecord] = []
  for _ in 0..<ancount {
    answers.push(decode_rr(data, cur, limits))
  }
  let authorities : Array[ResourceRecord] = []
  for _ in 0..<nscount {
    authorities.push(decode_rr(data, cur, limits))
  }
  let additionals : Array[ResourceRecord] = []
  for _ in 0..<arcount {
    additionals.push(decode_rr(data, cur, limits))
  }
  if cur.remaining() > 0 {
    raise TrailingBytes(cur.remaining())
  }
  { header, questions, answers, authorities, additionals, }
}
