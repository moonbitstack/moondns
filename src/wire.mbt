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
  match rr.rdata {
    A(addr) => {
      if !addr.is_v4() {
        raise InvalidRData(rtype=1, reason="A record requires IPv4 address")
      }
      sub.write_bytesview(addr.encode()[:])
    }
    AAAA(addr) => {
      if !addr.is_v6() {
        raise InvalidRData(rtype=28, reason="AAAA record requires IPv6 address")
      }
      sub.write_bytesview(addr.encode()[:])
    }
    CNAME(n) | NS(n) | PTR(n) => n.encode(sub, comp, base_offset=base_off)
    MX(preference~, exchange~) => {
      @fixed.write_u16(sub, preference & 0xffff)
      exchange.encode(sub, comp, base_offset=base_off)
    }
    TXT(chunks) =>
      for c in chunks {
        if c.length() > 255 {
          raise InvalidRData(
            rtype=16,
            reason="TXT string chunk exceeds 255 bytes",
          )
        }
        sub.write_byte(c.length().to_byte())
        sub.write_bytesview(c[:])
      }
    SRV(priority~, weight~, port~, target~) => {
      @fixed.write_u16(sub, priority & 0xffff)
      @fixed.write_u16(sub, weight & 0xffff)
      @fixed.write_u16(sub, port & 0xffff)
      target.encode(sub, None, base_offset=base_off)
    }
    SOA(mname~, rname~, serial~, refresh~, retry~, expire~, minimum~) => {
      mname.encode(sub, comp, base_offset=base_off)
      rname.encode(sub, comp, base_offset=base_off)
      @fixed.write_u32(sub, serial)
      @fixed.write_u32(sub, refresh.reinterpret_as_uint())
      @fixed.write_u32(sub, retry.reinterpret_as_uint())
      @fixed.write_u32(sub, expire.reinterpret_as_uint())
      @fixed.write_u32(sub, minimum)
    }
    CAA(flags~, tag~, value~) => {
      if tag.length() == 0 || tag.length() > 255 {
        raise InvalidRData(rtype=257, reason="CAA tag length must be 1..255")
      }
      sub.write_byte((flags & 0xff).to_byte())
      sub.write_byte(tag.length().to_byte())
      for ch in tag {
        let cp = ch.to_int()
        let ok = (cp >= 'a' && cp <= 'z') ||
          (cp >= 'A' && cp <= 'Z') ||
          (cp >= '0' && cp <= '9')
        if !ok {
          raise InvalidRData(
            rtype=257,
            reason="CAA tag must be ASCII alphanumeric",
          )
        }
        sub.write_byte(cp.to_byte())
      }
      sub.write_bytesview(value[:])
    }
    SVCB(priority~, target~, params~) | HTTPS(priority~, target~, params~) => {
      let rt = match rr.rdata {
        HTTPS(..) => 65
        _ => 64
      }
      @fixed.write_u16(sub, priority & 0xffff)
      target.encode(sub, None, base_offset=base_off)
      let mut prev_key = -1
      for p in params {
        let k = p.key & 0xffff
        if k <= prev_key {
          raise InvalidRData(
            rtype=rt,
            reason="SVCB/HTTPS SvcParamKey must be strictly increasing",
          )
        }
        prev_key = k
        if p.value.length() > 0xffff {
          raise Exceeded(kind="svcparam", limit=0xffff, got=p.value.length())
        }
        @fixed.write_u16(sub, k)
        @fixed.write_u16(sub, p.value.length())
        sub.write_bytesview(p.value[:])
      }
    }
    Unknown(data~, ..) => sub.write_bytesview(data[:])
    OPT(_) => ()
  }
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
fn decode_rdata(
  data : BytesView,
  cur : @slice.Cursor,
  rtype : RecordType,
  raw_rclass : Int32,
  raw_ttl : UInt32,
  rdlength : Int32,
  limits : Limits,
) -> RData raise Refused {
  let rdata_start = cur.pos()
  let rdata_end = rdata_start + rdlength
  if rdata_end > data.length() {
    raise Truncated(
      offset=rdata_start,
      need=rdlength,
      avail=data.length() - rdata_start,
    )
  }
  let res = match rtype {
    A => {
      if rdlength != 4 {
        raise InvalidRData(rtype=1, reason="A RDLENGTH must be 4")
      }
      let raw = read_cur_bytes(cur, 4)
      let addr = @moonip.Addr::decode(raw) catch {
        err => raise InvalidRData(rtype=1, reason="\{err}")
      }
      RData::A(addr)
    }
    AAAA => {
      if rdlength != 16 {
        raise InvalidRData(rtype=28, reason="AAAA RDLENGTH must be 16")
      }
      let raw = read_cur_bytes(cur, 16)
      let addr = @moonip.Addr::decode(raw) catch {
        err => raise InvalidRData(rtype=28, reason="\{err}")
      }
      RData::AAAA(addr)
    }
    CNAME | NS | PTR => {
      let (nm, nxt) = decode_name(data, cur.pos(), limits)
      cur.seek(nxt) catch {
        _ => ()
      }
      match rtype {
        CNAME => RData::CNAME(nm)
        NS => RData::NS(nm)
        _ => RData::PTR(nm)
      }
    }
    MX => {
      if rdlength < 3 {
        raise InvalidRData(rtype=15, reason="MX RDLENGTH too short")
      }
      let pref = read_cur_u16(cur)
      let (exch, nxt) = decode_name(data, cur.pos(), limits)
      cur.seek(nxt) catch {
        _ => ()
      }
      RData::MX(preference=pref, exchange=exch)
    }
    TXT => {
      let chunks : Array[Bytes] = []
      while cur.pos() < rdata_end {
        let slen = cur.read_u8() catch {
          _ => raise Truncated(offset=cur.pos(), need=1, avail=0)
        }
        if cur.pos() + slen > rdata_end {
          raise InvalidRData(rtype=16, reason="TXT string exceeds RDLENGTH")
        }
        chunks.push(read_cur_bytes(cur, slen).to_owned())
      }
      RData::TXT(chunks)
    }
    SRV => {
      if rdlength < 7 {
        raise InvalidRData(rtype=33, reason="SRV RDLENGTH too short")
      }
      let prio = read_cur_u16(cur)
      let weight = read_cur_u16(cur)
      let port = read_cur_u16(cur)
      let (target, nxt) = decode_name(data, cur.pos(), limits)
      cur.seek(nxt) catch {
        _ => ()
      }
      RData::SRV(priority=prio, weight~, port~, target~)
    }
    SOA => {
      let (mname, nxt1) = decode_name(data, cur.pos(), limits)
      let (rname, nxt2) = decode_name(data, nxt1, limits)
      cur.seek(nxt2) catch {
        _ => ()
      }
      let serial = read_cur_u32(cur)
      let refresh = read_cur_i32(cur)
      let retry = read_cur_i32(cur)
      let expire = read_cur_i32(cur)
      let minimum = read_cur_u32(cur)
      RData::SOA(mname~, rname~, serial~, refresh~, retry~, expire~, minimum~)
    }
    OPT => {
      let ttl_i = raw_ttl.reinterpret_as_int()
      let extended_rcode = (ttl_i >> 24) & 0xff
      let version = (ttl_i >> 16) & 0xff
      let dnssec_ok = (ttl_i & 0x8000) != 0
      let opts : Array[EdnsOption] = []
      while cur.pos() < rdata_end {
        if cur.pos() + 4 > rdata_end {
          raise InvalidRData(rtype=41, reason="truncated EDNS0 option header")
        }
        let code = read_cur_u16(cur)
        let olen = read_cur_u16(cur)
        if cur.pos() + olen > rdata_end {
          raise InvalidRData(
            rtype=41,
            reason="EDNS0 option length exceeds RDLENGTH",
          )
        }
        let odata = read_cur_bytes(cur, olen).to_owned()
        opts.push({ code, data: odata, })
      }
      RData::OPT(
        udp_payload_size=raw_rclass & 0xffff,
        extended_rcode~,
        version~,
        dnssec_ok~,
        options=opts,
      )
    }
    CAA => {
      if rdlength < 2 {
        raise InvalidRData(rtype=257, reason="CAA RDLENGTH too short")
      }
      let flags = cur.read_u8() catch {
        _ => raise Truncated(offset=cur.pos(), need=1, avail=0)
      }
      let tlen = cur.read_u8() catch {
        _ => raise Truncated(offset=cur.pos(), need=1, avail=0)
      }
      if tlen == 0 || cur.pos() + tlen > rdata_end {
        raise InvalidRData(rtype=257, reason="CAA tag length invalid")
      }
      let tag_bytes = read_cur_bytes(cur, tlen)
      let tag_sb = StringBuilder()
      for b in tag_bytes {
        let c = b.to_int()
        let ok = (c >= 'a' && c <= 'z') ||
          (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9')
        if !ok {
          raise InvalidRData(
            rtype=257,
            reason="CAA tag must be ASCII alphanumeric",
          )
        }
        tag_sb.write_char(c.unsafe_to_char())
      }
      let val = read_cur_bytes(cur, rdata_end - cur.pos()).to_owned()
      RData::CAA(flags~, tag=tag_sb.to_string(), value=val)
    }
    SVCB | HTTPS => {
      let rt = rtype.to_u16()
      if rdlength < 3 {
        raise InvalidRData(rtype=rt, reason="SVCB/HTTPS RDLENGTH too short")
      }
      let priority = read_cur_u16(cur)
      let (target, nxt) = decode_name(data, cur.pos(), limits)
      if nxt > rdata_end {
        raise InvalidRData(
          rtype=rt,
          reason="SVCB/HTTPS target name exceeds RDLENGTH",
        )
      }
      cur.seek(nxt) catch {
        _ => ()
      }
      let params : Array[SvcParam] = []
      let mut prev_key = -1
      while cur.pos() < rdata_end {
        if cur.pos() + 4 > rdata_end {
          raise InvalidRData(rtype=rt, reason="truncated SvcParam header")
        }
        let key = read_cur_u16(cur)
        if key <= prev_key {
          raise InvalidRData(
            rtype=rt,
            reason="SVCB/HTTPS SvcParamKey must be strictly increasing",
          )
        }
        prev_key = key
        let plen = read_cur_u16(cur)
        if cur.pos() + plen > rdata_end {
          raise InvalidRData(rtype=rt, reason="SvcParam value exceeds RDLENGTH")
        }
        let value = read_cur_bytes(cur, plen).to_owned()
        params.push({ key, value, })
      }
      match rtype {
        HTTPS => RData::HTTPS(priority~, target~, params~)
        _ => RData::SVCB(priority~, target~, params~)
      }
    }
    _ => {
      let raw = read_cur_bytes(cur, rdlength).to_owned()
      RData::Unknown(rtype=rtype.to_u16(), data=raw)
    }
  }
  if cur.pos() != rdata_end {
    raise InvalidRData(
      rtype=rtype.to_u16(),
      reason="RDATA decoded \{cur.pos() - rdata_start} bytes instead of RDLENGTH=\{rdlength}",
    )
  }
  res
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

///|
/// Encode `msg` with a 2-byte big-endian RFC 1035 §4.2.2 / DoT length prefix.
pub fn encode_tcp_frame(
  msg : Message,
  compress~ : Bool = true,
) -> Bytes raise Refused {
  let body = msg.encode(compress~)
  if body.length() > 65535 {
    raise Exceeded(kind="frame_bytes", limit=65535, got=body.length())
  }
  let out = Buffer(capacity=2 + body.length())
  @fixed.write_u16(out, body.length())
  out.write_bytesview(body[:])
  out.to_bytes()
}

///|
/// Incremental push decoder for 2-byte length-prefixed DNS-over-TCP / DoT streams.
struct TcpFrameDecoder {
  limits : Limits
  mut pending_len : Int32?
  mut len_hi : Int32?
  mut body_buf : Buffer
}

///|
/// Construct a streaming TCP/DoT frame decoder constrained by `limits`.
pub fn TcpFrameDecoder::new(
  limits~ : Limits = Limits::default(),
) -> TcpFrameDecoder {
  { limits, pending_len: None, len_hi: None, body_buf: Buffer(capacity=512), }
}

///|
/// Feed arbitrary bytes and decode every complete DNS message frame in real time,
/// rejecting oversized 2-byte length prefixes before allocating body storage.
pub fn TcpFrameDecoder::push(
  self : TcpFrameDecoder,
  chunk : BytesView,
) -> Array[Message] raise Refused {
  let out : Array[Message] = []
  let len = chunk.length()
  let mut idx = 0
  while idx < len {
    match self.pending_len {
      None => {
        let b = chunk[idx].to_int()
        idx = idx + 1
        match self.len_hi {
          None => self.len_hi = Some(b)
          Some(hi) => {
            let flen = (hi << 8) | b
            self.len_hi = None
            if flen > self.limits.max_frame_bytes {
              raise Exceeded(
                kind="frame_bytes",
                limit=self.limits.max_frame_bytes,
                got=flen,
              )
            }
            if flen == 0 {
              raise InvalidRData(rtype=0, reason="zero-length TCP DNS frame")
            }
            self.pending_len = Some(flen)
            self.body_buf = Buffer(capacity=flen)
          }
        }
      }
      Some(target) => {
        let need = target - self.body_buf.length()
        let avail = len - idx
        let take = if avail < need { avail } else { need }
        self.body_buf.write_bytesview(chunk[idx:idx + take])
        idx = idx + take
        if self.body_buf.length() == target {
          let frame_bytes = self.body_buf.to_bytes()
          self.pending_len = None
          self.body_buf = Buffer(capacity=512)
          out.push(Message::decode(frame_bytes[:], limits=self.limits))
        }
      }
    }
  }
  out
}

///|
fn b64url_char(v : Int32) -> Char {
  if v < 26 {
    (65 + v).unsafe_to_char()
  } else if v < 52 {
    (97 + v - 26).unsafe_to_char()
  } else if v < 62 {
    (48 + v - 52).unsafe_to_char()
  } else if v == 62 {
    '-'
  } else {
    '_'
  }
}

///|
fn b64url_val(c : Int32) -> Int32 {
  if c >= 'A' && c <= 'Z' {
    c - 'A'
  } else if c >= 'a' && c <= 'z' {
    c - 'a' + 26
  } else if c >= '0' && c <= '9' {
    c - '0' + 52
  } else if c == '-' {
    62
  } else if c == '_' {
    63
  } else {
    -1
  }
}

///|
/// Encode a DNS message for RFC 8484 §6 DNS-over-HTTPS GET `dns=` query parameter
/// (unpadded URL-safe Base64, RFC 4648 §5).
pub fn encode_doh_query(
  msg : Message,
  compress~ : Bool = true,
) -> String raise Refused {
  let raw = msg.encode(compress~)
  let out = StringBuilder(capacity=(raw.length() * 4 + 2) / 3)
  let n = raw.length()
  let mut i = 0
  while i + 3 <= n {
    let b0 = raw[i].to_int()
    let b1 = raw[i + 1].to_int()
    let b2 = raw[i + 2].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char(((b0 & 3) << 4) | (b1 >> 4)))
    out.write_char(b64url_char(((b1 & 15) << 2) | (b2 >> 6)))
    out.write_char(b64url_char(b2 & 63))
    i = i + 3
  }
  let rem = n - i
  if rem == 1 {
    let b0 = raw[i].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char((b0 & 3) << 4))
  } else if rem == 2 {
    let b0 = raw[i].to_int()
    let b1 = raw[i + 1].to_int()
    out.write_char(b64url_char(b0 >> 2))
    out.write_char(b64url_char(((b0 & 3) << 4) | (b1 >> 4)))
    out.write_char(b64url_char((b1 & 15) << 2))
  }
  out.to_string()
}

///|
/// Decode an RFC 8484 §6 DNS-over-HTTPS GET `dns=` query parameter (unpadded
/// URL-safe Base64) back into a validated DNS `Message`.
pub fn decode_doh_query(
  param : StringView,
  limits~ : Limits = Limits::default(),
) -> Message raise Refused {
  let len = param.length()
  if len == 0 || len % 4 == 1 {
    raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url length")
  }
  let raw_len = len / 4 * 3 +
    (if len % 4 == 2 { 1 } else if len % 4 == 3 { 2 } else { 0 })
  if raw_len > limits.max_frame_bytes {
    raise Exceeded(
      kind="frame_bytes",
      limit=limits.max_frame_bytes,
      got=raw_len,
    )
  }
  let out = FixedArray::make(raw_len, b'\x00')
  let mut i = 0
  let mut o = 0
  while i + 4 <= len {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    let v2 = b64url_val(param[i + 2].to_int())
    let v3 = b64url_val(param[i + 3].to_int())
    if v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url character")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
    out[o + 1] = (((v1 & 15) << 4) | (v2 >> 2)).to_byte()
    out[o + 2] = (((v2 & 3) << 6) | v3).to_byte()
    i = i + 4
    o = o + 3
  }
  let rem = len - i
  if rem == 2 {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    if v0 < 0 || v1 < 0 || (v1 & 15) != 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url tail")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
  } else if rem == 3 {
    let v0 = b64url_val(param[i].to_int())
    let v1 = b64url_val(param[i + 1].to_int())
    let v2 = b64url_val(param[i + 2].to_int())
    if v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 3) != 0 {
      raise InvalidRData(rtype=0, reason="invalid RFC 8484 base64url tail")
    }
    out[o] = ((v0 << 2) | (v1 >> 4)).to_byte()
    out[o + 1] = (((v1 & 15) << 4) | (v2 >> 2)).to_byte()
  }
  Message::decode(Bytes::from_array(out[:])[:], limits~)
}
