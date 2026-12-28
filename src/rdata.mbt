// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn write_char_string(
  buf : Buffer,
  s : Bytes,
  rtype : Int32,
) -> Unit raise Refused {
  if s.length() > 255 {
    raise InvalidRData(rtype~, reason="character-string exceeds 255 bytes")
  }
  buf.write_byte(s.length().to_byte())
  buf.write_bytesview(s[:])
}

///|
fn read_char_string(
  cur : @slice.Cursor,
  rdata_end : Int32,
  rtype : Int32,
) -> Bytes raise Refused {
  if cur.pos() >= rdata_end {
    raise InvalidRData(rtype~, reason="missing character-string length")
  }
  let slen = read_cur_u8(cur)
  if cur.pos() + slen > rdata_end {
    raise InvalidRData(rtype~, reason="character-string exceeds RDLENGTH")
  }
  read_cur_bytes(cur, slen).to_owned()
}

///|
fn encode_rdata(
  sub : Buffer,
  rdata : RData,
  comp : NameCompressor?,
  base_off : Int32,
) -> Unit raise Refused {
  match rdata {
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
        write_char_string(sub, c, 16)
      }
    SRV(priority~, weight~, port~, target~) => {
      @fixed.write_u16(sub, priority & 0xffff)
      @fixed.write_u16(sub, weight & 0xffff)
      @fixed.write_u16(sub, port & 0xffff)
      target.encode(sub, None, base_offset=base_off)
    }
    NAPTR(order~, preference~, flags~, services~, regexp~, replacement~) => {
      @fixed.write_u16(sub, order & 0xffff)
      @fixed.write_u16(sub, preference & 0xffff)
      write_char_string(sub, flags, 35)
      write_char_string(sub, services, 35)
      write_char_string(sub, regexp, 35)
      replacement.encode(sub, None, base_offset=base_off)
    }
    TLSA(cert_usage~, selector~, matching_type~, cert_data~) => {
      sub.write_byte((cert_usage & 0xff).to_byte())
      sub.write_byte((selector & 0xff).to_byte())
      sub.write_byte((matching_type & 0xff).to_byte())
      sub.write_bytesview(cert_data[:])
    }
    SSHFP(algorithm~, fp_type~, fingerprint~) => {
      sub.write_byte((algorithm & 0xff).to_byte())
      sub.write_byte((fp_type & 0xff).to_byte())
      sub.write_bytesview(fingerprint[:])
    }
    URI(priority~, weight~, target~) => {
      if target.length() == 0 {
        raise InvalidRData(rtype=256, reason="URI target must be non-empty")
      }
      @fixed.write_u16(sub, priority & 0xffff)
      @fixed.write_u16(sub, weight & 0xffff)
      sub.write_bytesview(target[:])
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
    CAA(flags~, tag~, value~) => encode_caa(sub, flags, tag, value)
    SVCB(priority~, target~, params~) =>
      encode_svcb(sub, 64, priority, target, params, base_off)
    HTTPS(priority~, target~, params~) =>
      encode_svcb(sub, 65, priority, target, params, base_off)
    Unknown(data~, ..) => sub.write_bytesview(data[:])
    OPT(_) => ()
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
        chunks.push(read_char_string(cur, rdata_end, 16))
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
    NAPTR => {
      if rdlength < 8 {
        raise InvalidRData(rtype=35, reason="NAPTR RDLENGTH too short")
      }
      let order = read_cur_u16(cur)
      let preference = read_cur_u16(cur)
      let flags = read_char_string(cur, rdata_end, 35)
      let services = read_char_string(cur, rdata_end, 35)
      let regexp = read_char_string(cur, rdata_end, 35)
      let (replacement, nxt) = decode_name(data, cur.pos(), limits)
      cur.seek(nxt) catch {
        _ => ()
      }
      RData::NAPTR(
        order~,
        preference~,
        flags~,
        services~,
        regexp~,
        replacement~,
      )
    }
    TLSA => {
      if rdlength < 3 {
        raise InvalidRData(rtype=52, reason="TLSA RDLENGTH too short")
      }
      let cert_usage = read_cur_u8(cur)
      let selector = read_cur_u8(cur)
      let matching_type = read_cur_u8(cur)
      let cert_data = read_cur_bytes(cur, rdata_end - cur.pos()).to_owned()
      RData::TLSA(cert_usage~, selector~, matching_type~, cert_data~)
    }
    SSHFP => {
      if rdlength < 2 {
        raise InvalidRData(rtype=44, reason="SSHFP RDLENGTH too short")
      }
      let algorithm = read_cur_u8(cur)
      let fp_type = read_cur_u8(cur)
      let fingerprint = read_cur_bytes(cur, rdata_end - cur.pos()).to_owned()
      RData::SSHFP(algorithm~, fp_type~, fingerprint~)
    }
    URI => {
      if rdlength < 5 {
        raise InvalidRData(rtype=256, reason="URI RDLENGTH too short")
      }
      let priority = read_cur_u16(cur)
      let weight = read_cur_u16(cur)
      let target = read_cur_bytes(cur, rdata_end - cur.pos()).to_owned()
      RData::URI(priority~, weight~, target~)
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
    CAA => decode_caa(cur, rdlength, rdata_end)
    SVCB | HTTPS => decode_svcb(data, cur, rtype, rdlength, rdata_end, limits)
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
