// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn zone_hex_encode(b : Bytes) -> String {
  let digits = "0123456789abcdef"
  let sb = StringBuilder(capacity=b.length() * 2)
  for byte in b {
    let v = byte.to_int()
    sb.write_char(digits[(v >> 4) & 0x0f].to_int().unsafe_to_char())
    sb.write_char(digits[v & 0x0f].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
/// Parse an RFC 1035 §5 Master Zone file into `Array[ResourceRecord]`.
pub fn parse_zone(
  text : StringView,
  origin~ : Name = Name::root(),
  default_ttl~ : UInt32 = 3600U,
) -> Array[ResourceRecord] raise Refused {
  let records : Array[ResourceRecord] = []
  let mut cur_origin = origin
  let mut cur_ttl = default_ttl
  let mut cur_owner = origin
  for pair in zone_logical_lines(text) {
    let (indented, line) = pair
    let toks = zone_tokenize_line(line)
    if toks.length() == 0 {
      continue
    }
    let head = toks[0].to_upper()
    if head == "$ORIGIN" && toks.length() >= 2 {
      cur_origin = zone_resolve_name(toks[1], cur_origin)
      continue
    }
    if head == "$TTL" && toks.length() >= 2 {
      match zone_parse_ttl(toks[1]) {
        Some(t) => cur_ttl = t
        None => raise InvalidRData(rtype=0, reason="invalid $TTL: \{toks[1]}")
      }
      continue
    }
    let mut idx = 0
    let owner = if indented {
      cur_owner
    } else {
      let o = zone_resolve_name(toks[0], cur_origin)
      idx = 1
      cur_owner = o
      o
    }
    let mut ttl = cur_ttl
    let mut rclass = RecordClass::IN
    // Optional TTL / CLASS in either order.
    for _ in 0..<2 {
      if idx >= toks.length() {
        break
      }
      match zone_parse_class(toks[idx]) {
        Some(c) => {
          rclass = c
          idx = idx + 1
          continue
        }
        None => ()
      }
      match zone_parse_ttl(toks[idx]) {
        Some(t) => {
          ttl = t
          idx = idx + 1
          continue
        }
        None => ()
      }
      break
    }
    if idx >= toks.length() {
      raise InvalidRData(rtype=0, reason="missing RR type in zone line")
    }
    let rtype = zone_parse_type(toks[idx])
    idx = idx + 1
    let args = toks[idx:toks.length()].to_owned()
    let rdata = if args.length() >= 2 && args[0] == "\\#" {
      let expected = zone_parse_u32(args[1]).reinterpret_as_int()
      let hex_str = args[2:args.length()].to_owned().join("")
      let raw = zone_hex_decode(hex_str[:])
      if raw.length() != expected {
        raise InvalidRData(
          rtype=rtype.to_u16(),
          reason="RFC 3597 length mismatch",
        )
      }
      RData::Unknown(rtype=rtype.to_u16(), data=raw)
    } else {
      match rtype {
        A => {
          let addr = @moonip.Addr::parse(args[0][:]) catch {
            err => raise InvalidRData(rtype=1, reason="\{err}")
          }
          RData::A(addr)
        }
        AAAA => {
          let addr = @moonip.Addr::parse(args[0][:]) catch {
            err => raise InvalidRData(rtype=28, reason="\{err}")
          }
          RData::AAAA(addr)
        }
        CNAME => RData::CNAME(zone_resolve_name(args[0], cur_origin))
        NS => RData::NS(zone_resolve_name(args[0], cur_origin))
        PTR => RData::PTR(zone_resolve_name(args[0], cur_origin))
        MX =>
          RData::MX(
            preference=zone_parse_u32(args[0]).reinterpret_as_int(),
            exchange=zone_resolve_name(args[1], cur_origin),
          )
        TXT => {
          let chunks : Array[Bytes] = []
          for a in args {
            chunks.push(@utf8.encode(a))
          }
          RData::TXT(chunks)
        }
        SRV =>
          RData::SRV(
            priority=zone_parse_u32(args[0]).reinterpret_as_int(),
            weight=zone_parse_u32(args[1]).reinterpret_as_int(),
            port=zone_parse_u32(args[2]).reinterpret_as_int(),
            target=zone_resolve_name(args[3], cur_origin),
          )
        SOA =>
          RData::SOA(
            mname=zone_resolve_name(args[0], cur_origin),
            rname=zone_resolve_name(args[1], cur_origin),
            serial=zone_parse_u32(args[2]),
            refresh=zone_parse_u32(args[3]).reinterpret_as_int(),
            retry=zone_parse_u32(args[4]).reinterpret_as_int(),
            expire=zone_parse_u32(args[5]).reinterpret_as_int(),
            minimum=zone_parse_u32(args[6]),
          )
        CAA =>
          RData::CAA(
            flags=zone_parse_u32(args[0]).reinterpret_as_int(),
            tag=args[1],
            value=@utf8.encode(args[2]),
          )
        TLSA =>
          RData::TLSA(
            cert_usage=zone_parse_u32(args[0]).reinterpret_as_int(),
            selector=zone_parse_u32(args[1]).reinterpret_as_int(),
            matching_type=zone_parse_u32(args[2]).reinterpret_as_int(),
            cert_data=zone_hex_decode(args[3][:]),
          )
        SSHFP =>
          RData::SSHFP(
            algorithm=zone_parse_u32(args[0]).reinterpret_as_int(),
            fp_type=zone_parse_u32(args[1]).reinterpret_as_int(),
            fingerprint=zone_hex_decode(args[2][:]),
          )
        URI =>
          RData::URI(
            priority=zone_parse_u32(args[0]).reinterpret_as_int(),
            weight=zone_parse_u32(args[1]).reinterpret_as_int(),
            target=@utf8.encode(args[2]),
          )
        NAPTR =>
          RData::NAPTR(
            order=zone_parse_u32(args[0]).reinterpret_as_int(),
            preference=zone_parse_u32(args[1]).reinterpret_as_int(),
            flags=@utf8.encode(args[2]),
            services=@utf8.encode(args[3]),
            regexp=@utf8.encode(args[4]),
            replacement=zone_resolve_name(args[5], cur_origin),
          )
        _ =>
          raise InvalidRData(rtype=rtype.to_u16(), reason="unsupported zone RR")
      }
    }
    records.push({ name: owner, rtype, rclass, cache_flush: false, ttl, rdata, })
  }
  records
}

///|
fn zone_fqdn(n : Name) -> String {
  let a = n.to_ascii()
  if a == "." {
    "."
  } else {
    "\{a}."
  }
}

///|
/// Format a `ResourceRecord` as a single RFC 1035 §5 Master Zone line.
pub fn ResourceRecord::to_zone_string(self : ResourceRecord) -> String {
  let cls = match self.rclass {
    IN => "IN"
    CS => "CS"
    CH => "CH"
    HS => "HS"
    ANY => "ANY"
    Unknown(v) => "CLASS\{v}"
  }
  let (tname, body) = match self.rdata {
    A(a) => ("A", a.to_string())
    AAAA(a) => ("AAAA", a.to_string())
    CNAME(n) => ("CNAME", zone_fqdn(n))
    NS(n) => ("NS", zone_fqdn(n))
    PTR(n) => ("PTR", zone_fqdn(n))
    MX(preference~, exchange~) => ("MX", "\{preference} \{zone_fqdn(exchange)}")
    TXT(chunks) => {
      let parts : Array[String] = []
      for c in chunks {
        let s = @utf8.decode(c[:]) catch { _ => "" }
        parts.push("\"\{s}\"")
      }
      ("TXT", parts.join(" "))
    }
    SRV(priority~, weight~, port~, target~) =>
      ("SRV", "\{priority} \{weight} \{port} \{zone_fqdn(target)}")
    SOA(mname~, rname~, serial~, refresh~, retry~, expire~, minimum~) =>
      (
        "SOA",
        "\{zone_fqdn(mname)} \{zone_fqdn(rname)} \{serial} \{refresh} \{retry} \{expire} \{minimum}",
      )
    CAA(flags~, tag~, value~) => {
      let s = @utf8.decode(value[:]) catch { _ => "" }
      ("CAA", "\{flags} \{tag} \"\{s}\"")
    }
    TLSA(cert_usage~, selector~, matching_type~, cert_data~) =>
      (
        "TLSA",
        "\{cert_usage} \{selector} \{matching_type} \{zone_hex_encode(cert_data)}",
      )
    SSHFP(algorithm~, fp_type~, fingerprint~) =>
      ("SSHFP", "\{algorithm} \{fp_type} \{zone_hex_encode(fingerprint)}")
    URI(priority~, weight~, target~) => {
      let s = @utf8.decode(target[:]) catch { _ => "" }
      ("URI", "\{priority} \{weight} \"\{s}\"")
    }
    NAPTR(order~, preference~, flags~, services~, regexp~, replacement~) => {
      let f = @utf8.decode(flags[:]) catch { _ => "" }
      let sv = @utf8.decode(services[:]) catch { _ => "" }
      let rx = @utf8.decode(regexp[:]) catch { _ => "" }
      (
        "NAPTR",
        "\{order} \{preference} \"\{f}\" \"\{sv}\" \"\{rx}\" \{zone_fqdn(replacement)}",
      )
    }
    Unknown(rtype~, data~) =>
      ("TYPE\{rtype}", "\\# \{data.length()} \{zone_hex_encode(data)}")
    _ => ("TYPE\{self.rtype.to_u16()}", "")
  }
  "\{zone_fqdn(self.name)} \{self.ttl} \{cls} \{tname} \{body}"
}
