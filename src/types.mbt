// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Normalized DNS domain name stored as wire-safe labels (`<= 63` bytes each, `<= 255` total wire).
#derive(Eq, Debug)
struct Name {
  segs : Array[String]
}

///|
pub impl Show for Name with fn output(self, logger) {
  logger.write_string(self.to_ascii())
}

///|
/// DNS RR TYPE / QTYPE values.
#derive(Eq, Debug)
pub(all) enum RecordType {
  A
  NS
  CNAME
  SOA
  PTR
  MX
  TXT
  AAAA
  SRV
  NAPTR
  OPT
  DS
  SSHFP
  RRSIG
  NSEC
  DNSKEY
  NSEC3
  NSEC3PARAM
  TLSA
  SVCB
  HTTPS
  TSIG
  ANY
  URI
  CAA
  Unknown(Int32)
}

///|
/// Sixteen-bit RR TYPE value.
#alias(code)
pub fn RecordType::to_u16(self : RecordType) -> Int32 {
  match self {
    A => 1
    NS => 2
    CNAME => 5
    SOA => 6
    PTR => 12
    MX => 15
    TXT => 16
    AAAA => 28
    SRV => 33
    NAPTR => 35
    OPT => 41
    DS => 43
    SSHFP => 44
    RRSIG => 46
    NSEC => 47
    DNSKEY => 48
    NSEC3 => 50
    NSEC3PARAM => 51
    TLSA => 52
    SVCB => 64
    HTTPS => 65
    TSIG => 250
    ANY => 255
    URI => 256
    CAA => 257
    Unknown(v) => v & 0xffff
  }
}

///|
/// Decode a sixteen-bit RR TYPE value, keeping unrecognised values as `Unknown`.
#alias(of)
pub fn RecordType::from_u16(v : Int32) -> RecordType {
  match v & 0xffff {
    1 => A
    2 => NS
    5 => CNAME
    6 => SOA
    12 => PTR
    15 => MX
    16 => TXT
    28 => AAAA
    33 => SRV
    35 => NAPTR
    41 => OPT
    43 => DS
    44 => SSHFP
    46 => RRSIG
    47 => NSEC
    48 => DNSKEY
    50 => NSEC3
    51 => NSEC3PARAM
    52 => TLSA
    64 => SVCB
    65 => HTTPS
    250 => TSIG
    255 => ANY
    256 => URI
    257 => CAA
    x => Unknown(x)
  }
}

///|
/// EDNS0 pseudo-RR option TLV pair (RFC 6891 §6.1.2).
#derive(Eq, Debug)
pub(all) struct EdnsOption {
  code : Int32 // Sixteen-bit option code.
  data : Bytes // Option payload bytes.
}

///|
/// SVCB/HTTPS SvcParam key-value entry (RFC 9460 §2.2).
#derive(Eq, Debug)
pub(all) struct SvcParam {
  key : Int32 // Sixteen-bit SvcParamKey (strictly increasing on wire).
  value : Bytes // Raw SvcParamValue octets.
}

///|
/// Typed DNS resource record payload.
#derive(Eq, Debug)
pub(all) enum RData {
  A(@moonip.Addr) // IPv4 address.
  AAAA(@moonip.Addr) // IPv6 address.
  CNAME(Name) // Canonical name target.
  NS(Name) // Authoritative name server.
  PTR(Name) // Pointer name for reverse lookup.
  MX(preference~ : Int32, exchange~ : Name) // Mail exchange preference and host.
  TXT(Array[Bytes]) // One or more character-strings up to 255 bytes each.
  SRV(priority~ : Int32, weight~ : Int32, port~ : Int32, target~ : Name) // Service location record.
  NAPTR(
    order~ : Int32,
    preference~ : Int32,
    flags~ : Bytes,
    services~ : Bytes,
    regexp~ : Bytes,
    replacement~ : Name,
  ) // RFC 3403 Naming Authority Pointer.
  TLSA(
    cert_usage~ : Int32,
    selector~ : Int32,
    matching_type~ : Int32,
    cert_data~ : Bytes,
  ) // RFC 6698 DANE TLS Authentication.
  SSHFP(algorithm~ : Int32, fp_type~ : Int32, fingerprint~ : Bytes) // RFC 4255 SSH Fingerprint.
  URI(priority~ : Int32, weight~ : Int32, target~ : Bytes) // RFC 7553 URI resource record.
  SOA(
    mname~ : Name,
    rname~ : Name,
    serial~ : UInt32,
    refresh~ : Int32,
    retry~ : Int32,
    expire~ : Int32,
    minimum~ : UInt32,
  ) // Start of authority timers and names.
  OPT(
    udp_payload_size~ : Int32,
    extended_rcode~ : Int32,
    version~ : Int32,
    dnssec_ok~ : Bool,
    options~ : Array[EdnsOption],
  ) // EDNS0 pseudo-record payload.
  CAA(flags~ : Int32, tag~ : String, value~ : Bytes) // RFC 8659 Certification Authority Authorization.
  SVCB(priority~ : Int32, target~ : Name, params~ : Array[SvcParam]) // RFC 9460 Service Binding.
  HTTPS(priority~ : Int32, target~ : Name, params~ : Array[SvcParam]) // RFC 9460 HTTPS Service Binding.
  Unknown(rtype~ : Int32, data~ : Bytes) // Opaque payload for unsupported types.
}

///|
/// DNS resource record with RFC 6762 mDNS `cache_flush` bit support.
#derive(Eq, Debug)
pub(all) struct ResourceRecord {
  name : Name // Owner name of the record.
  rtype : RecordType // Record type decoded from TYPE.
  rclass : RecordClass // Record class without the mDNS top bit.
  cache_flush : Bool // RFC 6762 cache-flush bit; always false for OPT.
  ttl : UInt32 // Time to live in seconds; always zero for OPT.
  rdata : RData // Typed payload decoded from RDATA.
}

///|
/// Full DNS wire message across Question, Answer, Authority, and Additional sections.
#derive(Eq, Debug)
pub(all) struct Message {
  header : Header // Header fields and decoded counts.
  questions : Array[Question] // Question section.
  answers : Array[ResourceRecord] // Answer section.
  authorities : Array[ResourceRecord] // Authority section.
  additionals : Array[ResourceRecord] // Additional section, including EDNS0 OPT.
}
