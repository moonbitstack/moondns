// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Why a DNS wire packet, domain name, or framing operation was refused.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Truncated(offset~ : Int32, need~ : Int32, avail~ : Int32) // Wire input ended before expected field completed.
  CompressionLoop(offset~ : Int32, target~ : Int32) // Name pointer targeted an equal or already-visited location.
  ForwardPointer(offset~ : Int32, target~ : Int32) // Name pointer pointed forward rather than strictly backward.
  LabelTooLong(Int32) // Single DNS label exceeded 63 wire octets.
  NameTooLong(Int32) // Total encoded DNS name exceeded 255 wire octets.
  InvalidDomain(String) // Domain syntax or reserved label tag bits were malformed.
  InvalidRData(rtype~ : Int32, reason~ : String) // Record payload length or encoding did not match record type.
  TrailingBytes(Int32) // Unexpected trailing bytes followed a decoded DNS message.
  Exceeded(kind~ : String, limit~ : Int32, got~ : Int32) // Real-time question, record, pointer-hop, or frame limit exceeded.
}

///|
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Truncated(offset~, need~, avail~) =>
      logger.write_string(
        "Truncated(offset=\{offset}, need=\{need}, avail=\{avail})",
      )
    CompressionLoop(offset~, target~) =>
      logger.write_string("CompressionLoop(offset=\{offset}, target=\{target})")
    ForwardPointer(offset~, target~) =>
      logger.write_string("ForwardPointer(offset=\{offset}, target=\{target})")
    LabelTooLong(n) => logger.write_string("LabelTooLong(\{n})")
    NameTooLong(n) => logger.write_string("NameTooLong(\{n})")
    InvalidDomain(msg) => logger.write_string("InvalidDomain(\"\{msg}\")")
    InvalidRData(rtype~, reason~) =>
      logger.write_string("InvalidRData(rtype=\{rtype}, reason=\"\{reason}\")")
    TrailingBytes(n) => logger.write_string("TrailingBytes(\{n})")
    Exceeded(kind~, limit~, got~) =>
      logger.write_string(
        "Exceeded(kind=\"\{kind}\", limit=\{limit}, got=\{got})",
      )
  }
}

///|
/// Real-time safety bounds checked before packet/frame allocation.
#derive(Eq, Debug)
pub(all) struct Limits {
  max_questions : Int32
  max_records : Int32
  max_name_wire_bytes : Int32
  max_pointer_hops : Int32
  max_frame_bytes : Int32
}

///|
/// Conservative bounds matching RFC 1035 and bounded TCP framing defaults.
pub fn Limits::default() -> Limits {
  {
    max_questions: 128,
    max_records: 1024,
    max_name_wire_bytes: 255,
    max_pointer_hops: 16,
    max_frame_bytes: 65535,
  }
}

///|
/// Normalized DNS domain name stored as wire-safe labels (`<= 63` bytes each, `<= 255` total wire).
#derive(Eq, Debug)
pub struct Name {
  priv segs : Array[String]
}

///|
pub impl Show for Name with fn output(self, logger) {
  logger.write_string(self.to_ascii())
}

///|
/// DNS header Opcode (RFC 6895 §2.2).
#derive(Eq, Debug)
pub(all) enum Opcode {
  Query
  IQuery
  Status
  Notify
  Update
  Other(Int32)
}

///|
pub fn Opcode::to_int(self : Opcode) -> Int32 {
  match self {
    Query => 0
    IQuery => 1
    Status => 2
    Notify => 4
    Update => 5
    Other(n) => n & 0x0f
  }
}

///|
pub fn Opcode::from_int(n : Int32) -> Opcode {
  match n & 0x0f {
    0 => Query
    1 => IQuery
    2 => Status
    4 => Notify
    5 => Update
    x => Other(x)
  }
}

///|
/// DNS response code (4-bit header + optional EDNS0 upper 8 bits).
#derive(Eq, Debug)
pub(all) enum RCode {
  NoError
  FormErr
  ServFail
  NXDomain
  NotImpl
  RefusedCode
  YXDomain
  YXRRSet
  NXRRSet
  NotAuth
  NotZone
  BadVersOrSig
  Other(Int32)
}

///|
pub fn RCode::to_int(self : RCode) -> Int32 {
  match self {
    NoError => 0
    FormErr => 1
    ServFail => 2
    NXDomain => 3
    NotImpl => 4
    RefusedCode => 5
    YXDomain => 6
    YXRRSet => 7
    NXRRSet => 8
    NotAuth => 9
    NotZone => 10
    BadVersOrSig => 16
    Other(n) => n & 0x0fff
  }
}

///|
pub fn RCode::from_int(n : Int32) -> RCode {
  match n {
    0 => NoError
    1 => FormErr
    2 => ServFail
    3 => NXDomain
    4 => NotImpl
    5 => RefusedCode
    6 => YXDomain
    7 => YXRRSet
    8 => NXRRSet
    9 => NotAuth
    10 => NotZone
    16 => BadVersOrSig
    x => Other(x)
  }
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
  OPT
  HTTPS
  ANY
  Unknown(Int32)
}

///|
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
    OPT => 41
    HTTPS => 65
    ANY => 255
    Unknown(v) => v & 0xffff
  }
}

///|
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
    41 => OPT
    65 => HTTPS
    255 => ANY
    x => Unknown(x)
  }
}

///|
/// DNS RR CLASS / QCLASS values (15-bit class ID beneath mDNS bit 15).
#derive(Eq, Debug)
pub(all) enum RecordClass {
  IN
  CS
  CH
  HS
  ANY
  Unknown(Int32)
}

///|
pub fn RecordClass::to_u16(self : RecordClass) -> Int32 {
  match self {
    IN => 1
    CS => 2
    CH => 3
    HS => 4
    ANY => 255
    Unknown(v) => v & 0x7fff
  }
}

///|
pub fn RecordClass::from_u16(v : Int32) -> RecordClass {
  match v & 0x7fff {
    1 => IN
    2 => CS
    3 => CH
    4 => HS
    255 => ANY
    x => Unknown(x)
  }
}

///|
/// 12-byte RFC 1035 DNS message header.
#derive(Eq, Debug)
pub(all) struct Header {
  id : Int32
  qr : Bool
  opcode : Opcode
  aa : Bool
  tc : Bool
  rd : Bool
  ra : Bool
  z : Bool
  ad : Bool
  cd : Bool
  rcode : RCode
  qdcount : Int32
  ancount : Int32
  nscount : Int32
  arcount : Int32
}

///|
/// Default query header for transaction `id`.
pub fn Header::query(id~ : Int32, rd~ : Bool = true) -> Header {
  {
    id: id & 0xffff,
    qr: false,
    opcode: Query,
    aa: false,
    tc: false,
    rd,
    ra: false,
    z: false,
    ad: false,
    cd: false,
    rcode: NoError,
    qdcount: 0,
    ancount: 0,
    nscount: 0,
    arcount: 0,
  }
}

///|
/// DNS question entry supporting RFC 6762 mDNS `QU` top-bit flag.
#derive(Eq, Debug)
pub(all) struct Question {
  name : Name
  qtype : RecordType
  qclass : RecordClass
  unicast_response : Bool
}

///|
/// Construct a standard `IN` question with `unicast_response = false`.
pub fn Question::new(
  name : Name,
  qtype : RecordType,
  qclass~ : RecordClass = IN,
  unicast_response~ : Bool = false,
) -> Question {
  { name, qtype, qclass, unicast_response, }
}

///|
/// EDNS0 pseudo-RR option TLV pair (RFC 6891 §6.1.2).
#derive(Eq, Debug)
pub(all) struct EdnsOption {
  code : Int32
  data : Bytes
}

///|
/// Typed DNS resource record payload.
#derive(Eq, Debug)
pub(all) enum RData {
  A(@moonip.Addr)
  AAAA(@moonip.Addr)
  CNAME(Name)
  NS(Name)
  PTR(Name)
  MX(preference~ : Int32, exchange~ : Name)
  TXT(Array[Bytes])
  SRV(priority~ : Int32, weight~ : Int32, port~ : Int32, target~ : Name)
  SOA(
    mname~ : Name,
    rname~ : Name,
    serial~ : UInt32,
    refresh~ : Int32,
    retry~ : Int32,
    expire~ : Int32,
    minimum~ : UInt32,
  )
  OPT(
    udp_payload_size~ : Int32,
    extended_rcode~ : Int32,
    version~ : Int32,
    dnssec_ok~ : Bool,
    options~ : Array[EdnsOption],
  )
  Unknown(rtype~ : Int32, data~ : Bytes)
}

///|
/// DNS resource record with RFC 6762 mDNS `cache_flush` bit support.
#derive(Eq, Debug)
pub(all) struct ResourceRecord {
  name : Name
  rtype : RecordType
  rclass : RecordClass
  cache_flush : Bool
  ttl : UInt32
  rdata : RData
}

///|
/// Full DNS wire message across Question, Answer, Authority, and Additional sections.
#derive(Eq, Debug)
pub(all) struct Message {
  header : Header
  questions : Array[Question]
  answers : Array[ResourceRecord]
  authorities : Array[ResourceRecord]
  additionals : Array[ResourceRecord]
}
