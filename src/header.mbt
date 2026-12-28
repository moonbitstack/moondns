// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
/// Four-bit header opcode value.
#alias(code)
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
/// Decode a four-bit header opcode value.
#alias(of)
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
/// Wire response code value, including the EDNS0 extended range for known codes.
#alias(code)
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
/// Decode a response code value into its named variant.
#alias(of)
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
/// Fifteen-bit RR CLASS value without the mDNS flag bit.
#alias(code)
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
/// Decode a CLASS value after dropping the mDNS top bit.
#alias(of)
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
  id : Int32 // Transaction identifier.
  qr : Bool // Query (`false`) or response (`true`).
  opcode : Opcode // Four-bit operation code.
  aa : Bool // Authoritative answer.
  tc : Bool // Truncated message.
  rd : Bool // Recursion desired.
  ra : Bool // Recursion available.
  z : Bool // Reserved Z bit.
  ad : Bool // Authentic data.
  cd : Bool // Checking disabled.
  rcode : RCode // Four-bit response code.
  qdcount : Int32 // Question count.
  ancount : Int32 // Answer record count.
  nscount : Int32 // Authority record count.
  arcount : Int32 // Additional record count.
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
  name : Name // Queried domain name.
  qtype : RecordType // Queried record type.
  qclass : RecordClass // Queried class.
  unicast_response : Bool // RFC 6762 QU bit; reuse of the top class bit.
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
