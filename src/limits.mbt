// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Why a DNS wire packet, domain name, zone, or framing operation was refused.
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
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Exceeded(..) => @moonward.Exceeded
    _ => @moonward.Refused
  }
}

///|
/// Real-time safety bounds checked before packet/frame allocation.
#derive(Eq, Debug)
pub(all) struct Limits {
  max_questions : Int32 // Largest accepted QDCOUNT.
  max_records : Int32 // Largest accepted answer, authority and additional total.
  max_name_wire_bytes : Int32 // Largest decoded name in wire octets.
  max_pointer_hops : Int32 // Largest chain of compression pointers per name.
  max_frame_bytes : Int32 // Largest accepted 2-byte length prefix in a stream.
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
pub impl @moonknob.Mergeable for Limits with fn merge_into(
  self,
  extra,
  m,
  prefix,
) {
  let scope = fn(k : String) { @moonknob.Merge::scoped_name(prefix, k) }
  {
    max_questions: m.pick(
      scope("max_questions"),
      self.max_questions,
      Some(extra.max_questions),
    ),
    max_records: m.pick(
      scope("max_records"),
      self.max_records,
      Some(extra.max_records),
    ),
    max_name_wire_bytes: m.pick(
      scope("max_name_wire_bytes"),
      self.max_name_wire_bytes,
      Some(extra.max_name_wire_bytes),
    ),
    max_pointer_hops: m.pick(
      scope("max_pointer_hops"),
      self.max_pointer_hops,
      Some(extra.max_pointer_hops),
    ),
    max_frame_bytes: m.pick(
      scope("max_frame_bytes"),
      self.max_frame_bytes,
      Some(extra.max_frame_bytes),
    ),
  }
}

///|
/// Three-layer `@moonknob` merge for `Limits`: base preset -> optional record -> flat field overrides.
#callsite(autofill(loc))
pub fn Limits::resolve(
  base~ : Limits = Limits::default(),
  max_questions? : Int32,
  max_records? : Int32,
  max_name_wire_bytes? : Int32,
  max_pointer_hops? : Int32,
  max_frame_bytes? : Int32,
  wins~ : @moonknob.Wins = @moonknob.Extra,
  clash~ : @moonknob.OnClash[Limits] = @moonknob.Ignore,
  loc~ : SourceLoc,
) -> Limits {
  let m = @moonknob.Merge::new(wins)
  let flat : Limits = {
    max_questions: m.pick("max_questions", base.max_questions, max_questions),
    max_records: m.pick("max_records", base.max_records, max_records),
    max_name_wire_bytes: m.pick(
      "max_name_wire_bytes",
      base.max_name_wire_bytes,
      max_name_wire_bytes,
    ),
    max_pointer_hops: m.pick(
      "max_pointer_hops",
      base.max_pointer_hops,
      max_pointer_hops,
    ),
    max_frame_bytes: m.pick(
      "max_frame_bytes",
      base.max_frame_bytes,
      max_frame_bytes,
    ),
  }
  m.settle(clash, base, flat, "Limits", loc~)
}
