// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Aggregated RFC 6763 DNS-SD service instance discovered from `PTR` + `SRV` + `TXT`.
#derive(Eq, Debug)
pub(all) struct ServiceInstance {
  instance : @moondns.Name // Full instance name (e.g. `MyApp._http._tcp.local`).
  service_type : @moondns.Name // Service type PTR owner (e.g. `_http._tcp.local`).
  target : @moondns.Name? // SRV target host.
  port : Int32 // SRV port (0 if SRV not yet received).
  priority : Int32 // SRV priority.
  weight : Int32 // SRV weight.
  txt : Map[String, String] // Parsed RFC 6763 §6.3 `key=value` TXT attributes.
}

///|
/// Parse RFC 6763 §6.3 DNS-SD `TXT` character-strings into a `Map[String, String]`.
pub fn parse_txt_kv(chunks : ArrayView[Bytes]) -> Map[String, String] {
  let out : Map[String, String] = Map([])
  for c in chunks {
    let s = @utf8.decode(c[:]) catch { _ => continue }
    if s == "" {
      continue
    }
    match s.find("=") {
      Some(idx) => {
        let k = s[0:idx].to_owned()
        let v = s[idx + 1:s.length()].to_owned()
        if k != "" && !out.contains(k) {
          out.set(k, v)
        }
      }
      None => if !out.contains(s) { out.set(s, "") }
    }
  }
  out
}

///|
/// Pure Sans-I/O RFC 6763 DNS-SD service directory state machine.
pub struct ServiceDirectory {
  instances : Map[String, ServiceInstance]
}

///|
/// Create an empty DNS-SD service directory.
pub fn ServiceDirectory::new() -> ServiceDirectory {
  { instances: Map([]), }
}

///|
/// Ingest an mDNS response message, updating discovered instances or removing `TTL = 0` goodbyes.
pub fn ServiceDirectory::ingest(
  self : ServiceDirectory,
  msg : @moondns.Message,
) -> Unit {
  let all : Array[@moondns.ResourceRecord] = []
  for rr in msg.answers {
    all.push(rr)
  }
  for rr in msg.additionals {
    all.push(rr)
  }
  for rr in all {
    match rr.rdata {
      @moondns.PTR(inst) => {
        let key = inst.to_ascii()
        if rr.ttl == 0U {
          self.instances.remove(key)
        } else {
          match self.instances.get(key) {
            Some(existing) =>
              self.instances.set(key, { ..existing, service_type: rr.name, })
            None =>
              self.instances.set(key, {
                instance: inst,
                service_type: rr.name,
                target: None,
                port: 0,
                priority: 0,
                weight: 0,
                txt: Map([]),
              })
          }
        }
      }
      @moondns.SRV(priority~, weight~, port~, target~) => {
        let key = rr.name.to_ascii()
        if rr.ttl == 0U {
          self.instances.remove(key)
        } else {
          let prev = match self.instances.get(key) {
            Some(existing) => existing
            None =>
              {
                instance: rr.name,
                service_type: @moondns.Name::root(),
                target: None,
                port: 0,
                priority: 0,
                weight: 0,
                txt: Map([]),
              }
          }
          self.instances.set(key, {
            ..prev,
            target: Some(target),
            port,
            priority,
            weight,
          })
        }
      }
      @moondns.TXT(chunks) => {
        let key = rr.name.to_ascii()
        match self.instances.get(key) {
          Some(existing) =>
            if rr.ttl > 0U {
              self.instances.set(key, {
                ..existing,
                txt: parse_txt_kv(chunks[:]),
              })
            }
          None => ()
        }
      }
      _ => ()
    }
  }
}

///|
/// Return all currently known DNS-SD service instances.
pub fn ServiceDirectory::list(
  self : ServiceDirectory,
) -> Array[ServiceInstance] {
  let out : Array[ServiceInstance] = []
  for _, v in self.instances {
    out.push(v)
  }
  out
}

///|
/// Look up a service instance by its full instance name.
pub fn ServiceDirectory::get(
  self : ServiceDirectory,
  instance : @moondns.Name,
) -> ServiceInstance? {
  self.instances.get(instance.to_ascii())
}
