// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn split_ws_tokens(line : String) -> Array[String] {
  let out : Array[String] = []
  let len = line.length()
  let mut i = 0
  while i < len {
    let ch = line[i].to_int().unsafe_to_char()
    if ch == '#' {
      break
    }
    if ch == ' ' || ch == '\t' || ch == '\r' {
      i = i + 1
      continue
    }
    let start = i
    while i < len {
      let c = line[i].to_int().unsafe_to_char()
      if c == ' ' || c == '\t' || c == '\r' || c == '#' {
        break
      }
      i = i + 1
    }
    out.push(line[start:i].to_owned())
  }
  out
}

///|
fn ascii_lower_str(s : String) -> String {
  let sb = StringBuilder(capacity=s.length())
  for ch in s {
    if ch >= 'A' && ch <= 'Z' {
      sb.write_char((ch.to_int() + 32).unsafe_to_char())
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
/// Pure zero-I/O `/etc/hosts` lookup table supporting IPv4, IPv6 (with `%zone`),
/// inline `#` comments, forward lookup, and reverse lookup.
#derive(Eq, Debug)
pub(all) struct HostsTable {
  entries : Map[String, Array[@moonip.Addr]] // Lowercase hostname -> addresses.
  reverse : Map[String, Array[String]] // Canonical IP string -> hostnames.
}

///|
/// Parse `/etc/hosts` text into a `HostsTable`.
pub fn HostsTable::parse(text : StringView) -> HostsTable {
  let entries : Map[String, Array[@moonip.Addr]] = Map([])
  let reverse : Map[String, Array[String]] = Map([])
  for line_view in text.to_owned().split("\n") {
    let toks = split_ws_tokens(line_view.to_owned())
    if toks.length() < 2 {
      continue
    }
    let addr = @moonip.Addr::parse(toks[0][:]) catch { _ => continue }
    let key_ip = addr.to_string()
    let rev_list = match reverse.get(key_ip) {
      Some(xs) => xs
      None => {
        let xs : Array[String] = []
        reverse.set(key_ip, xs)
        xs
      }
    }
    for i in 1..<toks.length() {
      let host = ascii_lower_str(toks[i])
      let addrs = match entries.get(host) {
        Some(xs) => xs
        None => {
          let xs : Array[@moonip.Addr] = []
          entries.set(host, xs)
          xs
        }
      }
      if !addrs.contains(addr) {
        addrs.push(addr)
      }
      if !rev_list.contains(host) {
        rev_list.push(host)
      }
    }
  }
  { entries, reverse, }
}

///|
/// Forward lookup returning all IP addresses mapped to `host`.
pub fn HostsTable::lookup(
  self : HostsTable,
  host : StringView,
) -> Array[@moonip.Addr] {
  let s = host.trim().to_owned()
  let clean = if s.has_suffix(".") { s[0:s.length() - 1].to_owned() } else { s }
  match self.entries.get(ascii_lower_str(clean)) {
    Some(xs) => xs.copy()
    None => []
  }
}

///|
/// Reverse lookup returning hostnames mapped to `addr`.
pub fn HostsTable::lookup_addr(
  self : HostsTable,
  addr : @moonip.Addr,
) -> Array[String] {
  match self.reverse.get(addr.to_string()) {
    Some(xs) => xs.copy()
    None => []
  }
}

///|
/// Pure zero-I/O `/etc/resolv.conf` configuration.
#derive(Eq, Debug)
pub(all) struct ResolvConf {
  nameservers : Array[@moonip.Addr] // Configured resolver addresses.
  search : Array[String] // Search domains (populated from `search` or `domain`).
  ndots : Int32 // Minimum dot count before querying name as-is (default 1).
  timeout : Int32 // Per-query timeout in seconds (default 5).
  attempts : Int32 // Retry count per nameserver (default 2).
}

///|
/// Default POSIX resolver parameters.
pub fn ResolvConf::default() -> ResolvConf {
  { nameservers: [], search: [], ndots: 1, timeout: 5, attempts: 2, }
}

///|
fn parse_opt_int(s : String) -> Int32? {
  if s.length() == 0 {
    return None
  }
  let mut v = 0
  for ch in s {
    if ch < '0' || ch > '9' {
      return None
    }
    v = v * 10 + (ch.to_int() - '0'.to_int())
  }
  Some(v)
}

///|
/// Parse `/etc/resolv.conf` text into a `ResolvConf`.
pub fn ResolvConf::parse(text : StringView) -> ResolvConf {
  let nameservers : Array[@moonip.Addr] = []
  let mut search : Array[String] = []
  let mut ndots = 1
  let mut timeout = 5
  let mut attempts = 2
  for line_view in text.to_owned().split("\n") {
    let raw = line_view.to_owned()
    // `resolv.conf` allows both `#` and `;` comments.
    let semi_idx = raw.find(";")
    let stripped = match semi_idx {
      Some(idx) => raw[0:idx].to_owned()
      None => raw
    }
    let toks = split_ws_tokens(stripped)
    if toks.length() < 2 {
      continue
    }
    match toks[0] {
      "nameserver" => {
        let addr = @moonip.Addr::parse(toks[1][:]) catch { _ => continue }
        nameservers.push(addr)
      }
      "search" => {
        let next : Array[String] = []
        for i in 1..<toks.length() {
          next.push(toks[i])
        }
        search = next
      }
      "domain" => search = [toks[1]]
      "options" =>
        for i in 1..<toks.length() {
          let opt = toks[i]
          if opt.has_prefix("ndots:") {
            match parse_opt_int(opt[6:opt.length()].to_owned()) {
              Some(n) => ndots = n
              None => ()
            }
          } else if opt.has_prefix("timeout:") {
            match parse_opt_int(opt[8:opt.length()].to_owned()) {
              Some(n) => timeout = n
              None => ()
            }
          } else if opt.has_prefix("attempts:") {
            match parse_opt_int(opt[9:opt.length()].to_owned()) {
              Some(n) => attempts = n
              None => ()
            }
          }
        }
      _ => ()
    }
  }
  { nameservers, search, ndots, timeout, attempts, }
}

///|
/// Expand `name` into candidate query names according to `ndots` and `search`.
pub fn ResolvConf::expand_names(
  self : ResolvConf,
  name : StringView,
) -> Array[String] {
  let s = name.trim().to_owned()
  if s == "" || s.has_suffix(".") {
    return [s]
  }
  let mut dots = 0
  for ch in s {
    if ch == '.' {
      dots = dots + 1
    }
  }
  let out : Array[String] = []
  if dots >= self.ndots {
    out.push(s)
    for dom in self.search {
      out.push("\{s}.\{dom}")
    }
  } else {
    for dom in self.search {
      out.push("\{s}.\{dom}")
    }
    out.push(s)
  }
  out
}
