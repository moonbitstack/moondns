"""Writes `docs/api.html` from the interface file and the `///` comments.

    python scripts/gen_api.py            regenerate the page
    python scripts/gen_api.py --check    exit 1 if the page is out of date

The public surface comes from `src/pkg.generated.mbti`, because that is the
file the compiler certifies. The signatures with parameter names and the prose
come from `src/*.mbt`. Every public type, function and method must be filed in
a band below, and the rendered page is checked against the same interface file
before it is written.
"""

from __future__ import annotations

import html
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src"
PAGE = ROOT / "docs" / "api.html"
TEMPLATE = ROOT / "scripts" / "api.template.html"

DECL = re.compile(
    r"^(?:pub(?:\((?:all|open)\))?\s+(fn|let|struct|enum|suberror)|(struct))\s+"
    r"([A-Za-z_]\w*(?:::[A-Za-z_]\w*)?)"
)

BANDS = [
    (
        "message",
        "Messages and header",
        "A message is a header and four sections. These are the values and the "
        "methods that build, encode and decode one.",
        [
            "Message",
            "Message::query",
            "Message::decode",
            "Message::encode",
            "Header",
            "Header::query",
            "Question",
            "Question::new",
            "Opcode",
            "Opcode::to_int",
            "Opcode::from_int",
            "RCode",
            "RCode::to_int",
            "RCode::from_int",
        ],
    ),
    (
        "names",
        "Names and compression",
        "Domain names are stored as wire-safe labels. Encoding reuses earlier "
        "suffixes through backward pointers, and decoding refuses any pointer "
        "that moves forward or repeats a hop.",
        [
            "Name",
            "Name::root",
            "Name::parse",
            "Name::labels",
            "Name::to_ascii",
            "Name::wire_len",
            "Name::encode",
            "NameCompressor",
            "NameCompressor::new",
            "decode_name",
        ],
    ),
    (
        "records",
        "Records and RDATA",
        "Resource records carry a typed payload for the record types the wire "
        "codec understands; unrecognised payloads stay intact as `Unknown`.",
        [
            "ResourceRecord",
            "RData",
            "RecordType",
            "RecordType::to_u16",
            "RecordType::from_u16",
            "RecordClass",
            "RecordClass::to_u16",
            "RecordClass::from_u16",
            "EdnsOption",
            "SvcParam",
        ],
    ),
    (
        "limits",
        "Limits and refusals",
        "Every decode checks its bounds before allocating section arrays, and "
        "reports what stopped it as a typed `Refused` value.",
        [
            "Limits",
            "Limits::default",
            "Limits::resolve",
            "Refused",
        ],
    ),
    (
        "framing",
        "Stream framing",
        "DNS over TCP and TLS prefixes each message with a two-byte big-endian "
        "length. The frame decoder accepts arbitrary chunk boundaries.",
        [
            "encode_tcp_frame",
            "TcpFrameDecoder",
            "TcpFrameDecoder::new",
            "TcpFrameDecoder::push",
            "encode_doh_query",
            "decode_doh_query",
            "validate_doq_message",
            "encode_doq_frame",
            "decode_doq_frame",
        ],
    ),
    (
        "edns-svcb",
        "EDNS0, SVCB, and ECH",
        "Typed views and encoders for EDNS0 options (ECS, DNS Cookie, Padding, "
        "Extended DNS Errors) and SVCB/HTTPS parameters including ALPN and ECH.",
        [
            "EcsOption",
            "EcsOption::new",
            "DnsCookie",
            "DnsCookie::new",
            "ExtendedDnsError",
            "EdnsView",
            "EdnsView::encode_option",
            "EdnsOption::decode_view",
            "pad_length_to_block",
            "SvcParamView",
            "SvcParamView::encode_param",
            "SvcParam::decode_view",
            "extract_alpn",
            "extract_ech",
        ],
    ),
    (
        "zone-hosts-tsig",
        "Zone files, hosts, and TSIG",
        "Master zone file parsing and formatting, local hosts and resolv.conf "
        "tables, RFC 2136 dynamic updates, and HMAC TSIG authentication.",
        [
            "parse_zone",
            "ResourceRecord::to_zone_string",
            "HostsTable",
            "HostsTable::parse",
            "HostsTable::lookup",
            "HostsTable::lookup_addr",
            "ResolvConf",
            "ResolvConf::default",
            "ResolvConf::parse",
            "ResolvConf::expand_names",
            "TsigAlg",
            "TsigAlg::to_name",
            "sign_tsig",
            "verify_tsig",
            "update_message",
            "update_add_rr",
            "update_delete_rrset",
        ],
    ),
]


# ——— what the sources say ———————————————————————————————————————————


def source_files():
    for path in sorted(SOURCE.glob("*.mbt")):
        if path.name.endswith(("_test.mbt", "_wbtest.mbt")):
            continue
        yield path


def trailing_comment(line: str) -> str:
    """Text after `//` on a declaration line, outside any string or backtick."""
    in_string = False
    in_code = False
    i = 0
    while i < len(line) - 1:
        ch = line[i]
        if ch == "`":
            in_code = not in_code
        elif ch == '"' and not in_code and (i == 0 or line[i - 1] != "\\"):
            in_string = not in_string
        elif not in_string and not in_code and line[i : i + 2] == "//":
            return line[i + 2 :].strip()
        i += 1
    return ""


def member_name(line: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith(("//", "}", "{")):
        return None
    pick = re.match(r"^([A-Za-z_]\w*)\s*(?::|\(|$)", stripped)
    return pick.group(1) if pick else None


def written() -> tuple[dict[str, str], dict[str, str]]:
    docs: dict[str, str] = {}
    sigs: dict[str, str] = {}

    for path in source_files():
        lines = path.read_text(encoding="utf-8").splitlines()
        pending: list[str] = []
        index = 0
        block_kind = None
        block_name = None
        block_member_pending: list[str] = []
        open_member = None
        open_depth = 0

        while index < len(lines):
            line = lines[index]
            stripped = line.strip()

            if block_kind is not None:
                if open_member is not None:
                    open_depth += line.count("(") - line.count(")")
                    if open_depth <= 0 and block_name:
                        note = trailing_comment(line)
                        if note:
                            docs[f"{block_name}.{open_member}"] = note
                        open_member = None
                    index += 1
                    continue
                if stripped == "}":
                    block_kind = None
                    block_name = None
                    block_member_pending = []
                    pending = []
                    index += 1
                    continue
                if stripped.startswith("///") and stripped != "///|":
                    block_member_pending.append(stripped[3:].strip())
                    index += 1
                    continue
                if stripped.startswith("#") or not stripped:
                    index += 1
                    continue
                if stripped.startswith("//"):
                    index += 1
                    continue
                name = member_name(line)
                if name and block_name:
                    note = ""
                    if block_member_pending:
                        note = " ".join(block_member_pending).strip()
                        block_member_pending = []
                    if not note:
                        note = trailing_comment(line)
                    if note:
                        docs[f"{block_name}.{name}"] = note
                    depth = line.count("(") - line.count(")")
                    if depth > 0:
                        open_member = name
                        open_depth = depth
                index += 1
                continue

            if stripped == "///|":
                pending = []
                index += 1
                continue
            if stripped.startswith("///"):
                pending.append(stripped[3:].strip())
                index += 1
                continue
            if stripped.startswith("#"):
                index += 1
                continue

            match = DECL.match(line)
            if match:
                kind = match.group(1) or match.group(2)
                name = match.group(3)
                if pending:
                    docs[name] = "\n".join(pending).strip()
                    pending = []
                if kind == "fn":
                    parts: list[str] = []
                    while index < len(lines):
                        parts.append(lines[index].strip())
                        if lines[index].rstrip().endswith("{"):
                            index += 1
                            break
                        index += 1
                    text = " ".join(parts)
                    text = re.sub(r"\s*\{$", "", text)
                    sigs[name] = re.sub(r"\s+", " ", text)
                    continue
                if kind in ("struct", "enum", "suberror") and stripped.endswith("{"):
                    block_kind = kind
                    block_name = name
                    block_member_pending = []
                pending = []
                index += 1
                continue

            pending = []
            index += 1

    return docs, sigs


# ——— what the interface file says is public —————————————————————————


def interface() -> list[dict]:
    items: list[dict] = []
    block: dict | None = None

    for line in (SOURCE / "pkg.generated.mbti").read_text(encoding="utf-8").splitlines():
        if block is not None:
            if line.startswith("}"):
                items.append(block)
                block = None
            elif line.strip() and not line.strip().startswith("//"):
                block["members"].append(line.strip())
            continue

        match = re.match(r"pub(?:\(all\))?\s+(struct|enum|suberror)\s+(\w+)", line)
        if match:
            block = {
                "kind": match.group(1),
                "name": match.group(2),
                "sig": line.strip(),
                "members": [],
            }
            if not line.rstrip().endswith("{"):
                items.append(block)
                block = None
            continue

        match = re.match(r"^type (\w+)\s*$", line)
        if match:
            items.append(
                {
                    "kind": "struct",
                    "name": match.group(1),
                    "sig": f"type {match.group(1)}",
                    "members": [],
                }
            )
            continue

        match = re.match(r"pub fn (\w+)::(\w+)", line)
        if match:
            items.append(
                {
                    "kind": "method",
                    "name": match.group(2),
                    "owner": match.group(1),
                    "sig": line.strip(),
                }
            )
            continue

        match = re.match(r"pub fn (\w+)", line)
        if match:
            items.append({"kind": "fn", "name": match.group(1), "sig": line.strip()})
            continue
    return items


# ——— rendering ——————————————————————————————————————————————————————


def inline(text: str) -> str:
    body = html.escape(" ".join(text.split()), quote=False)
    body = re.sub(r"`([^`]+)`", r"<code>\1</code>", body)
    return body


def prose(text: str) -> str:
    if not text or not text.strip():
        return ""
    out: list[str] = []
    for paragraph in re.split(r"\n\s*\n", text.strip()):
        lines = [line.strip() for line in paragraph.splitlines() if line.strip()]
        if lines:
            out.append(f"<p>{inline(' '.join(lines))}</p>")
    return "\n".join(out)


def anchor(name: str) -> str:
    return name.replace("::", "-")


def key_of(item: dict) -> str:
    if item["kind"] == "method":
        return f'{item["owner"]}::{item["name"]}'
    return item["name"]


def sig_of(item: dict, sigs: dict[str, str]) -> str:
    key = key_of(item)
    text = sigs.get(key, item["sig"])
    return f'<pre class="api-sig"><code>{html.escape(text, quote=False)}</code></pre>'


def render_members(item: dict, docs: dict[str, str]) -> str:
    if item["kind"] not in ("struct", "enum", "suberror"):
        return ""
    if not item["members"]:
        if item["kind"] == "struct" and item["sig"].startswith("pub struct"):
            return '<p class="api-opaque">Opaque handle; construct it with the methods above.</p>'
        return ""
    rows: list[str] = []
    for member in item["members"]:
        field = re.split(r"[(\s:~]", member, maxsplit=1)[0]
        note = docs.get(f'{item["name"]}.{field}', "")
        note_html = f'<span class="api-note">{inline(note)}</span>' if note else ""
        rows.append(
            f'<li><code class="api-member">{html.escape(member, quote=False)}</code>{note_html}</li>'
        )
    return '<ul class="api-members">' + "".join(rows) + "</ul>"


def render_entry(item: dict, docs: dict[str, str], sigs: dict[str, str]) -> str:
    key = key_of(item)
    name = key
    kind = item["kind"]
    classes = f"api-entry api-{kind}"
    if kind == "method":
        classes += " api-method-entry"
    lines = [f'<article class="{classes}" id="{anchor(key)}">']
    lines.append(
        f'<header class="api-entry-head"><span class="api-kind">{kind}</span>'
        f'<h3 class="api-name">{html.escape(name)}</h3></header>'
    )
    lines.append(sig_of(item, sigs))
    body = prose(docs.get(key, ""))
    if body:
        lines.append(body)
    lines.append(render_members(item, docs))
    lines.append("</article>")
    return "\n".join(lines)


def render() -> str:
    docs, sigs = written()
    items = interface()
    table = {key_of(item): item for item in items}

    placed: set[str] = set()
    nav_parts: list[str] = []
    body_parts: list[str] = []
    total = 0
    for ident, title, blurb, names in BANDS:
        nav_parts.append(f'<div class="api-band-link"><a class="api-band-title" href="#band-{ident}">{html.escape(title)}</a><ul>')
        body_parts.append(f'<section class="api-band" id="band-{ident}" data-band>')
        body_parts.append(
            f'<header class="api-band-head"><span class="api-band-rule"></span>'
            f'<h2>{html.escape(title)}</h2><p>{inline(blurb)}</p></header>'
        )
        for name in names:
            item = table.get(name)
            if item is None:
                sys.exit(f"gen_api: {name} is filed in a band but not in pkg.generated.mbti")
            if name in placed:
                sys.exit(f"gen_api: {name} is filed twice")
            placed.add(name)
            total += 1
            nav_parts.append(f'<li><a href="#{anchor(name)}" data-api-link>{html.escape(name)}</a></li>')
            body_parts.append(render_entry(item, docs, sigs))
        nav_parts.append("</ul></div>")
        body_parts.append("</section>")

    stray = sorted(set(table) - placed)
    if stray:
        sys.exit("gen_api: public items missing from BANDS: " + ", ".join(stray))

    page = TEMPLATE.read_text(encoding="utf-8")
    page = page.replace("<!-- nav -->", "\n".join(nav_parts))
    page = page.replace("<!-- body -->", "\n".join(body_parts))
    page = page.replace("<!-- total -->", str(total))
    check_complete(page, table)
    return page


def check_complete(page: str, table: dict[str, dict]) -> None:
    missing = [
        key
        for key, item in table.items()
        if f'id="{anchor(key)}"' not in page
    ]
    if missing:
        sys.exit("gen_api: the page has no entry for " + ", ".join(sorted(missing)))


def main() -> None:
    page = render()
    if "--check" in sys.argv[1:]:
        if not PAGE.exists() or PAGE.read_text(encoding="utf-8") != page:
            sys.exit("docs/api.html is out of date; run python3 scripts/gen_api.py")
        print("docs/api.html is up to date")
        return
    PAGE.parent.mkdir(parents=True, exist_ok=True)
    PAGE.write_text(page, encoding="utf-8", newline="\n")
    print(f"docs/api.html written, {len(page.splitlines())} lines")


if __name__ == "__main__":
    main()
