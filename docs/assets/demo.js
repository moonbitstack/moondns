// Workbench controller. Compose actions call the compiled MoonBit exports;
// this file only renders the JSON they return and draws the tape arcs.

const engineReady = (async () => {
  try {
    return await import("../engine/moondns.js");
  } catch (err) {
    return null;
  }
})();

const $ = (id) => document.getElementById(id);

const el = {
  verdict: $("verdict"),
  meters: $("meters"),
  hexGrid: $("hex-grid"),
  arcs: $("arcs"),
  tapeWrap: $("tape-wrap"),
  cursor: $("cursor-read"),
  wireHex: $("wire-hex"),
  tcpHex: $("tcp-hex"),
  flagWord: $("flag-word"),
  flagGroups: $("flag-groups"),
  flagLegend: $("flag-legend"),
  pointerCount: $("pointer-count"),
  pointerList: $("pointer-list"),
  ledgerSummary: $("ledger-summary"),
  ledgerBody: $("ledger-body"),
  refusal: $("refusal"),
  refusalKind: $("refusal-kind"),
  refusalTitle: $("refusal-title"),
  refusalFields: $("refusal-fields"),
  refusalDetail: $("refusal-detail"),
  rawHex: $("a-hex"),
};

const state = {
  mode: "query",
  perRow: 16,
  result: null,
  picked: null,
  transient: new Set(),
};

const KIND_VARS = {
  "header-id": "--tok-id",
  "header-flags": "--tok-flags",
  "header-count": "--tok-count",
  "name-len": "--tok-name-len",
  "name-label": "--tok-name-label",
  "name-root": "--tok-root",
  pointer: "--tok-pointer",
  "question-type": "--tok-question",
  "question-class": "--tok-question",
  "rr-type": "--tok-answer",
  "rr-class": "--tok-authority",
  "rr-ttl": "--tok-additional",
  "rr-rdlength": "--tok-id",
  "rr-rdata": "--tok-rdata",
  "name-bad": "--tok-error",
  truncated: "--tok-error",
  trailing: "--tok-error",
};

function hex4(value) {
  return "0x" + (value >>> 0).toString(16).padStart(4, "0");
}

function pad2(value) {
  return value.toString(16).padStart(2, "0");
}

function spacedHex(hex) {
  return (hex.match(/../g) || []).join(" ");
}

function bytesOf(hex) {
  return (hex.match(/../g) || []).map((pair) => parseInt(pair, 16));
}

function byteTokens(result) {
  const length = result.length || 0;
  const map = new Array(length).fill(null);
  const tokens = (result.layout && result.layout.tokens) || [];
  for (const token of tokens) {
    for (let i = token.start; i < token.end && i < length; i++) {
      map[i] = token;
    }
  }
  return map;
}

function clearTransient() {
  document.querySelectorAll(".byte.is-focus, .byte.is-group, .arc.is-hot, .record.is-hot, .pointer-row.is-hot, .bit.is-hot").forEach((node) => {
    node.classList.remove("is-focus", "is-group", "is-hot");
  });
  state.transient.clear();
}

function clearPicked() {
  document.querySelectorAll(".byte.is-picked").forEach((node) => node.classList.remove("is-picked"));
  state.picked = null;
}

function renderMeters(result) {
  el.meters.textContent = "";
  const add = (label, value) => {
    const box = document.createElement("div");
    box.className = "meter";
    const span = document.createElement("span");
    span.textContent = label;
    const b = document.createElement("b");
    b.textContent = value;
    box.append(span, b);
    el.meters.append(box);
  };
  add("bytes", String(result.length || 0));
  if (result.ok) {
    add("saved by pointers", String(result.saved || 0));
    add("tcp frame", String(result.tcpLength || 0));
    add(
      "sections",
      `${result.questions.length}/${result.answers.length}/${result.authorities.length}/${result.additionals.length}`
    );
  } else {
    add("verdict", "refused");
  }
}

function renderTape(result) {
  const bytes = bytesOf(result.wire || "");
  const meta = byteTokens(result);
  const highlight = new Set(
    ((result.error && result.error.highlight) || []).filter((n) => Number.isInteger(n))
  );
  const perRow = state.perRow;
  el.hexGrid.classList.toggle("cols-16", perRow === 16);
  el.hexGrid.classList.toggle("cols-8", perRow === 8);
  el.hexGrid.textContent = "";
  const frag = document.createDocumentFragment();

  for (let start = 0; start < bytes.length; start += perRow) {
    const row = document.createElement("div");
    row.className = "hex-row";
    const offset = document.createElement("span");
    offset.className = "hex-off";
    offset.textContent = start.toString(16).padStart(4, "0");
    row.append(offset);
    for (let i = start; i < Math.min(start + perRow, bytes.length); i++) {
      const token = meta[i];
      const cell = document.createElement("span");
      cell.className = "byte";
      cell.dataset.offset = String(i);
      cell.dataset.kind = token ? token.kind : "raw";
      if (token) {
        cell.dataset.group = token.group || "";
        cell.title = `${hex4(i)} ${token.label}`;
        if (KIND_VARS[token.kind]) cell.style.setProperty("--tok", "var(" + KIND_VARS[token.kind] + ")");
      } else {
        cell.title = `${hex4(i)} raw byte`;
      }
      cell.textContent = pad2(bytes[i]);
      if (highlight.has(i)) cell.classList.add("is-error");
      row.append(cell);
    }
    frag.append(row);
  }
  el.hexGrid.append(frag);
  state.picked = null;

  if (bytes.length === 0) {
    const empty = document.createElement("p");
    empty.className = "pointer-empty";
    empty.textContent = "No bytes to show. Enter hexadecimal pairs, for example 12 34 01 00.";
    el.hexGrid.append(empty);
  }
  el.wireHex.textContent = result.wire ? spacedHex(result.wire) : "-";
  el.tcpHex.textContent = result.tcpHex
    ? "len " + spacedHex(result.tcpHex.slice(0, 4)) + " | " + spacedHex(result.tcpHex.slice(4))
    : "-";
  state.meta = meta;
}

function drawArcs() {
  const result = state.result;
  el.arcs.textContent = "";
  el.arcs.style.left = el.hexGrid.offsetLeft + "px";
  el.arcs.style.top = el.hexGrid.offsetTop + "px";
  el.arcs.setAttribute("width", el.hexGrid.offsetWidth);
  el.arcs.setAttribute("height", el.hexGrid.offsetHeight);
  el.arcs.setAttribute("viewBox", `0 0 ${el.hexGrid.offsetWidth} ${el.hexGrid.offsetHeight}`);
  if (!result || !result.ok || !result.layout || !result.layout.pointers.length) return;

  const gridRect = el.hexGrid.getBoundingClientRect();
  const centerOf = (offset) => {
    const cell = el.hexGrid.querySelector(`.byte[data-offset="${offset}"]`);
    if (!cell) return null;
    const rect = cell.getBoundingClientRect();
    return {
      x: rect.left - gridRect.left + rect.width / 2,
      y: rect.top - gridRect.top + rect.height / 2,
    };
  };
  const ns = "http://www.w3.org/2000/svg";
  for (const pointer of result.layout.pointers) {
    const from = centerOf(pointer.at);
    const to = centerOf(pointer.target);
    if (!from || !to) continue;
    const path = document.createElementNS(ns, "path");
    const lift = Math.max(20, Math.abs(from.x - to.x) * 0.14 + 14);
    const top = Math.min(from.y, to.y) - lift;
    path.setAttribute(
      "d",
      `M ${from.x} ${from.y} C ${from.x} ${top}, ${to.x} ${top}, ${to.x} ${to.y}`
    );
    path.dataset.at = String(pointer.at);
    el.arcs.append(path);
  }
}

function renderFlags(result) {
  el.flagGroups.textContent = "";
  if (!result.ok || !result.header) {
    el.flagWord.textContent = "flags unavailable";
    el.flagLegend.hidden = true;
    const note = document.createElement("p");
    note.className = "pointer-empty";
    note.textContent = "No complete 12-byte header to decode: read the refusal above.";
    el.flagGroups.append(note);
    return;
  }
  el.flagLegend.hidden = false;
  const header = result.header;
  el.flagWord.textContent = "flags " + hex4(header.flagsWord);
  const byBit = {};
  for (const bit of header.flagBits) byBit[bit.bit] = bit;
  const groups = [
    { name: "QR", bits: [15] },
    { name: "Opcode", bits: [14, 13, 12, 11] },
    { name: "Flags", bits: [10, 9, 8, 7, 6, 5, 4] },
    { name: "RCODE", bits: [3, 2, 1, 0] },
  ];
  const shortName = (bit) => {
    const n = bit.name;
    return n
      .replace("Opcode ", "op")
      .replace("RCODE ", "rc");
  };
  for (const group of groups) {
    const wrap = document.createElement("div");
    wrap.className = "flag-group";
    const label = document.createElement("span");
    label.className = "flag-group-name";
    label.textContent = group.name;
    const inner = document.createElement("div");
    inner.className = "flag-group-inner";
    for (const bitIndex of group.bits) {
      const bit = byBit[bitIndex];
      if (!bit) continue;
      const cell = document.createElement("span");
      cell.className = "bit" + (bit.value ? " on" : "") + (bit.byte === 2 ? " is-byte-2" : " is-byte-3");
      cell.dataset.byte = String(bit.byte);
      cell.dataset.bit = String(bit.bit);
      cell.title = `bit ${bit.bit} ${bit.name} = ${bit.value ? 1 : 0} (byte ${bit.byte})`;
      const name = document.createElement("i");
      name.textContent = shortName(bit);
      const value = document.createElement("b");
      value.textContent = bit.value ? "1" : "0";
      const hole = document.createElement("span");
      hole.className = "hole";
      cell.append(name, value, hole);
      inner.append(cell);
    }
    wrap.append(label, inner);
    el.flagGroups.append(wrap);
  }
}

function renderPointers(result) {
  el.pointerList.textContent = "";
  const pointers = (result.ok && result.layout && result.layout.pointers) || [];
  el.pointerCount.textContent = pointers.length + (pointers.length === 1 ? " pointer" : " pointers");
  if (!pointers.length) {
    const empty = document.createElement("p");
    empty.className = "pointer-empty";
    empty.textContent = result.ok
      ? "No compression pointers in this message. Encode a response with repeated suffixes to see them."
      : "No pointer path: the decoder refused this wire before resolving its name.";
    el.pointerList.append(empty);
    return;
  }
  for (const pointer of pointers) {
    const row = document.createElement("button");
    row.type = "button";
    row.className = "pointer-row";
    row.dataset.at = String(pointer.at);
    const at = document.createElement("span");
    at.className = "p-at";
    at.textContent = "at " + hex4(pointer.at);
    const arrow = document.createElement("span");
    arrow.textContent = "-> " + hex4(pointer.target);
    const chain = document.createElement("span");
    chain.className = "p-chain";
    chain.textContent =
      (pointer.group ? pointer.group + " · " : "") +
      "chain " +
      pointer.chain.map(hex4).join(" -> ") +
      " · " +
      (pointer.chain.length - 1) +
      (pointer.chain.length === 2 ? " hop" : " hops");
    row.append(at, arrow, chain);
    el.pointerList.append(row);
  }
}

function rdataLine(rdata) {
  if (!rdata) return "";
  if (rdata.kind === "Unknown") {
    return `Unknown type ${rdata.rtype} · ${rdata.hex}`;
  }
  if (rdata.kind === "OPT") {
    const opts = (rdata.options || []).map((o) => `code ${o.code}: ${o.hex}`).join(", ");
    return `${rdata.text}${opts ? " · options " + opts : ""}`;
  }
  return rdata.text || rdata.kind;
}

function recordRow(group, tag, head, data) {
  const row = document.createElement("div");
  row.className = "record";
  row.dataset.group = group;
  const headLine = document.createElement("div");
  headLine.className = "record-head";
  const tagEl = document.createElement("span");
  tagEl.className = "rec-tag";
  tagEl.textContent = tag;
  const nameEl = document.createElement("span");
  nameEl.className = "rec-name";
  nameEl.textContent = head.name;
  const typeEl = document.createElement("span");
  typeEl.className = "rec-type";
  typeEl.textContent = head.type;
  const metaEl = document.createElement("span");
  metaEl.className = "rec-meta";
  metaEl.textContent = head.meta;
  headLine.append(tagEl, nameEl, typeEl, metaEl);
  const dataLine = document.createElement("div");
  dataLine.className = "rec-data";
  dataLine.textContent = data;
  row.append(headLine, dataLine);
  return row;
}

function renderLedger(result) {
  el.ledgerBody.textContent = "";
  if (!result.ok) {
    el.ledgerSummary.textContent = "nothing decoded";
    const empty = document.createElement("p");
    empty.className = "pointer-empty";
    empty.textContent = "The decoder refused this wire. The refusal panel below lists the exact variant and fields.";
    el.ledgerBody.append(empty);
    return;
  }
  el.ledgerSummary.textContent =
    `${result.questions.length} question · ${result.answers.length} answer · ` +
    `${result.authorities.length} authority · ${result.additionals.length} additional`;

  const section = (title, list, prefix, build) => {
    if (!list.length) return;
    const wrap = document.createElement("section");
    wrap.className = "ledger-section";
    const heading = document.createElement("p");
    heading.className = "ledger-section-title";
    heading.textContent = title + " (" + list.length + ")";
    wrap.append(heading);
    list.forEach((item, index) => {
      wrap.append(build(item, prefix + index));
    });
    el.ledgerBody.append(wrap);
  };

  section("Questions", result.questions, "q", (q, group) => {
    const classText = q.unicast ? q.class + " + QU" : q.class;
    const row = document.createElement("div");
    row.className = "record";
    row.dataset.group = group;
    const headLine = document.createElement("div");
    headLine.className = "record-head";
    const tagEl = document.createElement("span");
    tagEl.className = "rec-tag";
    tagEl.textContent = group;
    const nameEl = document.createElement("span");
    nameEl.className = "rec-name";
    nameEl.textContent = q.name;
    const typeEl = document.createElement("span");
    typeEl.className = "rec-type";
    typeEl.textContent = q.type;
    const metaEl = document.createElement("span");
    metaEl.className = "rec-meta";
    metaEl.textContent = `class ${classText} · type ${q.typeCode}`;
    headLine.append(tagEl, nameEl, typeEl, metaEl);
    const dataLine = document.createElement("div");
    dataLine.className = "rec-data";
    dataLine.textContent = "question · " + q.name;
    row.append(headLine, dataLine);
    return row;
  });

  const recordBuilder = (item, group) => {
    const classText = item.cacheFlush ? item.class + " + cache-flush" : item.class;
    return recordRow(
      group,
      group,
      {
        name: item.name,
        type: item.type,
        meta: `class ${classText} · ttl ${item.ttl} s · ${item.rdata.kind}`,
      },
      rdataLine(item.rdata)
    );
  };
  section("Answers", result.answers, "a", recordBuilder);
  section("Authorities", result.authorities, "ns", recordBuilder);
  section("Additionals", result.additionals, "ar", recordBuilder);

  if (!el.ledgerBody.childElementCount) {
    const empty = document.createElement("p");
    empty.className = "pointer-empty";
    empty.textContent = "An empty message: a header with no sections.";
    el.ledgerBody.append(empty);
  }
}

function renderRefusal(result) {
  if (result.ok || !result.error) {
    el.refusal.hidden = true;
    return;
  }
  el.refusal.hidden = false;
  el.refusalKind.textContent = result.error.kind || "Refused";
  el.refusalTitle.textContent = result.error.title || "The decoder refused this wire.";
  el.refusalFields.textContent = "";
  const fields = result.error.fields || {};
  for (const [key, value] of Object.entries(fields)) {
    const span = document.createElement("span");
    const b = document.createElement("b");
    b.textContent = key + ":";
    span.append(b, " " + value);
    el.refusalFields.append(span);
  }
  el.refusalDetail.textContent = result.error.detail || "";
}

function paint(result) {
  clearTransient();
  state.result = result;
  const ok = Boolean(result.ok);
  el.verdict.textContent = ok ? "Decoded" : "Refused";
  el.verdict.classList.toggle("is-refused", !ok);
  el.verdict.classList.toggle("is-idle", false);
  el.cursor.textContent = ok
    ? "Hover a byte to read its field"
    : "Hover a byte, or read the refusal below";
  renderMeters(result);
  renderTape(result);
  renderFlags(result);
  renderPointers(result);
  renderLedger(result);
  renderRefusal(result);
  requestAnimationFrame(drawArcs);
}

function engineMissing() {
  el.verdict.textContent = "Engine offline";
  el.verdict.classList.remove("is-idle");
  el.verdict.classList.add("is-refused");
  el.cursor.textContent =
    "docs/engine/moondns.js is built by the Docs workflow; run the workbench build before opening this page.";
}

async function fromEngine(name, arg) {
  const engine = await engineReady;
  if (!engine) {
    engineMissing();
    return;
  }
  let result;
  try {
    result = JSON.parse(engine[name](arg));
  } catch (err) {
    result = {
      ok: false,
      wire: "",
      length: 0,
      error: { kind: "Thrown", title: "The engine stopped unexpectedly.", detail: String(err), fields: {}, highlight: [] },
      layout: { tokens: [], pointers: [] },
    };
  }
  paint(result);
}

function readHexId(id, fallback) {
  const raw = $(id).value.trim().replace(/^0x/i, "");
  const value = parseInt(raw || fallback, 16);
  return Number.isFinite(value) ? value & 0xffff : fallback;
}

function readInt(id, fallback) {
  const value = parseInt($(id).value, 10);
  return Number.isFinite(value) ? value : fallback;
}

function switchOn(id) {
  return $(id).getAttribute("aria-checked") === "true";
}

function selectedKey(containerId) {
  const active = $(containerId).querySelector('[aria-pressed="true"]');
  return active ? active.getAttribute("data-key") : "";
}

function runQuery() {
  const spec = {
    id: readHexId("q-id", 0x1337),
    name: $("q-name").value.trim() || "www.example.com",
    type: selectedKey("q-type") || "A",
    rd: switchOn("q-rd"),
    edns: switchOn("q-edns"),
    udpSize: readInt("q-udp", 1232) & 0xffff,
    compress: switchOn("q-compress"),
  };
  fromEngine("query", JSON.stringify(spec));
}

function runResponse() {
  const spec = {
    id: readHexId("r-id", 0xabcd),
    kind: selectedKey("r-kind") || "A",
    name: $("r-name").value.trim() || "www.example.com",
    edns: switchOn("r-edns"),
    compress: switchOn("r-compress"),
    udpSize: readInt("r-udp", 1232) & 0xffff,
  };
  fromEngine("response", JSON.stringify(spec));
}

function wireTextFor(result) {
  return spacedHex(result.wire || "");
}

async function runAttackPreset(kind) {
  const engine = await engineReady;
  if (!engine) {
    engineMissing();
    return;
  }
  const result = JSON.parse(engine.attack(kind));
  el.rawHex.value = wireTextFor(result);
  paint(result);
}

async function runRawHex() {
  const engine = await engineReady;
  if (!engine) {
    engineMissing();
    return;
  }
  const result = JSON.parse(engine.analyze(el.rawHex.value));
  if (result.ok || result.wire) {
    const wire = wireTextFor(result);
    if (wire) el.rawHex.value = wire;
  }
  paint(result);
}

function bindSwitch(id) {
  const button = $(id);
  button.addEventListener("click", () => {
    button.setAttribute("aria-checked", button.getAttribute("aria-checked") === "true" ? "false" : "true");
    if (state.mode === "query") runQuery();
    else if (state.mode === "response") runResponse();
  });
}

function bindGroup(containerId, onChange) {
  const group = $(containerId);
  group.addEventListener("click", (event) => {
    const button = event.target.closest("[data-key]");
    if (!button) return;
    group.querySelectorAll("[data-key]").forEach((node) => {
      node.setAttribute("aria-pressed", node === button ? "true" : "false");
    });
    if (onChange) onChange(button.getAttribute("data-key"));
  });
}

function bindMode() {
  document.querySelectorAll(".tab[data-mode]").forEach((tab) => {
    tab.addEventListener("click", () => {
      const mode = tab.getAttribute("data-mode");
      state.mode = mode;
      document.querySelectorAll(".tab[data-mode]").forEach((node) => {
        node.setAttribute("aria-selected", node === tab ? "true" : "false");
      });
      ["query", "response", "attack"].forEach((name) => {
        $("panel-" + name).hidden = name !== mode;
      });
      if (mode === "query") runQuery();
      else if (mode === "response") runResponse();
      else runAttackPreset("loop");
    });
  });
}

function bindTapeHover() {
  el.hexGrid.addEventListener("pointerover", (event) => {
    const cell = event.target.closest(".byte");
    if (!cell) return;
    clearTransient();
    const offset = Number(cell.dataset.offset);
    const token = state.meta && state.meta[offset];
    const group = cell.dataset.group;
    el.cursor.textContent = token
      ? `${hex4(offset)} · ${token.field} · ${token.label}`
      : `${hex4(offset)} · raw byte`;
    cell.classList.add("is-focus");
    if (token && group) {
      el.hexGrid.querySelectorAll('.byte[data-group="' + group + '"]').forEach((node) => {
        node.classList.add("is-group");
      });
    }
    if (token && token.kind === "pointer" && token.start !== undefined) {
      const arc = el.arcs.querySelector('path[data-at="' + token.start + '"]');
      if (arc) arc.classList.add("is-hot");
    }
  });
  el.hexGrid.addEventListener("pointerout", (event) => {
    if (event.relatedTarget && el.hexGrid.contains(event.relatedTarget)) return;
    if (state.picked === null) {
      clearTransient();
      if (state.result && state.result.ok) el.cursor.textContent = "Hover a byte to read its field";
    }
  });
  el.hexGrid.addEventListener("click", (event) => {
    const cell = event.target.closest(".byte");
    if (!cell) return;
    const offset = Number(cell.dataset.offset);
    if (state.picked === offset) {
      clearPicked();
      clearTransient();
      return;
    }
    clearPicked();
    state.picked = offset;
    cell.classList.add("is-picked");
    const token = state.meta && state.meta[offset];
    if (token) {
      el.cursor.textContent = `${hex4(offset)} · ${token.field} · ${token.label} (pinned)`;
    }
  });
}

function bindLedgerHover() {
  el.ledgerBody.addEventListener("pointerover", (event) => {
    const row = event.target.closest(".record");
    if (!row) return;
    clearTransient();
    const group = row.dataset.group;
    row.classList.add("is-hot");
    el.hexGrid.querySelectorAll('.byte[data-group="' + group + '"]').forEach((node) => {
      node.classList.add("is-group");
    });
  });
  el.ledgerBody.addEventListener("pointerout", (event) => {
    if (event.relatedTarget && el.ledgerBody.contains(event.relatedTarget)) return;
    if (state.picked === null) clearTransient();
  });
}

function bindPointerHover() {
  const hot = (row) => {
    clearTransient();
    const at = Number(row.dataset.at);
    const arc = el.arcs.querySelector('path[data-at="' + at + '"]');
    if (arc) arc.classList.add("is-hot");
    row.classList.add("is-hot");
    const source = el.hexGrid.querySelector('.byte[data-offset="' + at + '"]');
    if (source) source.classList.add("is-group");
    const tokens = (state.result && state.result.layout && state.result.layout.tokens) || [];
    for (const token of tokens) {
      if (token.kind === "pointer" && token.start === at && token.group) {
        el.hexGrid.querySelectorAll('.byte[data-group="' + token.group + '"]').forEach((node) => {
          node.classList.add("is-group");
        });
      }
    }
    const text = row.textContent.replace(/\s+/g, " ").trim();
    if (state.picked === null) el.cursor.textContent = text;
  };
  el.pointerList.addEventListener("pointerover", (event) => {
    const row = event.target.closest(".pointer-row");
    if (row) hot(row);
  });
  el.pointerList.addEventListener("pointerout", (event) => {
    if (event.relatedTarget && el.pointerList.contains(event.relatedTarget)) return;
    if (state.picked === null) {
      clearTransient();
      if (state.result && state.result.ok) el.cursor.textContent = "Hover a byte to read its field";
    }
  });
  el.pointerList.addEventListener("focusin", (event) => {
    const row = event.target.closest(".pointer-row");
    if (row) hot(row);
  });
  el.pointerList.addEventListener("focusout", () => {
    if (state.picked === null) clearTransient();
  });
}

function bindFlagHover() {
  const hot = (bit) => {
    clearTransient();
    const byte = bit.dataset.byte;
    bit.classList.add("is-hot");
    el.hexGrid.querySelectorAll('.byte[data-offset="' + byte + '"]').forEach((node) => {
      node.classList.add("is-group");
    });
    if (state.picked === null) {
      const token = state.meta && state.meta[Number(byte)];
      el.cursor.textContent = `byte ${byte} · ${token ? token.label : "flags"} · ${bit.title}`;
    }
  };
  el.flagGroups.addEventListener("pointerover", (event) => {
    const bit = event.target.closest(".bit");
    if (bit) hot(bit);
  });
  el.flagGroups.addEventListener("pointerout", (event) => {
    if (event.relatedTarget && el.flagGroups.contains(event.relatedTarget)) return;
    if (state.picked === null) {
      clearTransient();
      if (state.result && state.result.ok) el.cursor.textContent = "Hover a byte to read its field";
    }
  });
}

function setupResize() {
  let lastPerRow = state.perRow;
  const update = () => {
    const width = window.innerWidth;
    const next = width <= 760 ? 8 : 16;
    if (next === lastPerRow) return;
    lastPerRow = next;
    state.perRow = next;
    if (state.result) {
      renderTape(state.result);
      requestAnimationFrame(drawArcs);
    }
  };
  window.addEventListener("resize", update, { passive: true });
  update();
}

function setup() {
  bindMode();
  bindSwitch("q-rd");
  bindSwitch("q-edns");
  bindSwitch("q-compress");
  bindSwitch("r-edns");
  bindSwitch("r-compress");
  bindGroup("q-type");
  bindGroup("r-kind", (kind) => {
    const defaults = {
      A: "www.example.com",
      AAAA: "www.example.com",
      SRV: "_https._tcp.example.com",
      HTTPS: "example.com",
    };
    $("r-name").value = defaults[kind] || "www.example.com";
    runResponse();
  });
  $("q-run").addEventListener("click", runQuery);
  $("r-run").addEventListener("click", runResponse);
  $("q-name").addEventListener("keydown", (event) => {
    if (event.key === "Enter") runQuery();
  });
  $("r-name").addEventListener("keydown", (event) => {
    if (event.key === "Enter") runResponse();
  });
  $("a-run").addEventListener("click", runRawHex);
  $("a-presets").addEventListener("click", (event) => {
    const button = event.target.closest("[data-attack]");
    if (button) runAttackPreset(button.getAttribute("data-attack"));
  });
  bindTapeHover();
  bindLedgerHover();
  bindPointerHover();
  bindFlagHover();
  setupResize();
  runQuery();
}

setup();
