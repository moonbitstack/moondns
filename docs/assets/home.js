// The home page dispatch desk: builds a query with the compiled library and
// prints its bytes on the mini tape. No protocol logic lives here.
import * as engine from "../engine/moondns.js";

const nameInput = document.getElementById("home-name");
const typeSelect = document.getElementById("home-type");
const ednsButton = document.getElementById("home-edns");
const meta = document.getElementById("home-meta");
const tape = document.getElementById("home-tape");
const cursor = document.getElementById("home-cursor");
const more = document.getElementById("home-more");

const REGISTER = {
  id: document.getElementById("reg-id"),
  flags: document.getElementById("reg-flags"),
  qd: document.getElementById("reg-qd"),
  an: document.getElementById("reg-an"),
  ns: document.getElementById("reg-ns"),
  ar: document.getElementById("reg-ar"),
};

const TOKEN_VARS = {
  "header-id": "--tok-id",
  "header-flags": "--tok-flags",
  "header-count": "--tok-count",
  "name-len": "--tok-name-len",
  "name-label": "--tok-name-label",
  "name-root": "--tok-root",
  "question-type": "--tok-question",
  "question-class": "--tok-question",
  "pointer": "--tok-pointer",
  "rr-type": "--tok-answer",
  "rr-class": "--tok-authority",
  "rr-ttl": "--tok-additional",
  "rr-rdlength": "--tok-id",
  "rr-rdata": "--tok-rdata",
};

const PER_ROW = 8;
const MAX_BYTES = 64;
const RESTING_CURSOR = "Hover a byte to read its field";
let tapeMeta = [];

const hex4 = (value) => "0x" + (value >>> 0).toString(16).padStart(4, "0");
const hex2 = (value) => value.toString(16).padStart(2, "0");

function byteMap(result) {
  const length = result.length || 0;
  const map = new Array(length).fill(null);
  for (const token of (result.layout && result.layout.tokens) || []) {
    for (let i = token.start; i < token.end && i < length; i++) {
      map[i] = token;
    }
  }
  return map;
}

function renderRegister(header) {
  const set = (node, value) => {
    if (node) node.textContent = value;
  };
  if (!header) {
    set(REGISTER.id, "-");
    set(REGISTER.flags, "-");
    set(REGISTER.qd, "-");
    set(REGISTER.an, "-");
    set(REGISTER.ns, "-");
    set(REGISTER.ar, "-");
    return;
  }
  set(REGISTER.id, hex4(header.id));
  set(REGISTER.flags, hex4(header.flagsWord));
  set(REGISTER.qd, String(header.qdcount));
  set(REGISTER.an, String(header.ancount));
  set(REGISTER.ns, String(header.nscount));
  set(REGISTER.ar, String(header.arcount));
}

function render() {
  const spec = {
    id: 0x1337,
    name: nameInput.value.trim() || "www.example.com",
    type: typeSelect.value,
    edns: ednsButton.getAttribute("aria-checked") === "true",
    udpSize: 1232,
    rd: true,
  };
  let result;
  try {
    result = JSON.parse(engine.query(JSON.stringify(spec)));
  } catch (err) {
    meta.textContent = "The compiled engine is not loaded yet.";
    tape.textContent = "";
    tapeMeta = [];
    cursor.textContent = RESTING_CURSOR;
    more.textContent = "";
    renderRegister(null);
    return;
  }
  if (!result.ok) {
    const error = result.error || {};
    meta.innerHTML = "<b>Refused</b> " + (error.kind || "Error") + " &mdash; check the domain name";
    tape.textContent = "";
    tapeMeta = [];
    cursor.textContent = "No tape: the name did not parse.";
    more.textContent = error.detail || "";
    renderRegister(null);
    return;
  }

  const bytes = (result.wire.match(/../g) || []).map((pair) => parseInt(pair, 16));
  const map = byteMap(result);
  tapeMeta = map;
  renderRegister(result.header);

  meta.innerHTML =
    "id <b>" + hex4(result.header.id) + "</b> &middot; " +
    result.questions[0].type + " &middot; <b>" + result.length + "</b> bytes &middot; " +
    "TCP frame <b>" + result.tcpLength + "</b> bytes";

  const limit = Math.min(bytes.length, MAX_BYTES);
  const frag = document.createDocumentFragment();
  for (let start = 0; start < limit; start += PER_ROW) {
    const row = document.createElement("div");
    row.className = "mini-row";
    const offset = document.createElement("span");
    offset.className = "mini-off";
    offset.textContent = hex2(start >> 8) + hex2(start & 0xff);
    row.appendChild(offset);
    const stop = Math.min(start + PER_ROW, limit);
    for (let i = start; i < stop; i++) {
      const token = map[i];
      const span = document.createElement("span");
      span.className = "mini-byte";
      span.dataset.offset = String(i);
      span.textContent = hex2(bytes[i]);
      const kind = token ? token.kind : "raw";
      span.dataset.kind = kind;
      if (token) {
        span.title = hex4(i) + " " + token.label;
        if (TOKEN_VARS[kind]) {
          span.style.setProperty("--tok", "var(" + TOKEN_VARS[kind] + ")");
        }
      } else {
        span.title = hex2(i) + " raw byte";
      }
      row.appendChild(span);
    }
    frag.appendChild(row);
  }
  tape.textContent = "";
  tape.appendChild(frag);
  cursor.textContent = RESTING_CURSOR;
  more.textContent =
    bytes.length > limit
      ? "First " + limit + " of " + bytes.length + " bytes shown; the workbench has the full tape."
      : "Decoded by the compiled module; no DNS logic lives in this page.";
}

tape.addEventListener("pointerover", (event) => {
  const cell = event.target.closest(".mini-byte");
  if (!cell) return;
  const offset = Number(cell.dataset.offset);
  const token = tapeMeta[offset];
  cursor.textContent = token
    ? hex4(offset) + " \u00b7 " + token.field + " \u00b7 " + token.label
    : hex2(offset) + " \u00b7 raw byte";
});
tape.addEventListener("pointerout", (event) => {
  if (event.relatedTarget && tape.contains(event.relatedTarget)) return;
  cursor.textContent = RESTING_CURSOR;
});

ednsButton.addEventListener("click", () => {
  const on = ednsButton.getAttribute("aria-checked") === "true";
  ednsButton.setAttribute("aria-checked", on ? "false" : "true");
  render();
});
nameInput.addEventListener("input", render);
typeSelect.addEventListener("change", render);
render();
