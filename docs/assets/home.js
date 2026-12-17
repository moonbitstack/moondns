// The home page dispatch desk: builds a query with the compiled library and
// prints its bytes on the mini tape. No protocol logic lives here.
import * as engine from "../engine/moondns.js";

const nameInput = document.getElementById("home-name");
const typeSelect = document.getElementById("home-type");
const ednsButton = document.getElementById("home-edns");
const meta = document.getElementById("home-meta");
const tape = document.getElementById("home-tape");
const more = document.getElementById("home-more");


function byteMap(result) {
  const map = new Array(result.length || 0).fill(null);
  const tokens = (result.layout && result.layout.tokens) || [];
  for (const token of tokens) {
    for (let i = token.start; i < token.end && i < map.length; i++) {
      map[i] = token;
    }
  }
  return map;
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
    more.textContent = "";
    return;
  }
  if (!result.ok) {
    const error = result.error || {};
    meta.innerHTML =
      "<b>Refused</b> " +
      (error.kind || "Error") +
      " &mdash; check the domain name";
    tape.textContent = "";
    more.textContent = error.detail || "";
    return;
  }

  const bytes = (result.wire.match(/../g) || []).map((hex) => parseInt(hex, 16));
  const map = byteMap(result);
  meta.innerHTML =
    "id <b>0x" +
    result.header.id.toString(16).padStart(4, "0") +
    "</b> &middot; " +
    result.questions[0].type +
    " &middot; <b>" +
    result.length +
    "</b> bytes &middot; TCP frame <b>" +
    result.tcpLength +
    "</b> bytes &middot; " +
    result.header.arcount +
    " additional";

  tape.textContent = "";
  const frag = document.createDocumentFragment();
  const limit = Math.min(bytes.length, 72);
  for (let i = 0; i < limit; i++) {
    const token = map[i];
    const span = document.createElement("span");
    span.className = "mini-byte";
    span.textContent = bytes[i].toString(16).padStart(2, "0");
    const kind = token ? token.kind : "";
    const tokenVar = {
      "header-id": "--tok-id",
      "header-flags": "--tok-flags",
      "header-count": "--tok-count",
      "name-len": "--tok-name-len",
      "name-label": "--tok-name-label",
      "name-root": "--tok-root",
      "question-type": "--tok-question",
      "question-class": "--tok-question",
      "pointer": "--tok-pointer",
    }[kind];
    if (tokenVar) span.style.setProperty("--tok", "var(" + tokenVar + ")");
    if (token) span.title = "0x" + i.toString(16).padStart(2, "0") + " " + token.label;
    frag.appendChild(span);
  }
  tape.appendChild(frag);
  more.textContent =
    bytes.length > limit
      ? "Tape shows the first " + limit + " of " + bytes.length + " bytes. The full tape is in the workbench."
      : "Decoded by @moondns.Message::decode in the compiled module; no hand-written DNS code in the page.";
}

ednsButton.addEventListener("click", () => {
  const on = ednsButton.getAttribute("aria-checked") === "true";
  ednsButton.setAttribute("aria-checked", on ? "false" : "true");
  render();
});
nameInput.addEventListener("input", render);
typeSelect.addEventListener("change", render);
render();
