// API reference filter and current-entry marker. Only presentation state here.
(function () {
  const input = document.getElementById("api-filter");
  const shown = document.getElementById("api-shown");
  const empty = document.getElementById("api-empty");
  const body = document.getElementById("api-body");
  if (!input || !shown || !body) return;

  const entries = Array.from(body.querySelectorAll(".api-entry"));
  const bands = Array.from(body.querySelectorAll(".api-band"));
  const links = Array.from(document.querySelectorAll(".api-band-link a[data-api-link]"));
  const linksById = new Map(links.map((link) => [link.getAttribute("href").slice(1), link]));
  const total = entries.length;

  function applyFilter() {
    const query = input.value.trim().toLowerCase();
    let visible = 0;
    for (const entry of entries) {
      const hit = !query || entry.textContent.toLowerCase().includes(query);
      entry.hidden = !hit;
      if (hit) visible += 1;
    }
    for (const band of bands) {
      const any = band.querySelector(".api-entry:not([hidden])");
      band.hidden = !any;
      const id = band.id;
      const link = document.querySelector('.api-band-link a[href="#' + id + '"]');
      if (link) link.parentElement.hidden = !any;
    }
    for (const entry of entries) {
      const link = linksById.get(entry.id);
      if (link) link.parentElement.hidden = entry.hidden;
    }
    for (const band of document.querySelectorAll(".api-band-link")) {
      const any = band.querySelector("li:not([hidden])");
      band.hidden = !any;
    }
    shown.textContent = String(visible);
    if (empty) empty.hidden = visible > 0;
    if (!query) markCurrent();
  }

  let currentId = null;
  function markCurrent() {
    let pick = null;
    for (const entry of entries) {
      if (entry.hidden) continue;
      if (entry.getBoundingClientRect().top <= 150) pick = entry;
      else break;
    }
    if (!pick) pick = entries.find((entry) => !entry.hidden) || null;
    const nextId = pick ? pick.id : null;
    if (nextId === currentId) return;
    currentId = nextId;
    for (const link of links) {
      if (link.getAttribute("href") === "#" + nextId) {
        link.setAttribute("aria-current", "true");
      } else {
        link.removeAttribute("aria-current");
      }
    }
  }

  input.addEventListener("input", applyFilter);
  window.addEventListener("scroll", markCurrent, { passive: true });
  window.addEventListener("resize", markCurrent);
  applyFilter();
  if (location.hash) {
    const target = document.getElementById(location.hash.slice(1));
    if (target) target.scrollIntoView();
  }
})();
