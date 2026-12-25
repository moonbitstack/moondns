"""Static checks for the documentation site, README and docs workflow.

    python scripts/check_site.py

The checks here cover the rules that markup, stylesheets and scripts can
answer on their own: English-only pages, shared navigation, theme controls,
custom scrollbars contained in the right @supports blocks, selection and drag
guards, no single-sided colour bars with rounded corners, the generated
reference completeness, the logo constraints and the docs workflow steps.
Runtime behaviour is verified in a browser separately.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
ASSETS = DOCS / "assets"
PAGES = ["index.html", "guide.html", "demo.html", "api.html"]
FAILURES: list[str] = []


def fail(message: str) -> None:
    FAILURES.append(message)


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


CJK_EMOJI = re.compile(
    "[\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff"
    "\uff00-\uffef\U0001f000-\U0001faff\U00002600-\U000027bf]"
)


def check_english(path: pathlib.Path) -> None:
    text = read(path)
    hit = CJK_EMOJI.search(text)
    if hit:
        line = text[: hit.start()].count("\n") + 1
        fail(f"{path.relative_to(ROOT).as_posix()}:{line}: non-English or emoji character {hit.group(0)!r}")


def css_rules(css: str):
    """Yield (selector, declarations) for top-level and nested style rules."""
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
        selector = " ".join(match.group(1).split())
        yield selector, match.group(2)


def strip_block(css: str, marker: str) -> str:
    start = css.find(marker)
    while start != -1:
        brace = css.find("{", start)
        if brace == -1:
            return css
        depth = 0
        end = brace
        while end < len(css):
            if css[end] == "{":
                depth += 1
            elif css[end] == "}":
                depth -= 1
                if depth == 0:
                    end += 1
                    break
            end += 1
        css = css[:start] + css[end:]
        start = css.find(marker)
    return css


def check_css() -> None:
    css = read(ASSETS / "site.css")

    require("user-select: none" in css and "-webkit-user-select: none" in css,
            "site.css: missing user-select: none base rule")
    for selector_part in ["pre", "code", "input", "textarea"]:
        require(selector_part in css, f"site.css: missing text selection override for {selector_part}")
    require("user-select: text" in css, "site.css: missing user-select: text for code and inputs")
    require("-webkit-user-drag: none" in css, "site.css: missing -webkit-user-drag: none")
    require("font-variant-ligatures: no-contextual" in css,
            "site.css: missing font-variant-ligatures: no-contextual")
    require("@supports selector(::-webkit-scrollbar)" in css,
            "site.css: missing @supports selector(::-webkit-scrollbar) block")
    require("@supports not selector(::-webkit-scrollbar)" in css,
            "site.css: missing @supports not selector(::-webkit-scrollbar) block")
    require("::-webkit-scrollbar-thumb" in css, "site.css: missing custom scrollbar thumb rules")
    require("at-top" in css, "site.css: missing at-top scrollbar hiding rule")
    require("prefers-reduced-motion: reduce" in css, "site.css: missing reduced-motion block")
    require("minmax(0, 1fr)" in css, "site.css: missing minmax(0, 1fr) grid tracks")
    require("overflow-wrap: anywhere" in css, "site.css: missing overflow-wrap: anywhere")
    require(re.search(r"@media\s*\(\s*width\s*<=", css) is not None,
            "site.css: missing range-syntax mobile media query")
    require("scroll-behavior: smooth" in css, "site.css: missing smooth scrolling")
    require("byte[data-kind=" in css, "site.css: missing per-field byte colour rules")

    outside = strip_block(css, "@supports not selector(::-webkit-scrollbar)")
    for token in ("scrollbar-width", "scrollbar-color"):
        require(token not in outside,
                f"site.css: {token} appears outside @supports not selector(::-webkit-scrollbar)")

    for selector, body in css_rules(css):
        if selector.startswith("@") or selector.endswith("%"):
            continue
        if "border-left" in body:
            fail(f"site.css: border-left used in rule {selector[:60]!r}")
        if "border-top" in body and "border-radius" in body:
            fail(f"site.css: border-top with border-radius in rule {selector[:60]!r}")

    for path in list(DOCS.glob("*.html")) + list(ASSETS.glob("*.js")):
        text = read(path)
        for token in ("scrollbar-width", "scrollbar-color"):
            require(token not in text,
                    f"{path.relative_to(ROOT).as_posix()}: {token} must stay in the CSS @supports block")


def check_assets() -> None:
    logo = read(ASSETS / "logo.svg")
    require(logo.lstrip().startswith("<svg"), "logo.svg: must start with <svg")
    require('xmlns="http://www.w3.org/2000/svg"' in logo, "logo.svg: missing xmlns")
    require("viewBox=" in logo, "logo.svg: missing viewBox")
    require("<path" in logo, "logo.svg: missing vector path")
    visible = re.sub(r"<defs>.*?</defs>", "", logo, flags=re.S)
    require("<rect" not in visible, "logo.svg: must not use a box container")
    require("<image" not in logo, "logo.svg: must be vector shapes only")
    require("stroke-width=\"3.6\"" in logo, "logo.svg: stroke weight must match the network stack family")

    theme = read(ASSETS / "theme.js")
    for token in ("sessionStorage", "scheduled", "system", "prefers-color-scheme", "Intl.DateTimeFormat", "timeZone"):
        require(token in theme, f"theme.js: missing {token}")

    site = read(ASSETS / "site.js")
    for token in ("at-top", "dragstart", "preventDefault", "ctrlKey", "metaKey", "selectNodeContents"):
        require(token in site, f"site.js: missing {token}")

    demo = read(ASSETS / "demo.js")
    for token in ("../engine/moondns.js", "query", "response", "attack", "analyze"):
        require(token in demo, f"demo.js: missing {token}")
    require("Message::decode" not in demo, "demo.js: protocol logic must come from the compiled module")
    require("[data-copy]" in site, "site.js: missing code copy handler")
    require("clipboard" in site, "site.js: missing clipboard wiring")

    home = read(ASSETS / "home.js")
    require("../engine/moondns.js" in home, "home.js: must import the compiled engine")
    require("engine.query(" in home, "home.js: must call the compiled query export")
    for token in ("mini-row", "home-cursor", "pointerover", "reg-id", "reg-flags"):
        require(token in home, f"home.js: missing {token}")

    api_js = read(ASSETS / "api.js")
    require("api-filter" in api_js, "api.js: missing filter wiring")


def check_pages() -> None:
    nav_sets: dict[str, set[str]] = {}
    for name in PAGES:
        path = DOCS / name
        require(path.exists(), f"docs/{name}: missing page")
        if not path.exists():
            continue
        text = read(path)
        require(text.lstrip().lower().startswith("<!doctype html>"), f"docs/{name}: missing doctype")
        require('<html lang="en"' in text, f"docs/{name}: missing <html lang=\"en\">")
        require('charset="utf-8"' in text, f"docs/{name}: missing charset")
        require('name="viewport"' in text, f"docs/{name}: missing viewport meta")
        require("<title>" in text, f"docs/{name}: missing title")
        require('name="description"' in text, f"docs/{name}: missing description")
        require('rel="icon"' in text, f"docs/{name}: missing favicon link")
        require("data:image/svg+xml" in text and "xmlns='http://www.w3.org/2000/svg'" in text,
                f"docs/{name}: favicon data URI must carry xmlns in single quotes")
        require('href="assets/site.css"' in text, f"docs/{name}: missing shared stylesheet")
        require('src="assets/theme.js"' in text, f"docs/{name}: missing early theme script")
        require('src="assets/site.js"' in text, f"docs/{name}: missing shared site script")
        head = text.split("</head>", 1)[0]
        if name == "index.html":
            require('src="assets/home.js"' in head, "docs/index.html: missing home engine module")
        if name == "demo.html":
            require('src="assets/demo.js"' in head, "docs/demo.html: missing workbench module")
        if name == "api.html":
            require('src="assets/api.js"' in head, "docs/api.html: missing api module")

        require('src="assets/logo.svg"' in text, f"docs/{name}: header logo missing")
        header = text.split("</header>", 1)[0]
        nav = re.search(r'<nav class="nav"[^>]*>(.*?)</nav>', header, re.S)
        require(nav is not None, f"docs/{name}: missing primary nav")
        if nav:
            hrefs = set(re.findall(r'href="([^"]+)"', nav.group(1)))
            for needed in ("./index.html", "./guide.html", "./demo.html", "./api.html",
                           "https://github.com/moonbitstack/moondns"):
                require(needed in hrefs, f"docs/{name}: nav missing {needed}")
            nav_sets[name] = hrefs
        footer = text.split("<footer", 1)[-1]
        require("https://github.com/moonbitstack/moondns" in footer,
                f"docs/{name}: footer missing GitHub repository link")
        require("mailto:" not in text, f"docs/{name}: unexpected mailto link")

        require('data-theme-set="system"' in text and 'data-theme-set="light"' in text
                and 'data-theme-set="dark"' in text and 'data-theme-set="scheduled"' in text,
                f"docs/{name}: missing one of the four theme states")
        require("data-tz" in text and 'id="tz-zones"' in text, f"docs/{name}: missing IANA timezone input")
        require("data-lamp" in text, f"docs/{name}: missing lamp control marker")
        require("sessionStorage" in read(ASSETS / "theme.js"), "theme.js: missing sessionStorage")
        require("https://mooncakes.io/docs/moonbitstack/moondns" in footer,
                f"docs/{name}: footer missing Mooncakes link")

        for src in re.findall(r'<script[^>]+src="([^"]+)"', text):
            require(not src.startswith("http"), f"docs/{name}: external script {src} not allowed")
        for href in re.findall(r'<link[^>]+href="([^"]+)"', text):
            if href.startswith("http"):
                allowed_hosts = (
                    "https://fonts.googleapis.com",
                    "https://fonts.gstatic.com",
                )
                require(any(href == host or href.startswith(host + "/") for host in allowed_hosts),
                        f"docs/{name}: external stylesheet {href} not allowed")

        check_english(path)

    if len(nav_sets) == len(PAGES):
        first = next(iter(nav_sets.values()))
        for name, hrefs in nav_sets.items():
            require(hrefs == first, f"docs/{name}: primary nav differs from other pages")

    index = read(DOCS / "index.html")
    require("home.js" in index and "dispatch-card" in index, "index.html: missing dispatch desk")
    for token in ('id="home-cursor"', 'id="home-register"', 'data-copy="home-code"', 'class="closing-kicker"'):
        require(token in index, f"index.html: missing refined element {token}")
    for token in ("backward", "CompressionLoop", "ForwardPointer", "Limits", "encode_tcp_frame"):
        require(token in index, f"index.html: missing feature copy for {token}")
    require(re.search(r"<pre[^>]*data-lang=\"mbt\"", index) is not None,
            "index.html: missing compile-checked code block")

    guide = read(DOCS / "guide.html")
    snippets = re.findall(r'<pre[^>]*data-lang="mbt"', guide)
    outputs = re.findall(r'<pre[^>]*data-lang="text"', guide)
    require(len(snippets) >= 6, f"guide.html: expected at least 6 code blocks, found {len(snippets)}")
    require(len(outputs) >= 6, f"guide.html: expected at least 6 output blocks, found {len(outputs)}")
    require("<h2>Output</h2>" not in guide and "Output" in guide, "guide.html: missing output labels")
    require(guide.count("chapter-head") >= 6, "guide.html: expected at least 6 chapters")

    demo = read(DOCS / "demo.html")
    for token in ('id="hex-grid"', 'id="flag-groups"', 'id="pointer-list"',
                  'id="refusal"', 'id="a-hex"', 'id="panel-query"',
                  'id="panel-response"', 'id="panel-attack"',
                  'data-attack="loop"', 'data-attack="forward"'):
        require(token in demo, f"demo.html: missing {token}")
    require(demo.count('data-attack=') >= 5, "demo.html: missing broken-wire presets")

    api = read(DOCS / "api.html")
    require('id="api-filter"' in api, "api.html: missing reference filter")
    require('class="api-band"' in api, "api.html: missing reference bands")
    for band in ("message", "names", "records", "limits", "framing"):
        require(f'id="band-{band}"' in api, f"api.html: missing band {band}")


def public_items() -> list[str]:
    mbti = read(ROOT / "src" / "pkg.generated.mbti")
    items: list[str] = []
    for line in mbti.splitlines():
        match = re.match(r"pub(?:\(all\))?\s+(?:struct|enum|suberror)\s+(\w+)", line)
        if match:
            items.append(match.group(1))
            continue
        match = re.match(r"^type (\w+)\s*$", line)
        if match:
            items.append(match.group(1))
            continue
        match = re.match(r"pub fn (\w+)::(\w+)", line)
        if match:
            items.append(f"{match.group(1)}::{match.group(2)}")
            continue
        match = re.match(r"pub fn (\w+)", line)
        if match:
            items.append(match.group(1))
    return items


def check_api() -> None:
    api = read(DOCS / "api.html")
    items = public_items()
    missing = [item for item in items if f'id="{item.replace("::", "-")}"' not in api]
    require(not missing, "api.html: missing entries for " + ", ".join(missing[:8]))
    entries = len(re.findall(r'<article class="api-entry ', api))
    require(entries == len(items), f"api.html: {entries} entries for {len(items)} public items")
    # Members and variants listed in mbti must appear inside the page too.
    for line in (ROOT / "src" / "pkg.generated.mbti").read_text(encoding="utf-8").splitlines():
        if line.startswith("  ") and " : " in line and not line.strip().startswith("//"):
            field = line.strip().split(" : ", 1)[0]
            require(field in api, f"api.html: field {field} not shown")
    require(re.search(r"<b>\d+</b> public entries", api) is not None or "public entries" in api,
            "api.html: missing public entry count")


def check_readme() -> None:
    readme = read(ROOT / "README.md")
    require("docs/assets/logo.svg" in readme, "README.md: missing logo")
    for url in (
        "https://moonbitstack.github.io/moondns/",
        "https://moonbitstack.github.io/moondns/guide.html",
        "https://moonbitstack.github.io/moondns/api.html",
        "https://mooncakes.io/docs/moonbitstack/moondns",
    ):
        require(url in readme, f"README.md: missing link {url}")
    require("```moonbit" in readme, "README.md: missing compile-checked MoonBit block")
    check_english(ROOT / "README.md")

    skill = ROOT / "docs" / "skills" / "moondns" / "SKILL.md"
    require(skill.exists(), "docs/skills/moondns/SKILL.md: missing")
    if skill.exists():
        text = read(skill)
        require("name: moondns" in text and "description:" in text, "SKILL.md: missing frontmatter fields")
        check_english(skill)


def check_repo_wiring() -> None:
    gitignore = read(ROOT / ".gitignore")
    require("docs/engine/" in gitignore or "docs/engine" in gitignore,
            ".gitignore: missing docs/engine/")
    moonignore = read(ROOT / ".moonignore")
    require("src/examples/" in moonignore or "src/examples/browser" in moonignore,
            ".moonignore: missing src/examples/ or browser")
    workflow_path = ROOT / ".github" / "workflows" / "docs.yml"
    require(workflow_path.exists(), ".github/workflows/docs.yml: missing")
    if workflow_path.exists():
        wf = read(workflow_path)
        for token in ("name: Docs", "ubuntu-26.04", "actions/configure-pages@v6",
                      "actions/upload-pages-artifact@v5", "actions/deploy-pages@v5",
                      "enablement: true", "src/examples/browser", "docs/engine/moondns.js",
                      "scripts/gen_api.py", "scripts/check_snippets.py", "scripts/check_site.py",
                      "--exit-code"):
            require(token in wf, f"docs.yml: missing {token}")
        require("gh-pages" not in wf, "docs.yml: must not push to gh-pages")
        require(".nojekyll" not in wf, "docs.yml: must not create .nojekyll")
        require("ubuntu-latest" not in wf, "docs.yml: must pin ubuntu-26.04")

    for script in ("gen_api.py", "check_snippets.py", "check_site.py"):
        require((ROOT / "scripts" / script).exists(), f"scripts/{script}: missing")
    for asset in ("logo.svg", "site.css", "theme.js", "site.js", "home.js", "demo.js", "api.js"):
        require((ASSETS / asset).exists(), f"docs/assets/{asset}: missing")


def main() -> int:
    for source in list(ROOT.glob("scripts/*.py")) + list(ROOT.glob("scripts/*.html")):
        check_english(source)
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        check_english(path)
    check_assets()
    check_css()
    check_pages()
    check_api()
    check_readme()
    check_repo_wiring()
    if FAILURES:
        for message in FAILURES:
            print("FAIL: " + message)
        print(f"{len(FAILURES)} site check(s) failed")
        return 1
    print("site checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
