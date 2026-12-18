// Page-level behaviour shared by every page: the scrollbar lamp, selection and
// drag guards, and the guide itinerary.
(function () {
  var root = document.documentElement;

  // Whole-page scroll bar thumb is hidden at the very top and appears after.
  var markTop = function () {
    root.classList.toggle("at-top", window.scrollY === 0);
  };
  window.addEventListener("scroll", markTop, { passive: true });
  window.addEventListener("resize", markTop);
  markTop();

  // Nothing on the page can be dragged as a ghost image.
  document.addEventListener("dragstart", function (event) {
    event.preventDefault();
  });

  function isEditable(node) {
    if (!node || node.nodeType !== 1) return false;
    return (
      node.tagName === "INPUT" ||
      node.tagName === "TEXTAREA" ||
      node.tagName === "SELECT" ||
      node.isContentEditable
    );
  }

  // Ctrl+A / Cmd+A selects nothing outside inputs; inside a code block it
  // selects that block alone.
  document.addEventListener("keydown", function (event) {
    var key = (event.key || "").toLowerCase();
    if (!(event.ctrlKey || event.metaKey) || event.altKey || key !== "a") return;
    var target = event.target;
    if (isEditable(target)) return;
    event.preventDefault();
    var host = null;
    if (target && target.closest) host = target.closest("pre");
    if (!host) {
      var pick = window.getSelection && window.getSelection();
      if (pick && pick.anchorNode) {
        var anchor =
          pick.anchorNode.nodeType === 1
            ? pick.anchorNode
            : pick.anchorNode.parentElement;
        if (anchor && anchor.closest) host = anchor.closest("pre");
      }
    }
    if (host) {
      var range = document.createRange();
      range.selectNodeContents(host);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
  });

  // Copy buttons on code tapes keep the label change local to the button.
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-copy]");
    if (!button) return;
    var target = document.getElementById(button.getAttribute("data-copy"));
    if (!target) return;
    var text = target.innerText.replace(/\r\n?/g, "\n");
    var original = button.textContent;
    var finish = function (ok) {
      button.textContent = ok ? "Copied" : "Select";
      button.classList.toggle("is-done", ok);
      window.setTimeout(function () {
        button.textContent = original;
        button.classList.remove("is-done");
      }, 1500);
    };
    var fallback = function () {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("aria-hidden", "true");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (err) {
        ok = false;
      }
      area.remove();
      finish(ok);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () {
        finish(true);
      }, fallback);
    } else {
      fallback();
    }
  });

  // Guide itinerary: mark the chapter whose top has reached the reading line.
  var links = Array.prototype.slice.call(
    document.querySelectorAll(".itinerary a[href^='#']")
  );
  if (links.length) {
    var byId = {};
    links.forEach(function (link) {
      byId[link.getAttribute("href").slice(1)] = link;
    });
    var chapters = Array.prototype.slice
      .call(document.querySelectorAll(".chapter[id]"))
      .filter(function (chapter) {
        return byId[chapter.id];
      });
    var markChapter = function () {
      var current = chapters[0];
      chapters.forEach(function (chapter) {
        if (chapter.getBoundingClientRect().top <= 140) current = chapter;
      });
      links.forEach(function (link) {
        if (current && link === byId[current.id]) {
          link.setAttribute("aria-current", "true");
        } else {
          link.removeAttribute("aria-current");
        }
      });
    };
    if (chapters.length) {
      markChapter();
      window.addEventListener("scroll", markChapter, { passive: true });
      window.addEventListener("resize", markChapter);
    }
  }
})();
