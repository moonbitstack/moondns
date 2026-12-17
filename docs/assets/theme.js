// Four-state relay lamp for the site: Auto follows prefers-color-scheme,
// Day and Night pin the palette, Clock lights the paper side between 07:00 and
// 19:00 in the chosen IANA zone. The choice and zone live in sessionStorage.
(function () {
  var root = document.documentElement;
  var CHOICE_KEY = "moondns-theme-choice";
  var ZONE_KEY = "moondns-theme-zone";
  var CHOICES = ["system", "light", "dark", "scheduled"];
  var FALLBACK_ZONES = [
    "UTC",
    "Pacific/Honolulu",
    "America/Los_Angeles",
    "America/Denver",
    "America/Chicago",
    "America/New_York",
    "America/Sao_Paulo",
    "Europe/London",
    "Europe/Paris",
    "Europe/Berlin",
    "Europe/Moscow",
    "Africa/Cairo",
    "Asia/Dubai",
    "Asia/Kolkata",
    "Asia/Bangkok",
    "Asia/Shanghai",
    "Asia/Tokyo",
    "Australia/Sydney",
    "Pacific/Auckland",
  ];

  root.classList.add("has-js");

  function readChoice() {
    try {
      var saved = sessionStorage.getItem(CHOICE_KEY);
      return CHOICES.indexOf(saved) >= 0 ? saved : "system";
    } catch (err) {
      return "system";
    }
  }

  function browserZone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    } catch (err) {
      return "UTC";
    }
  }

  function validZone(zone) {
    if (!zone) return false;
    try {
      new Intl.DateTimeFormat("en-GB", { timeZone: zone }).format(new Date());
      return true;
    } catch (err) {
      return false;
    }
  }

  function readZone() {
    try {
      var saved = sessionStorage.getItem(ZONE_KEY);
      if (saved && validZone(saved)) return saved;
    } catch (err) {}
    return browserZone();
  }

  function hourIn(zone) {
    try {
      var parts = new Intl.DateTimeFormat("en-GB", {
        timeZone: zone,
        hour: "2-digit",
        hourCycle: "h23",
      }).formatToParts(new Date());
      for (var i = 0; i < parts.length; i++) {
        if (parts[i].type === "hour") return Number(parts[i].value);
      }
    } catch (err) {}
    return new Date().getHours();
  }

  function isDark(choice, zone) {
    if (choice === "light") return false;
    if (choice === "dark") return true;
    if (choice === "scheduled") {
      var hour = hourIn(zone);
      return hour < 7 || hour >= 19;
    }
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  function paint() {
    var choice = readChoice();
    var zone = readZone();
    var dark = isDark(choice, zone);
    root.dataset.themeChoice = choice;
    root.dataset.theme = dark ? "dark" : "light";
    root.style.colorScheme = dark ? "dark" : "light";

    var keys = document.querySelectorAll("[data-theme-set]");
    for (var i = 0; i < keys.length; i++) {
      var pressed = keys[i].getAttribute("data-theme-set") === choice;
      keys[i].setAttribute("aria-pressed", pressed ? "true" : "false");
    }
    var zones = document.querySelectorAll("[data-tz]");
    for (var j = 0; j < zones.length; j++) {
      if (document.activeElement !== zones[j]) zones[j].value = zone;
      zones[j].classList.toggle("is-invalid", !validZone(zones[j].value));
    }
  }

  function fillZones() {
    var lists = document.querySelectorAll("#tz-zones");
    if (!lists.length) return;
    var zones = FALLBACK_ZONES;
    try {
      if (typeof Intl.supportedValuesOf === "function") {
        var all = Intl.supportedValuesOf("timeZone");
        if (all && all.length) zones = all.slice();
      }
    } catch (err) {}
    for (var i = 0; i < lists.length; i++) {
      var list = lists[i];
      if (list.childElementCount) continue;
      var frag = document.createDocumentFragment();
      for (var z = 0; z < zones.length; z++) {
        var option = document.createElement("option");
        option.value = zones[z];
        frag.appendChild(option);
      }
      list.appendChild(frag);
    }
  }

  function wire() {
    fillZones();
    var keys = document.querySelectorAll("[data-theme-set]");
    for (var i = 0; i < keys.length; i++) {
      keys[i].addEventListener("click", function (event) {
        var choice = event.currentTarget.getAttribute("data-theme-set");
        if (CHOICES.indexOf(choice) < 0) return;
        try {
          sessionStorage.setItem(CHOICE_KEY, choice);
        } catch (err) {}
        paint();
      });
    }
    var zones = document.querySelectorAll("[data-tz]");
    for (var j = 0; j < zones.length; j++) {
      zones[j].addEventListener("change", function (event) {
        var value = event.currentTarget.value.trim();
        if (validZone(value)) {
          try {
            sessionStorage.setItem(ZONE_KEY, value);
          } catch (err) {}
        }
        paint();
      });
      zones[j].addEventListener("keydown", function (event) {
        if (event.key === "Enter") {
          event.currentTarget.blur();
        }
      });
    }
    try {
      var media = window.matchMedia("(prefers-color-scheme: dark)");
      if (media.addEventListener) media.addEventListener("change", paint);
      else if (media.addListener) media.addListener(paint);
    } catch (err) {}
    paint();
    window.setInterval(paint, 30000);
  }

  // Paint as early as possible so the first frame already has its palette.
  paint();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire, { once: true });
  } else {
    wire();
  }
})();
