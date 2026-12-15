// Spectra works without this script. With it, saving a pin happens in
// place: the page doesn't reload or jump back to the top, and a toast says
// when the image is in your library.
(function () {
  "use strict";

  function toast(text, kind, href) {
    var box = document.getElementById("toasts");
    if (!box) return;
    var t = document.createElement("div");
    t.className = "toast" + (kind ? " " + kind : "");
    t.textContent = text;
    if (href) {
      var a = document.createElement("a");
      a.href = href;
      a.textContent = "Open";
      t.appendChild(document.createTextNode(" "));
      t.appendChild(a);
    }
    box.appendChild(t);
    setTimeout(function () { t.classList.add("gone"); }, 4500);
    setTimeout(function () { t.remove(); }, 5200);
  }

  function savedButton(form, href) {
    var a = document.createElement("a");
    a.className = "btn small-btn ghost";
    a.href = href;
    a.textContent = "Saved";
    form.replaceWith(a);
  }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form.classList || !form.classList.contains("save-form")) return;
    if (!window.fetch) return; // fall back to the normal form post
    ev.preventDefault();
    var btn = form.querySelector("button");
    if (btn) {
      if (btn.disabled) return;
      btn.disabled = true;
      btn.textContent = "Saving…";
    }
    fetch(form.action, {
      method: "POST",
      headers: { "X-Spectra-Save": "1" },
      body: new URLSearchParams(new FormData(form)),
      credentials: "same-origin"
    })
      .then(function (r) {
        if (!r.ok) throw new Error("Spectra answered " + r.status);
        return r.json();
      })
      .then(function (res) {
        if (res.ok) {
          savedButton(form, res.href);
          toast("Image saved to your library.", "good", res.href);
        } else if (res.pending) {
          if (btn) btn.textContent = "Downloading…";
          toast("Still downloading. It will appear in your library when it's done.", "", "/downloads");
        } else {
          if (btn) { btn.disabled = false; btn.textContent = "Save"; }
          toast("Couldn't save: " + (res.error || "unknown error"), "bad");
        }
      })
      .catch(function (e) {
        if (btn) { btn.disabled = false; btn.textContent = "Save"; }
        toast("Couldn't save: " + e.message, "bad");
      });
  });
})();

// Peers page: while Spectra is finding people, show its progress, and
// reload once it's done so the new nodes appear.
(function () {
  "use strict";
  var box = document.getElementById("discovery");
  if (!box || !window.fetch) return;
  var wasRunning = box.getAttribute("data-running") === "true";
  var button = box.querySelector("button");
  function poll() {
    fetch("/peers/discover/status", { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        document.getElementById("discovery-text").textContent = d.text;
        document.getElementById("discovery-detail").textContent = d.detail;
        if (d.running) {
          wasRunning = true;
          if (button) { button.disabled = true; button.textContent = "Searching…"; }
          setTimeout(poll, 2000);
        } else if (wasRunning) {
          location.reload();
        } else {
          setTimeout(poll, 15000);
        }
      })
      .catch(function () { setTimeout(poll, 5000); });
  }
  setTimeout(poll, wasRunning ? 1000 : 15000);
})();

// Reviewing new imports: Enter moves to the next field (Shift+Enter is a
// new line in a description); Enter in the last field saves the page.
// Tab and Shift+Tab work as usual.
(function () {
  "use strict";
  var form = document.getElementById("review");
  if (!form) return;
  function fields() {
    return Array.prototype.slice.call(
      form.querySelectorAll(".review-item input[type=text], .review-item textarea"));
  }
  form.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" || ev.isComposing) return;
    var t = ev.target;
    if (!t.matches || !t.matches(".review-item input[type=text], .review-item textarea")) return;
    if (t.tagName === "TEXTAREA" && ev.shiftKey) return; // new line
    ev.preventDefault();
    if (ev.ctrlKey || ev.metaKey) { submit(); return; }
    var all = fields();
    var i = all.indexOf(t);
    if (i >= 0 && i + 1 < all.length) {
      all[i + 1].focus();
      if (all[i + 1].select) all[i + 1].select();
    } else {
      submit();
    }
  });
  // Start on the first title with its text selected, so typing replaces it.
  var first = fields()[0];
  if (first) { first.focus(); first.select(); }
  function submit() {
    var save = form.querySelector("button[value=save]");
    if (form.requestSubmit) form.requestSubmit(save); else form.submit();
  }
  // Keep the image being edited in view, with a little room below.
  form.addEventListener("focusin", function (ev) {
    var item = ev.target.closest && ev.target.closest(".review-item");
    if (item && item.scrollIntoView) item.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
})();

// While a page or section loads, show the Spectra spiral drawing itself.
// Only when it takes a moment (over a quarter second), so quick pages
// don't flash.
(function () {
  "use strict";
  var box = document.getElementById("loading");
  if (!box) return;
  var timer = null;
  function show() {
    clearTimeout(timer);
    timer = setTimeout(function () { box.hidden = false; }, 250);
  }
  function hide() { clearTimeout(timer); box.hidden = true; }
  document.addEventListener("click", function (ev) {
    if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    var a = ev.target.closest && ev.target.closest("a[href]");
    if (!a || a.target || a.hasAttribute("download")) return;
    var url = new URL(a.href, location.href);
    if (url.origin !== location.origin) return;
    if (url.pathname === location.pathname && url.search === location.search && url.hash) return;
    if (/^\/(blob|rf|rp|preview)\//.test(url.pathname)) return; // opens an image
    show();
  });
  document.addEventListener("submit", function (ev) {
    // Forms the page handles itself (save in place) cancel the default.
    setTimeout(function () { if (!ev.defaultPrevented) show(); }, 0);
  });
  window.addEventListener("pageshow", hide);
  window.addEventListener("pagehide", hide);
})();
