/* faculty gate — the same approval gate the web page runs, but this copy lives inside the app.
   Differences from the web copy (access.js on the worker):
     1. it is bundled with the package, so it runs with no network at all;
     2. there is no "if (window.My3goNative) return" bypass, because the app is exactly what we
        want to gate;
     3. it has one extra way in: a code only the owner has, checked against a hash baked into this
        file, for the case where a fresh install has no network and no token yet.
   Everything else is the same: the request goes to the bot, approval returns a token, the token is
   stored per app and remembered, and with a token the app opens first and verifies afterwards. */
(function () {
  "use strict";
  var CFG = window.M3GO_GATE || {};
  var API = CFG.api || "https://apps-gate.jinoposlab.workers.dev";
  var APP = CFG.app || "faculty-app";
  var SFX = "." + APP;
  var TK = "m3go.acc" + SFX, DK = "m3go.dev" + SFX, RQ = "m3go.req" + SFX, OWN = "m3go.own" + SFX;
  /* the screen that says where the app now lives. Per app, like every other key here, and written
     only when تمام is pressed - so a device that was already activated before this screen existed
     still meets it once, and a device that has pressed it never meets it again. */
  var WELC = "m3go.welc" + SFX;
  var SUB = "التطبيق ده خاص. اطلب إذن الدخول وهيوصل لصاحب التطبيق، وأول ما يوافق هيفتح.";
  var T = { title: "Faculty of Radiology Level 2", sub: SUB };

  /* ---- the owner's code ----------------------------------------------------------------
     The code itself is not in this file and must never be. Only the hash of salt + code is,
     so the package can be opened by the code and gives nothing away to whoever reads it. */
  var OWN_SALT = "P4R29aWCfMywaLVD";
  var OWN_HASH = "4a1234bdd7aa2088dffab72578b19e5eab3eac650a97f78fe1949907d35b29de";

  function ls(k, v) {
    try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); return v; } catch (e) { return null; }
  }
  function dev() {
    var d = ls(DK);
    if (!d) { d = Math.random().toString(36).slice(2, 10) + Date.now().toString(36); ls(DK, d); }
    return d;
  }
  function post(path, body) {
    return fetch(API + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })
      .then(function (r) { return r.json(); });
  }

  /* SHA-256 over the ASCII of the code. Small enough to keep here, and it means the check needs
     no network, no crypto.subtle and no secure-context assumption. */
  function sha256hex(s) {
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
             0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
             0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
             0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
             0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
             0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
             0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
             0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var bytes = [], i, c;
    for (i = 0; i < s.length; i++) {
      c = s.charCodeAt(i);
      if (c < 128) bytes.push(c);
      else if (c < 2048) { bytes.push(192 | (c >> 6), 128 | (c & 63)); }
      else { bytes.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63)); }
    }
    var l = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    var hi = Math.floor(l / 4294967296), lo = l >>> 0;
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    bytes.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (var off = 0; off < bytes.length; off += 64) {
      var w = new Array(64), a, b, cc, d, e, f, g, h, t1, t2, j;
      for (j = 0; j < 16; j++) w[j] = (bytes[off + j * 4] << 24) | (bytes[off + j * 4 + 1] << 16) | (bytes[off + j * 4 + 2] << 8) | bytes[off + j * 4 + 3];
      for (j = 16; j < 64; j++) {
        var s0 = rr(w[j - 15], 7) ^ rr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rr(w[j - 2], 17) ^ rr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      a = H[0]; b = H[1]; cc = H[2]; d = H[3]; e = H[4]; f = H[5]; g = H[6]; h = H[7];
      for (j = 0; j < 64; j++) {
        var S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
        var ch = (e & f) ^ (~e & g);
        t1 = (h + S1 + ch + K[j] + w[j]) | 0;
        var S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
        var mj = (a & b) ^ (a & cc) ^ (b & cc);
        t2 = (S0 + mj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = cc; cc = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + cc) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    var out = "";
    for (i = 0; i < 8; i++) out += ("00000000" + (H[i] >>> 0).toString(16)).slice(-8);
    return out;
  }
  window.__gateHash = sha256hex; /* so the build can be checked without typing the code */

  function normCode(v) {
    return String(v || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  }
  function codeOk(v) {
    var n = normCode(v);
    if (n.length < 12) return false;
    return sha256hex(OWN_SALT + n) === OWN_HASH;
  }

  var host = document.documentElement, wrap = null, timer = null;

  function css() {
    var s = document.createElement("style");
    s.textContent = "html.m3lock body{visibility:hidden!important}"
      + "#m3g{position:fixed;inset:0;z-index:2147483600;display:flex;align-items:center;justify-content:center;padding:22px;background:#f7f5ff;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;direction:rtl}"
      + "#m3g *{box-sizing:border-box}"
      + "#m3g .box{width:100%;max-width:360px;text-align:center}"
      + "#m3g .lk{width:54px;height:54px;margin:0 auto 12px;border-radius:16px;background:#ede9fe;display:flex;align-items:center;justify-content:center;font-size:26px}"
      + "#m3g h1{font-size:21px;margin:0 0 6px;color:#4c1d95}"
      + "#m3g p{font-size:13.5px;line-height:1.65;color:#4b5563;margin:0 0 16px}"
      + "#m3g input,#m3g textarea{width:100%;padding:12px 14px;border:1px solid #ddd6fe;border-radius:12px;font:inherit;font-size:14px;margin-bottom:9px;background:#fff;color:#1e1b4b;outline:none}"
      + "#m3g textarea{min-height:64px;resize:vertical}"
      + "#m3g button{width:100%;padding:13px;border:0;border-radius:12px;background:#5b21b6;color:#fff;font:inherit;font-weight:700;font-size:15px}"
      + "#m3g button.ghost{background:#ede9fe;color:#4c1d95;font-weight:600;margin-top:8px}"
      + "#m3g button:disabled{opacity:.6}"
      + "#m3g .msg{min-height:20px;font-size:13px;margin-top:11px;color:#b91c1c}"
      + "#m3g .ok{color:#047857}"
      + "#m3g .m3rep{margin:0 0 12px;padding:10px 12px;border-radius:12px;background:#f5f3ff;border:1px solid #ddd6fe;text-align:start;font-size:13.5px;line-height:1.7;color:#312e5f;overflow-wrap:anywhere;white-space:pre-wrap;max-height:227px;max-height:min(227px,40vh);overflow:auto;-webkit-overflow-scrolling:touch}"
      + "#m3g .m3rep b{display:block;font-size:11.5px;color:#6d28d9;font-weight:800;margin-bottom:4px}"
      + "#m3g .small{font-size:11.5px;color:#9ca3af;margin-top:14px}";
    return s;
  }

  function show(state) {
    if (!wrap) {
      wrap = document.createElement("div");
      wrap.id = "m3g";
      wrap.innerHTML = '<div class="box"><div class="lk">🔒</div><h1>' + T.title + '</h1><div id="m3gb"></div><div class="msg" id="m3gm"></div><div class="small">طلبك بيوصل لصاحب التطبيق على تيليجرام</div></div>';
      document.head.appendChild(css());
      host.appendChild(wrap);
    }
    var b = wrap.querySelector("#m3gb"), m = wrap.querySelector("#m3gm");
    m.className = "msg"; m.textContent = "";
    var foot0 = wrap.querySelector(".small");
    if (foot0) foot0.style.display = "";
    if (state === "form") {
      b.innerHTML = '<p>' + T.sub + '</p>'
        + '<input id="m3gn" placeholder="اسمك" autocomplete="name">'
        + '<textarea id="m3gwhy" placeholder="مين حضرتك أو ليه محتاج التطبيق؟ (اختياري)"></textarea>'
        + '<button id="m3gs">اطلب الدخول</button>'
        + '<button id="m3gc" class="ghost">عندي كود</button>';
      b.querySelector("#m3gs").onclick = send;
      b.querySelector("#m3gc").onclick = function () { show("code"); };
      b.querySelector("#m3gn").focus();
    } else if (state === "code") {
      b.innerHTML = '<p>اكتب الكود اللي معاك.</p>'
        + '<input id="m3gcode" placeholder="الكود" autocapitalize="characters" autocomplete="off" spellcheck="false">'
        + '<button id="m3gok">افتح</button>';
      b.querySelector("#m3gok").onclick = tryCode;
      b.querySelector("#m3gcode").focus();
    } else if (state === "accepted" || state === "accepted-code" || state === "accepted-welcome") {
      /* The door has opened, and the app still does not: تمام comes first. Three ways in, one body:
         a request he just approved, a code someone typed, and a device that was already activated
         before this screen existed - that last one gets no first line, because nothing was just
         accepted and it would be a lie to say so. */
      var first = state === "accepted" ? "تم قبول طلبك ✅"
                : (state === "accepted-code" ? "الكود صح ✅" : "");
      b.innerHTML = (first ? '<p class="ok">' + first + '</p>' : '')
        + '<p>مش محتاج تفتح التطبيق من اللينك تاني — هتلاقيه على الشاشة عادي زي أي تطبيق، وبيشتغل من غير نت خالص.</p>'
        + '<button id="m3gdone">تمام</button>';
      b.querySelector("#m3gdone").onclick = function () { ls(WELC, "1"); unlock(pendingTok); };
      var foot = wrap.querySelector(".small");
      if (foot) foot.style.display = "none";
      return;
    } else if (state === "wait") {
      b.innerHTML = '<p class="ok">تم إرسال الطلب ✅<br>مستني موافقة صاحب التطبيق. الصفحة هتفتح لوحدها أول ما يوافق.</p>';
    } else if (state === "denied") {
      b.innerHTML = '<p>صاحب التطبيق رفض الطلب ده.</p><button id="m3gr">ابعت طلب تاني</button>';
      b.querySelector("#m3gr").onclick = function () { ls(RQ, ""); show("form"); };
    } else if (state === "offline") {
      b.innerHTML = '<p>مش قادر أوصل للسيرفر. لو معاك كود اكتبه، أو اتأكد من النت وجرب تاني.</p>'
        + '<button id="m3gc" class="ghost">عندي كود</button>'
        + '<button id="m3gr">جرب تاني</button>';
      b.querySelector("#m3gc").onclick = function () { show("code"); };
      b.querySelector("#m3gr").onclick = function () { show("form"); };
    }
  }

  /* the token is held until تمام is pressed, so nothing opens behind the screen */
  var pendingTok = "";
  /* one line the owner may send with the approval; shown as text, never as markup */
  var lastReply = "";
  function takeReply(r) {
    try {
      var v = r && r.reply;
      if (typeof v !== "string") return;
      v = v.replace(/^\s+|\s+$/g, "");
      if (v) lastReply = v.slice(0, 400);
    } catch (e) {}
  }

  function accepted(kind, tok) {
    if (kind === "welcome") { welcomeCard(); return; }
    pendingTok = tok || "";
    /* the page behind stays hidden, not merely covered: a device that was activated before this
       screen existed never had the lock class put on, and the screen must hold it out either way */
    if (host.className.indexOf("m3lock") < 0) host.className += " m3lock";
    show(kind === "code" ? "accepted-code" : (kind === "welcome" ? "accepted-welcome" : "accepted"));
    if (lastReply && wrap) {
      var bb = wrap.querySelector("#m3gb"), btn = wrap.querySelector("#m3gdone");
      if (bb) {
        var d = document.createElement("div");
        d.className = "m3rep";
        var lb = document.createElement("b");
        lb.textContent = "رسالة من صاحب التطبيق:";
        var tx = document.createElement("span");
        tx.textContent = lastReply;
        d.appendChild(lb);
        d.appendChild(tx);
        if (btn) bb.insertBefore(d, btn); else bb.appendChild(d);
      }
    }
  }

  /* The card an already-activated device meets: the app stays visible behind it, dimmed, and the
     card holds every tap until تمام. Full screens are for people who have never been inside; this
     one is a note on top of an app they already use, so it looks like the app's own sheets rather
     than like the gate. */
  function welcomeCard() {
    pendingTok = "";
    if (wrap) { wrap.remove(); wrap = null; }
    wrap = document.createElement("div");
    wrap.id = "m3gw";
    wrap.innerHTML = '<div class="m3wc">'
      + '<p>مش محتاج تفتح التطبيق من اللينك تاني — هتلاقيه على الشاشة عادي زي أي تطبيق، وبيشتغل من غير نت خالص.</p>'
      + '<button id="m3gdone">تمام</button></div>';
    document.head.appendChild(cardCss());
    host.appendChild(wrap);
    wrap.querySelector("#m3gdone").onclick = function () { ls(WELC, "1"); unlock(""); };
  }

  function cardCss() {
    var s = document.createElement("style");
    s.textContent = "#m3gw{position:fixed;inset:0;z-index:2147483600;display:flex;align-items:center;justify-content:center;padding:22px;background:rgba(6,4,16,.62);font-family:system-ui,-apple-system,'Segoe UI',sans-serif;direction:rtl}"
      + "#m3gw *{box-sizing:border-box}"
      + "#m3gw .m3wc{width:100%;max-width:330px;background:#1a1230;border:1px solid rgba(167,139,250,.28);border-radius:22px;padding:22px 18px 16px;text-align:center;box-shadow:0 18px 50px rgba(0,0,0,.55)}"
      + "#m3gw p{font-size:14px;line-height:1.85;color:#e9e5ff;margin:0 0 16px}"
      + "#m3gw button{width:100%;padding:13px;border:0;border-radius:14px;background:#7c3aed;color:#fff;font:inherit;font-weight:700;font-size:15px}";
    return s;
  }

  function tryCode() {
    var v = wrap.querySelector("#m3gcode").value;
    var m = wrap.querySelector("#m3gm");
    if (codeOk(v)) { ls(OWN, "1"); accepted("code"); return; }
    m.textContent = "الكود مش صح";
  }

  function send() {
    var n = wrap.querySelector("#m3gn").value.trim();
    var why = wrap.querySelector("#m3gwhy").value.trim();
    var m = wrap.querySelector("#m3gm");
    if (n.length < 2) { m.textContent = "اكتب اسمك الأول"; return; }
    var btn = wrap.querySelector("#m3gs");
    btn.disabled = true; btn.textContent = "بيتبعت…";
    post("/req", { name: n, note: why, dev: dev(), app: APP }).then(function (r) {
      if (r && r.id) { ls(RQ, r.id); show("wait"); poll(); }
      else if (r && r.status === "approved" && r.tok) { takeReply(r); accepted("req", r.tok); }
      else { btn.disabled = false; btn.textContent = "اطلب الدخول"; m.textContent = "حصلت مشكلة، جرب تاني"; }
    }).catch(function () {
      btn.disabled = false; btn.textContent = "اطلب الدخول"; m.textContent = "مش قادر أوصل للسيرفر";
    });
  }

  function poll() {
    var id = ls(RQ);
    if (!id) return;
    clearInterval(timer);
    timer = setInterval(function () {
      fetch(API + "/req/" + encodeURIComponent(id) + "?dev=" + encodeURIComponent(dev()))
        .then(function (r) { return r.json(); })
        .then(function (r) {
          if (!r) return;
          takeReply(r);
          if (r.status === "approved" && r.tok) { clearInterval(timer); accepted("req", r.tok); }
          else if (r.status === "denied") { clearInterval(timer); show("denied"); }
        }).catch(function () {});
    }, 4000);
  }

  function unlock(tok) {
    if (tok) ls(TK, tok);
    if (timer) clearInterval(timer);
    host.className = host.className.replace(/\s*m3lock/g, "");
    if (wrap) { wrap.remove(); wrap = null; }
  }

  /* the order that keeps him out of trouble: an owner code or a token opens at once, with no
     network involved; only a device that has neither is asked for anything */
  if (ls(OWN) === "1") {
    if (ls(WELC) === "1") { unlock(); } else { accepted("welcome"); }
    return;
  }
  var tok = ls(TK);
  if (tok) {
    if (ls(WELC) === "1") { unlock(); } else { accepted("welcome"); }
    post("/check", { tok: tok, dev: dev(), app: APP }).then(function (r) {
      if (r && r.status === "no") { ls(TK, ""); host.className += " m3lock"; show("form"); }
    }).catch(function () {});
  } else {
    if (host.className.indexOf("m3lock") < 0) host.className += " m3lock";
    var rid = ls(RQ);
    if (rid) { show("wait"); poll(); } else { show("form"); }
  }
})();
