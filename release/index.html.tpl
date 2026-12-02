<!doctype html>
<html lang="hu" data-lang="hu">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>2BSecret letöltése</title>
<meta name="description" content="2BSecret letöltése: Linux csomag, önálló bináris, ellenőrző összegek.">
<script>
  // Nyelv: korábbi választás, különben a böngésző nyelve.
  (function () {
    var l = "";
    try { l = localStorage.getItem("2bs-dl-lang") || ""; } catch (e) {}
    if (l !== "hu" && l !== "en") l = (navigator.language || "").toLowerCase().indexOf("hu") === 0 ? "hu" : "en";
    document.documentElement.setAttribute("data-lang", l);
    document.documentElement.lang = l;
  })();
</script>
<style>
  :root {
    --bg: #f5f6f8;
    --ink: #15181d;
    --dim: #5b6370;
    --rule: #d6d9df;
    --accent: #0a6c74;
    --accent-ink: #ffffff;
    --code-bg: #e9ecf0;
    --serif: "Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", Georgia, serif;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1114;
      --ink: #e8eaee;
      --dim: #98a0ad;
      --rule: #2a2f37;
      --accent: #5fd3c8;
      --accent-ink: #06201d;
      --code-bg: #181c21;
    }
  }
  * { box-sizing: border-box; }
  html { -webkit-text-size-adjust: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font: 17px/1.55 var(--sans);
  }
  :root[data-lang="hu"] [lang="en"], :root[data-lang="en"] [lang="hu"] { display: none !important; }
  a { color: var(--accent); text-underline-offset: 3px; }
  a:hover { text-decoration-thickness: 2px; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }

  .page { max-width: 760px; margin: 0 auto; padding: 56px 24px 72px; }

  .top { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; }
  .brand { font: 700 15px var(--sans); letter-spacing: 0.01em; }
  .langs button {
    font: 600 14px var(--sans); color: var(--dim); background: none; border: 0; padding: 4px 6px; cursor: pointer;
  }
  .langs button[aria-pressed="true"] { color: var(--ink); text-decoration: underline; text-underline-offset: 5px; }

  h1 { font: 600 clamp(38px, 7vw, 60px)/1.04 var(--serif); letter-spacing: -0.015em; margin: 72px 0 16px; }
  .lead { color: var(--dim); max-width: 52ch; margin: 0; font-size: 19px; }
  .ver { margin: 28px 0 0; color: var(--dim); font-size: 15px; }
  .ver b { color: var(--ink); font-weight: 600; }

  .btn {
    display: inline-block; text-decoration: none; font: 600 16px var(--sans);
    padding: 11px 20px; border-radius: 4px; border: 1.5px solid var(--accent);
    color: var(--accent); background: transparent; cursor: pointer;
  }
  .btn:hover { background: color-mix(in srgb, var(--accent) 12%, transparent); }
  .btn.main { background: var(--accent); color: var(--accent-ink); }
  .btn.main:hover { background: color-mix(in srgb, var(--accent) 86%, var(--ink)); }
  .btn.small { padding: 5px 11px; font-size: 14px; }

  .primary { margin: 36px 0 0; display: flex; flex-wrap: wrap; align-items: center; gap: 12px 20px; }
  .primary small { color: var(--dim); font-size: 15px; }

  h2 { font: 600 24px/1.2 var(--serif); margin: 64px 0 4px; }
  .files { list-style: none; margin: 16px 0 0; padding: 0; border-top: 1px solid var(--rule); }
  .files > li { border-bottom: 1px solid var(--rule); padding: 20px 0; display: grid; grid-template-columns: 1fr auto; gap: 6px 20px; align-items: center; }
  .files h3 { margin: 0; font: 600 17px var(--sans); }
  .files .desc { margin: 2px 0 0; color: var(--dim); font-size: 15px; }
  .files .hash { grid-column: 1 / -1; display: flex; gap: 10px; align-items: flex-start; }
  .hash code { font: 12.5px/1.45 var(--mono); color: var(--dim); word-break: break-all; }
  .hash button { flex: none; }
  .tag { font: 12px var(--mono); color: var(--dim); }

  .verify pre {
    margin: 12px 0 0; padding: 14px 16px; background: var(--code-bg); border-radius: 4px; overflow-x: auto;
    font: 13px/1.55 var(--mono);
  }
  .verify p { margin: 8px 0 0; color: var(--dim); font-size: 15px; }
  .note { margin: 56px 0 0; padding-left: 16px; border-left: 3px solid var(--accent); color: var(--dim); font-size: 15px; max-width: 62ch; }

  footer { margin-top: 72px; padding-top: 20px; border-top: 1px solid var(--rule); color: var(--dim); font-size: 14px; display: flex; flex-wrap: wrap; gap: 8px 24px; }
  footer a { color: var(--dim); }
  footer a:hover { color: var(--ink); }
  footer .sp { margin-left: auto; }

  @media (max-width: 560px) {
    .page { padding: 32px 18px 56px; }
    h1 { margin-top: 48px; }
    .files > li { grid-template-columns: 1fr; }
    footer .sp { margin-left: 0; }
  }
</style>
</head>
<body>
<div class="page">

  <div class="top">
    <span class="brand">2BSecret</span>
    <div class="langs" role="group" aria-label="Language">
      <button type="button" data-set="hu" aria-pressed="false">Magyar</button>
      <button type="button" data-set="en" aria-pressed="false">English</button>
    </div>
  </div>

  <h1>
    <span lang="hu">Töltsd le a 2BSecretet</span>
    <span lang="en">Download 2BSecret</span>
  </h1>
  <p class="lead">
    <span lang="hu">Fájltitkosító, amely úgy zárja le a fájlt, hogy csak a kiválasztott címzett eszköze nyithatja ki. Offline működik, a kulcsok a gépen maradnak.</span>
    <span lang="en">A file encryptor that locks a file so that only the chosen recipient's device can open it. It works offline and your keys stay on your machine.</span>
  </p>
  <p class="ver">
    <span lang="hu">Aktuális verzió: <b>{{VERSION}}</b></span>
    <span lang="en">Current version: <b>{{VERSION}}</b></span>
  </p>

  <div class="primary">
    <a class="btn main" href="https://cdn.2bdevon.top/2bsecret/twobsecret_{{VERSION}}-1_amd64.deb" download>
      <span lang="hu">Letöltés Debian / Ubuntu alá (.deb)</span>
      <span lang="en">Download for Debian / Ubuntu (.deb)</span>
    </a>
    <small>
      <span lang="hu">{{DEB_SIZE}} MB · amd64</span>
      <span lang="en">{{DEB_SIZE}} MB · amd64</span>
    </small>
  </div>

  <h2>
    <span lang="hu">Minden fájl</span>
    <span lang="en">All files</span>
  </h2>

  <ul class="files">
    <li>
      <div>
        <h3>
          <span lang="hu">Linux csomag (Debian, Ubuntu)</span>
          <span lang="en">Linux package (Debian, Ubuntu)</span>
        </h3>
        <p class="desc"><span class="tag">twobsecret_{{VERSION}}-1_amd64.deb</span> · {{DEB_SIZE}} MB</p>
      </div>
      <a class="btn" href="https://cdn.2bdevon.top/2bsecret/twobsecret_{{VERSION}}-1_amd64.deb" download>
        <span lang="hu">Letöltés</span><span lang="en">Download</span>
      </a>
      <div class="hash">
        <code>sha256 {{DEB_SHA}}</code>
        <button type="button" class="btn small" data-copy="{{DEB_SHA}}">
          <span lang="hu">Másolás</span><span lang="en">Copy</span>
        </button>
      </div>
    </li>

    <li>
      <div>
        <h3>
          <span lang="hu">Linux, önálló futtatható fájl</span>
          <span lang="en">Linux, standalone executable</span>
        </h3>
        <p class="desc"><span class="tag">twobsecret</span> · {{BIN_SIZE}} MB
          <span lang="hu">· telepítés nélkül: <code>chmod +x twobsecret</code>, aztán indítható</span>
          <span lang="en">· no install needed: <code>chmod +x twobsecret</code>, then run it</span>
        </p>
      </div>
      <a class="btn" href="https://cdn.2bdevon.top/2bsecret/twobsecret" download>
        <span lang="hu">Letöltés</span><span lang="en">Download</span>
      </a>
      <div class="hash">
        <code>sha256 {{BIN_SHA}}</code>
        <button type="button" class="btn small" data-copy="{{BIN_SHA}}">
          <span lang="hu">Másolás</span><span lang="en">Copy</span>
        </button>
      </div>
    </li>

    <li>
      <div>
        <h3>
          <span lang="hu">Telepítő szkript (Debian, Ubuntu)</span>
          <span lang="en">Install script (Debian, Ubuntu)</span>
        </h3>
        <p class="desc"><span class="tag">install.sh</span> ·
          <span lang="hu">függőségeket is telepít</span>
          <span lang="en">installs the dependencies too</span>
        </p>
      </div>
      <a class="btn" href="https://cdn.2bdevon.top/2bsecret/install.sh" download>install.sh</a>
    </li>

    <li>
      <div>
        <h3>
          <span lang="hu">Windows</span>
          <span lang="en">Windows</span>
        </h3>
        <p class="desc">
          <span lang="hu">A telepítő a GitHub Kiadások oldalán található.</span>
          <span lang="en">The installer is on the GitHub Releases page.</span>
        </p>
      </div>
      <a class="btn" href="https://github.com/2BDeV-Studio-Inc/2bsecret/releases/latest">GitHub</a>
    </li>

    <li>
      <div>
        <h3>
          <span lang="hu">Frissítési jegyzék</span>
          <span lang="en">Update manifest</span>
        </h3>
        <p class="desc">
          <span class="tag">latest.json</span> ·
          <span lang="hu">ezt olvassa a program, ha a Beállítások → Frissítések alatt új verziót keresel. Aláírt, kézzel nem kell letölteni.</span>
          <span lang="en">read by the app when you look for updates under Settings → Updates. It is signed; you do not need to download it by hand.</span>
        </p>
      </div>
      <a class="btn" href="https://cdn.2bdevon.top/2bsecret/latest.json">latest.json</a>
    </li>
  </ul>

  <section class="verify">
    <h2>
      <span lang="hu">Ellenőrzés letöltés után</span>
      <span lang="en">Check the download</span>
    </h2>
    <pre id="verify">echo "{{DEB_SHA}}  twobsecret_{{VERSION}}-1_amd64.deb" | sha256sum -c
sudo apt install ./twobsecret_{{VERSION}}-1_amd64.deb</pre>
    <p>
      <span lang="hu">Az első sornak <code>OK</code>-t kell kiírnia. Windowson: <code>Get-FileHash fájlnév</code>.</span>
      <span lang="en">The first line must print <code>OK</code>. On Windows: <code>Get-FileHash filename</code>.</span>
    </p>
  </section>

  <section class="verify">
    <h2>
      <span lang="hu">Ha a telepítés függőséghiány miatt elakad</span>
      <span lang="en">If the install stops on missing dependencies</span>
    </h2>
    <p>
      <span lang="hu">Ez a szkript feltelepíti a futáshoz kellő rendszerkönyvtárakat, letölti a csomagot, ellenőrzi a hash-ét, majd telepíti. Letöltés után olvasd át, aztán futtasd:</span>
      <span lang="en">This script installs the system libraries the program needs, downloads the package, checks its hash and installs it. Download it, read it, then run it:</span>
    </p>
    <pre>curl -fsSLO https://cdn.2bdevon.top/2bsecret/install.sh
less install.sh
bash install.sh</pre>
    <p>
      <span lang="hu">Debian, Ubuntu és az ezekre épülő rendszerek (Mint, Pop!_OS) alatt működik. Más rendszeren használd az önálló binárist.</span>
      <span lang="en">Works on Debian, Ubuntu and systems based on them (Mint, Pop!_OS). On other systems use the standalone binary.</span>
    </p>
  </section>

  <p class="note">
    <span lang="hu">A program magától nem keres frissítést, és semmit nem tölt le észrevétlenül. Új verziót csak kérésre keres, az első engedélyezésed után, és csak aláírt jegyzéket fogad el.</span>
    <span lang="en">The app never checks for updates on its own and never downloads anything quietly. It looks for a new version only when you ask, after you allow it the first time, and accepts only a signed manifest.</span>
  </p>

  <footer>
    <span>© 2026 2BDeV Studio Inc. · MIT</span>
    <a href="https://github.com/2BDeV-Studio-Inc/2bsecret">
      <span lang="hu">Forráskód</span><span lang="en">Source code</span>
    </a>
    <a href="https://github.com/2BDeV-Studio-Inc/2bsecret/blob/main/SECURITY.md">
      <span lang="hu">Biztonsági bejelentés</span><span lang="en">Report a vulnerability</span>
    </a>
  </footer>
</div>

<script>
  (function () {
    var root = document.documentElement;
    var btns = document.querySelectorAll(".langs button");
    function mark() {
      var l = root.getAttribute("data-lang");
      btns.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-set") === l)); });
    }
    btns.forEach(function (b) {
      b.addEventListener("click", function () {
        var l = b.getAttribute("data-set");
        root.setAttribute("data-lang", l);
        root.lang = l;
        try { localStorage.setItem("2bs-dl-lang", l); } catch (e) {}
        mark();
      });
    });
    mark();

    document.querySelectorAll("[data-copy]").forEach(function (b) {
      b.addEventListener("click", function () {
        var done = function () {
          var old = b.innerHTML;
          b.textContent = root.getAttribute("data-lang") === "hu" ? "Másolva" : "Copied";
          setTimeout(function () { b.innerHTML = old; }, 1400);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(b.getAttribute("data-copy")).then(done, function () {});
        }
      });
    });
  })();
</script>
</body>
</html>
