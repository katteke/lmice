// Shared by every page: state, api (GET /v1/linuxmice/VIEW), kept answers, jobs, esc, sizes, pills, meta, load and render.
    const state = { attentionLog: { open: false, view: null, at: 0 }, flowFocus: "", flowOpen: "", tab: "attention", views: {}, caps: null, location: "", move: { a: "", b: "", result: null, kind: "", running: false }, hostDevice: "", setup: { device: "", like: "", result: null, running: "" } };
    const $ = (id) => document.getElementById(id);

    // One GET of a path at a time: parts of the page that ask for the same
    // view together (the badge and the Attention page at the first load)
    // share one answer instead of asking twice.
    const inflight = new Map();
    function api(path, options = {}) {
      if (options.method) return apiFetch(path, options);
      if (!inflight.has(path)) inflight.set(path, apiFetch(path, options).finally(() => inflight.delete(path)));
      return inflight.get(path);
    }
    async function apiFetch(path, options) {
      const opts = Object.assign({ credentials: "same-origin" }, options);
      let res = await fetch(path, opts);
      if (res.status === 401) {
        // The sign-in returns to the page it was asked from (the server
        // keeps only one of the GUI's own view names).
        const view = location.hash.slice(1).split("/")[0];
        window.location.assign("/signin" + (view ? "?view=" + encodeURIComponent(view) : "")); throw new Error("signing in");
      }
      const text = await res.text();
      let body = null;
      try { body = JSON.parse(text); } catch (_) { body = null; }
      if (!res.ok) {
        const message = (body && body.error) || (res.status >= 500 ? `micedale answered ${res.status}: it may be restarting` : `${res.status} ${text.slice(0, 200)}`);
        const error = new Error(message);
        error.status = res.status;
        if (/MICEDALE_ACTIONS/.test(message)) error.hint = actionsOffHint();
        throw error;
      }
      if (!opts.method && path.startsWith("/v1/linuxmice/")) {
        // lmice's own failure ({"error": {...}} and nothing else) is no
        // report: the parts see no data and show the view's error, never
        // draw an empty report from it.
        if (body?.error && body.data?.error && Object.keys(body.data).every((k) => k === "error" || k === "schema_version")) body.data = null;
        // A kept answer an older lmice gave in another shape is not drawn:
        // the part waits for the new lmice's answer.
        if (body?.updating) return updatedAnswer(path);
        followStale(path, body);
      }
      return body;
    }
    async function updatedAnswer(path) {
      $("meta").textContent = "Updating for the new lmice: its answer follows.";
      let body = null;
      for (const started = Date.now(); Date.now() - started < 180000;) {
        await new Promise((resolve) => setTimeout(resolve, 2000));
        try { body = await fetch(path, { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)); } catch (_) { body = null; }
        if (body && (!body.stale || body.refresh_error)) break;
      }
      if (body?.updating) body = Object.assign(body, { error: body.refresh_error || "the new lmice has not answered yet" });
      return body || { error: "no answer from micedale", data: null };
    }
    // os-commands:begin (read by pagefixes_test.go through node)
    function normalizedOS(os) {
      const s = String(os || "").toLowerCase().trim();
      if (s.includes("darwin") || s.includes("mac")) return "darwin";
      if (s.startsWith("win")) return "windows";
      if (s.includes("linux")) return "linux";
      return "";
    }
    function osShortLabel(os) {
      return { windows: "Win", darwin: "macOS", linux: "Linux" }[normalizedOS(os)] || "";
    }
    // What turns changes on, for a refusal and the page's notice, per OS.
    function actionsOnCommand(os = state.caps?.os) {
      const k = normalizedOS(os);
      if (k === "windows") return 'Add-Content "$env:USERPROFILE\\.config\\linuxmice\\micedale.env" "MICEDALE_ACTIONS=1"';
      if (k === "darwin") return 'echo MICEDALE_ACTIONS=1 >> ~/.config/linuxmice/micedale.env && launchctl kickstart -k "gui/$(id -u)/com.linuxmice.micedale"';
      return "echo MICEDALE_ACTIONS=1 >> ~/.config/linuxmice/micedale.env && systemctl --user restart micedale";
    }
    function actionsOffHint(os = state.caps?.os) {
      const k = normalizedOS(os);
      if (k === "windows") return "Changes from the GUI are off on this PC. Run the change in PowerShell, or add MICEDALE_ACTIONS=1 to %USERPROFILE%\\.config\\linuxmice\\micedale.env and restart micedale.";
      if (k === "darwin") return "Changes from the GUI are off on this Mac. Run the change in a terminal, or add MICEDALE_ACTIONS=1 to ~/.config/linuxmice/micedale.env and restart micedale.";
      return "Changes from the GUI are off on this machine. Run the change in a terminal, or turn them on: add MICEDALE_ACTIONS=1 to ~/.config/linuxmice/micedale.env and restart micedale.";
    }
    function modulesFilePath(os = state.caps?.os) {
      return normalizedOS(os) === "windows" ? "%USERPROFILE%\\.config\\linuxmice\\modules.toml" : "~/.config/linuxmice/modules.toml";
    }
    // os-commands:end
    // A view that failed, as an Error that keeps the command and lmice's
    // hint, for failBox.
    function viewError(view, fallback) {
      const missing = view && !view.available ? "lmice is not installed on this machine" : "";
      const error = new Error(view?.error || view?.data?.error?.message || missing || fallback || "no answer");
      error.command = view?.command || "";
      error.hint = view?.hint || view?.data?.error?.hint || "";
      // The notice at the top says how to install it.
      if (missing) error.hint = "";
      return error;
    }
    // A part that could not be shown: what happened, lmice's hint, and the
    // way on (Try again, Open Modules when a module is off, and the command
    // to run in a terminal with Copy).
    function failBox(what, error, retry = "") {
      const e = typeof error === "string" ? { message: error } : error || {};
      const message = String(e.message || "no answer").trim();
      const first = message.split("\n").filter(Boolean).pop() || message;
      const more = message.includes("\n") ? `<details><summary>All of lmice's output</summary><pre class="mono">${esc(message)}</pre></details>` : "";
      const moduleOff = /module .+ is off/i.test(message);
      const openModules = moduleOff ? `<button type="button" class="primary" data-open-page="modules">Open Modules</button>` : "";
      const command = e.command ? `<span class="muted">In a terminal:</span> ${attCommandLine(e.command.replace(/ --format json$/, ""))}` : "";
      // A hint that is a command is one to copy.
      const hint = !e.hint ? "" : /^lmice [\w ./:=@~-]+$/.test(e.hint.trim()) ? `<p class="fail-next"><span class="muted">lmice suggests:</span> ${attCommandLine(e.hint.trim())}</p>` : `<p class="muted">${esc(e.hint)}</p>`;
      return `<div class="panel fail" role="alert"><p><b>${esc(what)}</b> could not be shown: ${esc(first)}</p>${hint}${more}<p class="fail-next">${openModules}<button type="button" data-retry="${esc(retry)}">Try again</button> ${command}</p></div>`;
    }
    // A view's kept answer (stale: from before micedale restarted, or older
    // than it counts for) is drawn at once and asked for again once a fresh
    // one should be made; then the page is drawn again, whichever part asked
    // (else a part drawn from a kept answer it never asks for again goes
    // stale: fixed criticals still shown in red, a Fix button missing). The
    // asks come further apart (the kept answer's time, then half again each
    // time) until micedale's own limit for a view, 3 minutes: a view that
    // takes longer now than when it was kept (a device gone off) is still
    // drawn when it comes. While the person types in a field, the drawing
    // waits until the field is left.
    const staleTries = new Map();
    let staleRedraw = 0;
    // The sections that keep their drawing (state.NAMEHtml), by view name.
    const STALE_SECTIONS = { deps: () => loadDeps(), ssh: () => loadSSH(), intrusion: () => loadIntrusion(), malware: () => loadMalware(), events: () => loadEvents(), heat: () => loadHeat(), cve: () => { if (state.tab === "cve") runCve(false); }, lan: () => { if (state.tab === "lan") runLan(false); } };
    function followStale(path, body) {
      if (!body?.stale || staleTries.has(path)) return;
      const started = Date.now();
      let wait = Math.min(Math.max(body.duration_ms || 2000, 1500), 30000) + 500;
      staleTries.set(path, 1);
      const again = () => setTimeout(async () => {
        let fresh = null;
        try { fresh = await fetch(path, { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)); } catch (_) { fresh = null; }
        if (!fresh || fresh.stale) {
          wait = Math.min(wait * 1.5, 30000);
          if (Date.now() - started + wait < 180000) again(); else staleTries.delete(path);
          return;
        }
        staleTries.delete(path);
        const name = path.slice("/v1/linuxmice/".length).split("?")[0];
        if (name === "attention") { showAttentionCount(fresh.data); state.views.attention = fresh; }
        // The search box left focused after opening a page is no field
        // being filled in.
        const field = document.activeElement;
        if (/^(INPUT|TEXTAREA|SELECT)$/.test(field?.tagName || "") && !(field.id === "search" && !field.value)) {
          field.addEventListener("blur", () => drawFresh(path, name, fresh), { once: true });
          return;
        }
        drawFresh(path, name, fresh);
      }, wait);
      again();
    }
    // Only the part that asked draws again: a section of a page (it keeps
    // its drawing as NAMEHtml) through its own loader, the page's own view by
    // drawing the page with the answer in hand. Drawing the whole page for
    // each fresh answer made the Devices page ask 99 times in 30 s.
    function drawFresh(path, name, fresh) {
      if (STALE_SECTIONS[name]) {
        state[name + "Html"] = null;
        STALE_SECTIONS[name]();
        return;
      }
      const shown = viewName() === name;
      keepFresh(state.views, path, name, fresh, shown, perDeviceTabs.includes(name));
      if (!shown) return;
      clearTimeout(staleRedraw);
      staleRedraw = setTimeout(() => load(false), 300);
    }
    // keep-fresh:begin (read by pagescript_test.go through node)
    // A fresh answer is kept before anything is drawn, so a page left
    // before it landed shows it when opened again (and asks no more). A
    // per-device view is asked again for the device shown then; an answer
    // asked with other words (a refresh) is dropped for the page shown, and
    // kept as it is for a page not shown.
    function keepFresh(views, path, name, fresh, shown, perDevice) {
      const own = !path.includes("?") && !perDevice;
      if (own) views[name] = fresh;
      for (const k of Object.keys(views)) if (k.startsWith(name + ":") || (k === name && !own && shown)) views[k] = null;
    }
    // keep-fresh:end
    // A job (a plan or a change) runs on micedale; the page asks how it is
    // every 1.5 s at first and less often as it goes on (10 s at most), and
    // shows each running job with its command and its time so far in the
    // strip at the foot of the window, whichever page is open.
    const runningJobs = new Map();
    let jobsClock = 0;
    function showJobs() {
      const strip = $("jobsStrip");
      if (!strip) return;
      strip.hidden = !runningJobs.size;
      strip.innerHTML = [...runningJobs.values()].map((j) => `<p><span class="spinner" aria-hidden="true"></span> Running <code>${esc(j.command || j.kind)}</code> · ${Math.round((Date.now() - j.since) / 1000)} s <span class="muted">(a change that asks every device can take a few minutes; it goes on if this page is closed)</span></p>`).join("");
      if (!runningJobs.size) { clearInterval(jobsClock); jobsClock = 0; } else if (!jobsClock) jobsClock = setInterval(showJobs, 1000);
    }
    async function startJob(request) {
      const job = await api("/v1/linuxmice/jobs", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request) });
      runningJobs.set(job.id, { command: job.command, kind: job.kind, since: Date.now() });
      showJobs();
      try {
        for (let wait = 1500; ; wait = Math.min(wait * 1.25, 10000)) {
          await new Promise((resolve) => setTimeout(resolve, wait));
          const current = await api(`/v1/linuxmice/jobs/${job.id}`);
          if (current.state !== "running") return current;
        }
      } finally {
        runningJobs.delete(job.id);
        showJobs();
      }
    }
    // checked-job:begin
    // A command can finish with an error in its JSON response.
    async function checkedJob(request, fallback = "not done") {
      const job = await startJob(request);
      const error = job.view?.data?.error;
      if (job.state !== "done" || error || job.view?.error) {
        throw new Error(error?.message || job.view?.error || (typeof error === "string" && error) || fallback);
      }
      return job;
    }
    async function reportJob(request, success) {
      try {
        await checkedJob(request);
        $("meta").textContent = success;
      } catch (error) {
        $("meta").textContent = "failed: " + error.message;
      }
    }
    // checked-job:end
    function esc(value) { return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
    // httpURL is a link target from data (a component file, an advisory,
    // a finder row): http(s) only, so a javascript: or data: URL is never
    // one click away; "" otherwise.
    function httpURL(value) { const text = String(value ?? "").trim(); return /^https?:\/\//i.test(text) ? text : ""; }
    // formats:begin (read by pagescript_test.go through node)
    // The one size every page shows: under 1 KB in bytes, under 1 MB in
    // KB, then MB, GB, TB (powers of 1024).
    function bytes(n) { if (!n) return "0 B"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; }
    // lmice's words for a terminal, said for a person: a count whose word
    // ends in "(s)" or "(ies)" reads in the singular or the plural, and the
    // pointer to its JSON ("(-o json lists them)") is left out.
    function personText(text) {
      return String(text ?? "")
        .replace(/ ?\((?:-o|--format) json lists them\)/g, "")
        .replace(/\b(\d+)([a-zA-Z' -]*?)([a-zA-Z]+)\((s|es|ies)\)/g, (_, n, gap, word, end) => `${n}${gap}${word}${n === "1" ? (end === "ies" ? "y" : "") : end}`);
    }
    // formats:end
    // pill-words:begin (read by pagescript_test.go through node)
    const LEVEL = { "ready-to-clear": "ok", "not-received": "warn", cleared: "ok", "nothing-here": "", "found-elsewhere": "bad", unsearched: "warn", pass: "ok", fail: "bad", high: "bad", medium: "warn", core: "ok", alive: "ok", parked: "warn", retired: "", on: "ok", off: "", "logged in": "ok", "not logged in": "warn", same: "ok", current: "ok", ok: "ok", online: "ok", active: "ok", done: "ok", ready: "ok", info: "", repository: "", planned: "", dirty: "warn", behind: "warn", differs: "warn", "only-on": "warn", attention: "warn", warning: "warn", warn: "warn", "not-ready": "warn", unknown: "warn", "not-fetched": "warn", diverged: "bad", rewritten: "warn", "rewritten-left": "bad", followed: "ok", offline: "off", unreachable: "off", unhealthy: "bad", error: "bad", locked: "", held: "warn", failed: "bad", blocker: "bad", critical: "bad", "endpoint-outdated": "bad", missing: "warn", added: "ok", review: "warn", unavailable: "warn", skipped: "", due: "warn", never: "warn", applied: "ok", drifted: "warn", "not-applied": "", already: "", refused: "bad", unread: "warn", broken: "bad" };
    // A pill says lmice's code in words: a device that is off or out of
    // reach is "off" on every page, a dash between words a space
    // ("not-applied" reads "not applied"). level overrides the colour.
    const PILL_WORDS = { offline: "off", unreachable: "off" };
    function pillWord(code) { return PILL_WORDS[code] ?? String(code ?? "").replace(/-/g, " "); }
    function pill(code, level) { return `<span class="pill ${level ?? LEVEL[code] ?? ""}">${esc(pillWord(code))}</span>`; }
    // An off device last, in the order given otherwise.
    function offLast(list, isOff) { return list.map((x, i) => [x, i]).sort((a, b) => isOff(a[0]) - isOff(b[0]) || a[1] - b[1]).map(([x]) => x); }
    function stateOff(state) { return state === "offline" || state === "unreachable"; }
    // pill-words:end
    // A device whose data stays on it (data = "local" in the fleet file,
    // ADR 0120): LinuxMice manages it and moves none of its data.
    function dataStays(data) {
      return data === "local" ? `<br><span class="pill" title="data = &quot;local&quot; in the fleet file: lmice manages this device and copies or shows none of its files, repositories, history or screen on another device">data stays on it</span>` : "";
    }
    function meta(view) {
      if (!view) return "";
      if (!view.available) return "";
      // A view's last answer can be from an earlier day (kept across restarts): then the date too.
      const at = view.generated_at ? new Date(view.generated_at) : null;
      const when = !at ? "" : at.toDateString() === new Date().toDateString() ? at.toLocaleTimeString() : at.toLocaleString();
      // How old the answer is (kept up to date by the clock below), and a
      // refresh that failed, quietly: the answer shown is the one before.
      const ago = at ? `<span data-read-at="${esc(view.generated_at)}">${esc(readAgo(at))}</span> · ` : "";
      const failed = view.refresh_error ? ` · <span class="muted" title="${esc(view.refresh_error)}">the last refresh failed: ${esc(String(view.refresh_error).split("\n").pop().slice(0, 120))}</span>` : "";
      return `${ago}<code>$ ${esc(view.command)}</code> · ${esc(when)} · ${(view.duration_ms / 1000).toFixed(1)}s${esc(exitWords(view))}${view.updating ? " · updating for the new lmice…" : view.stale ? " · refreshing…" : ""}${failed}`;
    }
    // exit-words:begin (read by pagescript_test.go through node)
    // How the command ended, for a person: nothing when it worked; lmice's
    // exit 1 when the only devices it failed on are off or out of reach is
    // no failure of the command, so it says how many were not reached; 4
    // is something found to read.
    function exitWords(view) {
      const code = view?.exit_code ?? 0;
      if (!code) return "";
      if (code === 4) return " · found something to read";
      const rows = Array.isArray(view.data?.devices) ? view.data.devices : [];
      const state = (r) => r.state || r.status || "";
      const away = rows.filter((r) => stateOff(state(r))).length;
      if (code === 1 && away && !rows.some((r) => /^(failed|error)$/.test(state(r)))) return ` · ${away} device${away === 1 ? "" : "s"} not reached`;
      return ` · exit ${code}`;
    }
    // exit-words:end
    // "updated 3 min ago" for an answer made at a time.
    function readAgo(at) {
      const s = Math.max(0, (Date.now() - at.getTime()) / 1000);
      if (s < 60) return "updated just now";
      if (s < 3600) return `updated ${Math.round(s / 60)} min ago`;
      if (s < 86400 * 2) return `updated ${Math.round(s / 3600)} h ago`;
      return `updated ${Math.round(s / 86400)} days ago`;
    }
    setInterval(() => { document.querySelectorAll("[data-read-at]").forEach((el) => { el.textContent = readAgo(new Date(el.dataset.readAt)); }); }, 30000);
    function filterText() { return $("search").value.trim().toLowerCase(); }
    function verdictFilter(code) {
      const want = $("verdict").value;
      if (!want) return true;
      if (want === "!same") return code !== "same";
      return code === want;
    }
    function fleetDevices() {
      const devices = state.views.devices?.data?.devices?.map((d) => d.id) || state.views.map?.data?.devices?.map((d) => d.device) || [];
      return [...new Set(devices)];
    }
    function viewName() { return { repos: "map", folders: "map", move: "devices", setup: "devices", start: "standalone" }[state.tab] || state.tab; }
    // Pages that answer for one device (the selector at the top): their lmice command takes --device.
    const perDeviceTabs = ["selfhost", "guard"];
    function viewKey(name) { return perDeviceTabs.includes(name) ? `${name}:${state.hostDevice}` : name; }

    async function load(force) {
      if ($("toolbar")) $("toolbar").style.display = "";
      if (state.tab === "voice") { renderVoice(); checkVoice(); return; }
      if (state.tab === "vault") { loadVault(); return; }
      if (state.tab === "compare") { renderCompareForm(); return; }
      if (state.tab === "cve") { renderCveForm(force); return; }
      if (state.tab === "lan") { renderLanForm(force); return; }
      if (state.tab === "remove") { renderRemoveForm(); return; }
      if (state.tab === "files") { renderFiles(force); return; }
      if (["services", "ports", "display", "windows", "debloat", "schedules", "inventory", "skills", "ios"].includes(state.tab)) { loadDeviceView(state.tab, force); return; }
      const name = viewName();
      let path = `/v1/linuxmice/${name}`;
      const params = new URLSearchParams();
      if (perDeviceTabs.includes(name) && state.hostDevice) params.set("device", state.hostDevice);
      if (force) params.set("refresh", "1");
      if ([...params].length) path += `?${params}`;
      const key = viewKey(name);
      // A kept (stale) answer is asked for again by api() itself, whichever
      // part asked for it (followStale).
      if (!force && state.views[key]) { render(); return; }
      $("meta").textContent = "";
      $("view").innerHTML = "";
      $("cards").innerHTML = "";
      const stop = showRunning($("view"), name);
      try {
        state.views[key] = await api(path);
      } catch (error) {
        stop();
        if (viewName() !== name) return;
        $("view").innerHTML = failBox(TAB_TITLE() || name, error);
        return;
      } finally { stop(); }
      if (viewName() !== name) return;
      render();
    }
    // The tab's own name, for a message about it.
    function TAB_TITLE() { return document.querySelector(`#tabs [data-tab="${state.tab}"]`)?.childNodes[0]?.textContent.trim() || ""; }
    // How long a view usually takes: the ones that ask every device take
    // seconds to a minute, the rest about a second.
    const SLOW_VIEWS = { map: "about a minute", deps: "about a minute", ssh: "about a minute", upkeep: "10 to 20 seconds", rootuse: "about 30 seconds", intrusion: "about 20 seconds", events: "about 15 seconds", eol: "up to 10 seconds", devices: "up to 10 seconds", health: "up to 10 seconds", hardware: "a few seconds", servers: "a few seconds", privacy: "up to 10 seconds", harden: "a few seconds", cve: "a few seconds", vpn: "up to a minute", windows: "10 to 25 seconds", checkouts: "10 to 20 seconds", handover: "a few minutes (it asks every device and reads every file's checksum; longer when it hashes the folders again)" };
    // While a view is made: which command runs, how long it may take, and
    // the seconds so far. Returns the function that stops the clock.
    function showRunning(box, name) {
      const started = Date.now();
      const take = SLOW_VIEWS[name] || "a few seconds";
      box.innerHTML = `<div class="panel running" role="status"><p><span class="spinner" aria-hidden="true"></span> Asking lmice for this page: usually ${esc(take)}. <span class="muted" data-elapsed>0 s</span></p></div>`;
      const panel = box.querySelector(".panel.running");
      const timer = setInterval(() => {
        const el = panel.querySelector("[data-elapsed]");
        if (!panel.isConnected) { clearInterval(timer); return; }
        el.textContent = `${Math.round((Date.now() - started) / 1000)} s`;
      }, 1000);
      // Only its own panel: another page's may be showing by now.
      return () => { clearInterval(timer); panel.remove(); };
    }

    function render() {
      if (state.tab === "voice") { renderVoice(); return; }
      if (state.tab === "vault") { renderVault(); return; }
      const name = viewName();
      const view = state.views[viewKey(name)];
      $("verdict").style.display = state.tab === "repos" || state.tab === "folders" ? "" : "none";
      $("search").style.display = "";
      $("hostDevice").style.display = perDeviceTabs.includes(state.tab) ? "" : "none";
      $("meta").innerHTML = meta(view);
      $("cards").innerHTML = "";
      if (!view || !view.data || (view.error && view.data.error)) {
        // Network: each device's internet does not wait for lmice's own network.
        if (state.tab === "net") {
          $("view").innerHTML = internetPanel() + OWN_NET_HEAD + failBox("lmice's own network", viewError(view, "lmice gave no answer"));
          showInternet();
          loadInternet();
          return;
        }
        // Sign-in: browser sessions and SSO apps do not wait for lmice identity.
        if (state.tab === "identity") {
          renderIdentityUnavailable(viewError(view, "lmice gave no answer"));
          return;
        }
        $("view").innerHTML = failBox(TAB_TITLE() || name, viewError(view, "lmice gave no answer"));
        return;
      }
      ({ attention: renderAttention, repos: renderRepos, folders: renderFolders, devices: renderDevices, move: renderMove, upkeep: renderUpkeep, agents: renderAgents, projects: renderProjects, tools: renderTools, setup: renderSetup, integrations: renderIntegrations, handover: renderHandover, selfhost: renderSelfhost, backups: renderBackups, https: renderHttps, hardware: renderHardware, fleetfile: renderFleetFile, start: renderStart, modules: renderModules, net: renderNet, tailnet: renderTailnet, vpn: renderVpn, cve: renderCve, lan: renderLan, router: renderRouter, checkouts: renderCheckouts, flows: renderFlows, browsers: renderBrowsers, github: renderGithub, guard: renderGuard, servers: renderServers, pages: renderPages, tests: renderTests, apps: renderApps, identity: renderIdentity, org: renderOrg, changes: renderChanges, rescue: renderRescue })[state.tab](view.data);
      jumpToSection();
    }
