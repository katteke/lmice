// The change handler, search and find, keys, and the start: capabilities, badge, first page.
    $("view").addEventListener("change", (event) => {
      const group = event.target.dataset?.tweakGroup;
      if (group !== undefined) {
        $("view").querySelectorAll("input[data-tweak-item]").forEach((box) => { if (box.dataset.group === group) box.checked = event.target.checked; });
        return;
      }
      if (event.target.id === "moveA") { state.move.a = event.target.value; state.move.result = null; renderMove(); }
      if (event.target.id === "moveB") { state.move.b = event.target.value; state.move.result = null; renderMove(); }
      if (event.target.id === "setupDevice") { state.setup.device = event.target.value; if (state.setup.like === state.setup.device) state.setup.like = ""; state.setup.result = null; renderSetup(); }
      if (event.target.id === "setupLike") { state.setup.like = event.target.value; state.setup.result = null; renderSetup(); }
    });
    async function fillHostDevices() {
      if (!fleetDevices().length) {
        try { state.views.devices = await api("/v1/linuxmice/devices"); } catch (_) { /* only this node is offered */ }
      }
      const devices = fleetDevices();
      const select = $("hostDevice");
      const current = state.hostDevice;
      select.innerHTML = `<option value="">${esc(state.caps?.device || "this node")} (this node)</option>` + devices.filter((d) => d !== state.caps?.device).map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
      select.value = current;
    }
    $("hostDevice").addEventListener("change", () => { state.hostDevice = $("hostDevice").value; load(false); });
    // Search, one box at the top of the menu (/ focuses it). As you type it
    // shows, in the menu, the services, devices and servers whose name,
    // device, address or purpose matches (lmice find, read once and kept,
    // matched here the way lmice find matches: every word, case ignored),
    // and only the pages that match; and the open page keeps only the rows
    // and panels that match (pages with their own filter, repos, folders,
    // ..., use it). Enter opens the best match, the arrows move between
    // them, Escape clears.
    const OWN_FILTER = ["repos", "folders", "selfhost", "integrations", "tools", "projects", "vault"];
    state.find = { view: null, at: 0, loading: false, pick: -1, items: [] };
    function searchWords() { return filterText().split(/\s+/).filter(Boolean); }
    // How well a name answers the first word: 0 it is the word, 1 starts
    // with it, 2 holds it, 3 a match elsewhere (lmice find's order).
    function nameScore(names, word) {
      const n = names.map((x) => String(x || "").toLowerCase());
      return n.includes(word) ? 0 : n.some((x) => x.startsWith(word)) ? 1 : n.some((x) => x.includes(word)) ? 2 : 3;
    }
    async function loadFind() {
      const f = state.find;
      if (f.loading || (f.view && Date.now() - f.at < 60000)) return;
      f.loading = true;
      try {
        f.view = await api("/v1/linuxmice/find");
        // A kept answer while a fresh one is made: ask again shortly.
        f.at = f.view.stale ? Date.now() - 55000 : Date.now();
      } catch (error) {
        f.view = { error: error.message };
        f.at = Date.now() - 50000;
      } finally { f.loading = false; }
      if (filterText()) showFinds();
    }
    function findWhere(r) {
      const mark = r.state ? ` · <span class="${LEVEL[r.state] === "ok" || r.state === "online" ? "ok" : stateOff(r.state) ? "" : ["missing", "failed"].includes(r.state) ? "bad" : "warn"}">${esc(pillWord(r.state))}</span>` : "";
      if (r.kind === "service") return `${esc(r.device)} · ${esc(r.how || "service")}${mark}`;
      return `${esc(r.kind)}${r.offline ? " · off" : ""}`;
    }
    function showFinds() {
      const words = searchWords(), box = $("finds"), f = state.find;
      const title = (tab) => (PAGES[tab] || [tab, ""]);
      // Pages: the menu itself keeps the matching ones; a group with none left goes.
      let pages = [];
      document.querySelectorAll("#pagelist button[data-tab]").forEach((b) => {
        const tab = b.dataset.tab, [name, lead] = title(tab);
        const hit = !words.length || words.every((w) => `${tab} ${name} ${lead}`.toLowerCase().includes(w));
        b.classList.toggle("miss", !hit);
        b.classList.remove("on");
        if (hit && words.length && !b.hidden) pages.push({ el: b, score: nameScore([name, tab], words[0]) });
      });
      togglePages(words.length > 0);
      // While searching, More pages is open so its matches show; closed
      // again after, unless the page shown is in it.
      const more = $("morePages");
      if (words.length && !more.open) { more.open = true; more.dataset.bySearch = "1"; }
      else if (!words.length && more.dataset.bySearch) { delete more.dataset.bySearch; more.open = !narrowWindow() && !!more.querySelector("button.active"); }
      for (const group of more.querySelectorAll(".page-group")) {
        group.hidden = !group.querySelector("button[data-tab]:not(.miss):not([hidden])");
        group.open = words.length ? !group.hidden : !!group.querySelector("button.active");
      }
      more.hidden = !!words.length && !more.querySelector(".page-group:not([hidden])");
      if (!words.length) { box.hidden = true; box.innerHTML = ""; f.items = []; f.pick = -1; return; }
      if (!f.view) loadFind();
      const all = f.view?.data?.results || [];
      const found = all.map((r) => {
        const text = [r.kind, r.id, r.name, r.device, r.how, r.state, r.url, r.from_name, r.does, r.kind === "feature" ? r.command : "", ...(r.ports || []).map((p) => p.split(" ")[0])].join(" ").toLowerCase();
        return words.every((w) => text.includes(w)) ? { r, score: nameScore([r.name, r.id], words[0]) } : null;
      }).filter(Boolean).sort((a, b) => a.score - b.score);
      const groups = { Services: [], Features: [], "Devices and servers": [] };
      for (const x of found) {
        const group = x.r.kind === "service" ? "Services" : x.r.kind === "feature" ? "Features" : "Devices and servers";
        groups[group].push(x);
      }
      // A feature opens its page; one without a page shows its command.
      const featureRow = (x, i) => {
        const page = featurePage(x.r), first = String(x.r.command || "").split(";")[0].trim();
        const body = `<span class="name">${esc(x.r.name)}</span><span class="where">${page ? `${esc(PAGES[page][0])} · ` : ""}${esc(first)}</span><span class="does">${esc(x.r.does)}</span>`;
        return `<div class="find" data-find="${i}">${page ? `<button type="button" data-find-open="${i}" title="${esc(`Open ${PAGES[page][0]}: ${x.r.command}`)}">${body}</button>` : `<div title="${esc(x.r.command)}">${body}</div>`}</div>`;
      };
      const row = (x, i) => x.r.kind === "feature" ? featureRow(x, i) : `<div class="find" data-find="${i}"><button type="button" data-find-open="${i}" title="${esc(x.r.kind === "service" ? `Show it on ${x.r.from === "fleet-file" ? "Services" : "Self-hosting"}: ${x.r.command}` : `Show it on ${x.r.kind === "server" ? "Servers" : "Devices"}: ${x.r.command}`)}"><span class="name">${esc(x.r.name)}</span><span class="where">${findWhere(x.r)}</span>${x.r.does ? `<span class="does">${esc(x.r.does)}</span>` : ""}</button>${httpURL(x.r.url) ? `<a class="open" href="${esc(httpURL(x.r.url))}" target="_blank" rel="noopener noreferrer" title="Open ${esc(x.r.url)}">${esc(x.r.url.replace(/^https?:\/\//, "").replace(/\/$/, ""))}</a>` : ""}</div>`;
      let html = "";
      f.items = [];
      for (const [label, matches] of Object.entries(groups)) {
        if (!matches.length) continue;
        html += `<div class="group">${label}</div>`;
        for (const x of matches) {
          html += row(x, f.items.length);
          f.items.push({ find: x.r, score: x.score });
        }
      }
      for (const p of pages) f.items.push({ page: p.el, score: p.score });
      if (!f.view || f.loading && !all.length) html += `<p class="note">Looking through the fleet…</p>`;
      else if (f.view.error) html += `<p class="note">The fleet was not searched: ${esc(f.view.error)}</p>`;
      else if (!f.items.length) html += '<p class="none">No matching pages or fleet results.</p>';
      (f.view?.data?.notes || []).forEach((n) => { html += `<p class="note">Not searched: ${esc(n)}</p>`; });
      if (pages.length) html += `<div class="group">Pages</div>`;
      box.innerHTML = html;
      box.hidden = false;
      // The best match is picked: Enter opens it.
      f.pick = f.items.length ? f.items.reduce((best, item, i) => item.score < f.items[best].score ? i : best, 0) : -1;
      markPick();
    }
    function markPick() {
      const f = state.find;
      $("finds").querySelectorAll(".find").forEach((el) => el.classList.remove("on"));
      document.querySelectorAll("#pagelist button.on").forEach((el) => el.classList.remove("on"));
      const item = f.items[f.pick];
      if (!item) return;
      const el = item.page || $("finds").querySelector(`.find[data-find="${f.pick}"]`);
      if (!el) return;
      el.classList.add("on");
      el.scrollIntoView({ block: "nearest" });
    }
    // feature-page:begin (read by find_page_test.go through node)
    // The page of a feature lmice find found (its id is its command path,
    // "power recover"): the page whose view runs the longest part of that
    // path (micedale's views and their commands, from capabilities), else
    // a page named as the command. A view drawn on another page's panel
    // (power recover's on Devices) names that page here.
    const VIEW_PAGE = { map: "repos", standalone: "start", health: "devices", power: "devices", "power-recover": "devices", "link-health": "devices", "link-power": "devices", disk: "devices", describe: "devices", tweaks: "devices", attentionlog: "attention", servicesfleet: "services", fleetdiff: "fleetfile", githubpush: "github", "windows-space": "windows", installer: "devices", rollspending: "tools", runtimes: "inventory", steps: "integrations", conversations: "agents" };
    function featurePage(r, views = state.caps?.views || {}) {
      const words = String(r.id || "").split(" ").filter(Boolean);
      let best = "", len = 0;
      for (const [view, command] of Object.entries(views)) {
        const path = String(command || "").split(" ").filter(Boolean);
        const tab = PAGES[view] ? view : VIEW_PAGE[view];
        if (tab && PAGES[tab] && path.length > len && path.length <= words.length && path.every((w, i) => words[i] === w)) { best = tab; len = path.length; }
      }
      return best || (PAGES[words[0]] ? words[0] : "");
    }
    // feature-page:end
    // A result opens the page and row that show it: a service on
    // Self-hosting for its device (the fleet file's own on Services), a
    // device on Devices, a server on Servers.
    function openFind(r) {
      const page = r.kind === "feature" ? featurePage(r) : "";
      if (r.kind === "feature" && !page) return;
      $("search").value = "";
      showFinds();
      if (page) { setTab(page); return; }
      if (r.kind === "service" && r.from === "fleet-file") { state.opsDevice = opsChosen.services = r.device; setTab("services"); return; }
      if (r.kind === "service") { state.hostDevice = r.device === state.caps?.device ? "" : r.device; setTab(`selfhost/svc-${r.id}`); return; }
      setTab(r.kind === "server" ? `servers/server-${r.id}` : `devices/device-${r.id}`);
    }
    function openPick() {
      const item = state.find.items[state.find.pick];
      if (!item) return false;
      if (item.page) { $("search").value = ""; const tab = item.page.dataset.tab; showFinds(); setTab(tab); } else openFind(item.find);
      return true;
    }
    $("finds").addEventListener("click", (event) => {
      const b = event.target.closest("button[data-find-open]");
      if (!b) return;
      const r = state.find.items[Number(b.dataset.findOpen)]?.find;
      if (r) openFind(r);
    });
    // page-filter:begin
    function applySearch() {
      const q = filterText();
      if (OWN_FILTER.includes(state.tab)) return;
      const hits = (el) => !q || el.textContent.toLowerCase().includes(q);
      const view = $("view");
      view.querySelectorAll("tbody tr").forEach((row) => { row.hidden = !hits(row); });
      view.querySelectorAll(".panel, .card, details").forEach((box) => {
        const title = box.querySelector("h3, summary, strong");
        if (title && q && title.textContent.toLowerCase().includes(q)) { box.querySelectorAll("tbody tr").forEach((row) => { row.hidden = false; }); }
      });
      view.querySelectorAll(".panel, .card").forEach((box) => { box.hidden = !hits(box); });
      $("cards").querySelectorAll(".card").forEach((card) => { card.hidden = !hits(card); });
      // A table whose rows are all hidden goes too (its header alone says nothing).
      view.querySelectorAll(".scroll").forEach((box) => { const rows = box.querySelectorAll("tbody tr"); if (rows.length) box.hidden = ![...rows].some((row) => !row.hidden); });
      let none = view.querySelector(".search-none");
      const rest = [...view.children].filter((el) => !el.classList.contains("search-none"));
      const empty = q && rest.length && ![...view.querySelectorAll(".panel, .card, tbody tr")].some((el) => !el.hidden) && !rest.some((el) => !el.matches(".panel, .card, .scroll") && hits(el));
      // This view is observed. Writing the same text again queues a search every frame.
      if (empty && !none) {
        none = document.createElement("div");
        none.className = "empty search-none";
        none.setAttribute("role", "status");
        none.textContent = "No matches on this page.";
        view.prepend(none);
      }
      if (none) none.hidden = !empty;
    }
    // page-filter:end
    let searchQueued = false;
    new MutationObserver(() => { if (searchQueued) return; searchQueued = true; requestAnimationFrame(() => { searchQueued = false; applySearch(); explainDisabled(); }); }).observe($("view"), { childList: true, subtree: true });
    // With changes off, a greyed button says why when pointed at.
    function explainDisabled() {
      if (!state.caps || state.caps.actions_enabled) return;
      const hint = actionsOffHint();
      for (const b of document.querySelectorAll("main button:disabled:not([title])")) b.title = hint;
    }
    let slashFocusedAt = 0;
    $("search").addEventListener("beforeinput", (event) => {
      if (Date.now() - slashFocusedAt < 150 && event.data === "/") {
        event.preventDefault();
        slashFocusedAt = 0;
      }
    });
    $("search").addEventListener("input", () => {
      if (Date.now() - slashFocusedAt < 150 && $("search").value === "/") {
        $("search").value = "";
        slashFocusedAt = 0;
      }
      if (OWN_FILTER.includes(state.tab)) render();
      applySearch();
      showFinds();
    });
    // The fleet's list is read when the box is first used, not on every page load.
    $("search").addEventListener("focus", loadFind);
    $("search").addEventListener("keydown", (event) => {
      const f = state.find;
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        if (!f.items.length) return;
        event.preventDefault();
        f.pick = (f.pick + (event.key === "ArrowDown" ? 1 : -1) + f.items.length) % f.items.length;
        markPick();
      }
      // Kept from the window's keydown, which would forget the row to show.
      if (event.key === "Enter") { event.stopPropagation(); if (openPick()) $("search").blur(); }
      if (event.key === "Escape") { $("search").value = ""; $("search").dispatchEvent(new Event("input")); }
    });
    // search-slash:begin (read by pagefixes_test.go through node)
    function handleGlobalSlash(event, box = $("search")) {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return false;
      if (event.target?.closest?.("input, textarea, select, [contenteditable]")) return false;
      event.preventDefault();
      event.stopPropagation?.();
      if (typeof slashFocusedAt !== "undefined") slashFocusedAt = Date.now();
      if (box) { box.focus(); box.select?.(); }
      return true;
    }
    // search-slash:end
    document.addEventListener("keydown", (event) => { handleGlobalSlash(event); });
    $("verdict").addEventListener("change", render);
    $("refresh").addEventListener("click", () => { if (state.tab === "move") { state.move.result = null; } if (state.tab === "devices") { state.views.health = null; } load(true); });
    $("diffRun").addEventListener("click", runDiff);
    $("diffPatch").addEventListener("change", runDiff);
    $("diffClose").addEventListener("click", () => $("diffDialog").close());

    (async () => {
      try { state.caps = await api("/v1/linuxmice/capabilities"); } catch (_) { state.caps = null; }
      hideOffModules();
      capsNotice();
      api("/v1/linuxmice/devices").then((view) => { state.views.devices = view; }).catch(() => {});
      // The badge, on any page; a kept answer's fresh one redraws it
      // (followStale).
      api("/v1/linuxmice/attention").then((view) => { state.views.attention = state.views.attention || view; showAttentionCount(view.data); }).catch(() => {});
      api("/v1/linuxmice/standby").then((view) => { if (view.data) standbyBanner(view.data); }).catch(() => {});
      // A machine in no fleet yet starts on Start a fleet.
      let first = location.hash.slice(1) || "attention";
      try {
        const view = await api("/v1/linuxmice/standalone");
        state.views.standalone = view;
        if (view.data && !view.error && !view.data.fleet_file) { $("startTab").hidden = false; if (!location.hash) first = "start"; }
      } catch (_) { /* an older lmice: the page as before */ }
      setTab(first, false);
    })();
