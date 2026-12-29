// Attention page: lmice attention last -o json (and attention log --since 30d).

    // Attention as a to-do and notification list (one line per item is
    // too much text to read once there are a hundred). Four tiers in
    // order: Now (critical), For you to do (the steps only you can take),
    // To look at (warnings), Later (info). lmice attention groups the items
    // itself (its JSON's groups, lmicego/attentiongroups.go: many of one kind on a
    // device, or one kind on several devices, are one entry with its
    // members' ids, already in the order to read them); this page draws
    // them, each entry with one next action: the read-only command that
    // lists them (Copy), the GUI's button, or the GUI page. Details only
    // when opened.
    // attention-page:begin
    // attention-groups:begin (read by attention_test.go through node)
    // The device an item is about: its subject's first part ("dev:/path",
    // "dev/rule/what", "dev").
    function attDevice(item) { return String(item.subject || "").split(/[:/]/)[0]; }
    // A title without the "device: " it starts with when the entry is about
    // that one device (shown beside it); as a row's title, from a capital,
    // except a package's ecosystem ("npm"), which keeps its own case.
    function attShort(title, device, row = true, keepCase = false) {
      let t = String(title || "");
      while (device && t.startsWith(device + ": ")) t = t.slice(device.length + 2);
      return row && !keepCase ? t.replace(/^./, (c) => c.toUpperCase()) : t;
    }
    // The tiers, each a list of entries {key, tier, kind, severity, title,
    // devices, items, group, command, page, since, off}. Without groups (an
    // older lmice) each item is an entry of its own.
    function attentionTiers(data) {
      const items = data?.items || [];
      const byId = new Map(items.map((i) => [i.id, i]));
      const groups = data?.groups || items.map((i) => ({ id: i.id, kind: String(i.id || "").split(":")[0], severity: i.severity, reminder: i.kind === "reminder", title: i.title, detail: i.detail, fix: i.fix, devices: i.kind === "reminder" ? [] : [attDevice(i)].filter(Boolean), action: i.action, since: i.since, off: i.off, members: [i.id] }));
      const tiers = { now: [], todo: [], look: [], later: [] };
      for (const g of groups) {
        const tier = g.reminder ? "todo" : g.severity === "critical" ? "now" : g.severity === "warn" ? "look" : "later";
        const members = (g.members || []).map((id) => byId.get(id)).filter(Boolean);
        const devices = g.devices || [];
        const group = members.length > 1;
        tiers[tier].push({
          key: g.id, tier, kind: g.kind, severity: g.severity, group, devices,
          items: members.length ? members : [g],
          title: tier === "todo" && !group ? g.title : attShort(g.title, devices.length === 1 ? devices[0] : "", true, g.kind === "deps" && !group),
          fix: g.fix || "", command: g.command || "", page: g.page || "", action: g.action,
          since: g.since || 0, off: g.off || 0,
        });
      }
      return tiers;
    }
    // "3 days", "5 hours", "40 minutes": how long, as lmice attention says it.
    function attOpenFor(seconds) {
      const [n, one, many] = seconds < 3600 ? [Math.max(1, Math.floor(seconds / 60)), "minute", "minutes"] : seconds < 86400 ? [Math.floor(seconds / 3600), "hour", "hours"] : [Math.floor(seconds / 86400), "day", "days"];
      return `${n} ${n === 1 ? one : many}`;
    }
    // An entry's age beside its title: "open 3 days", and "device off since
    // DATE" while its device is off or held (its critical is not sent again
    // until it is back).
    // A group names the members' devices that are off when not all of its
    // devices are: "beta off since DATE", not "device off" for one of five.
    function attAge(e, now) {
      const parts = [];
      if (e.since) parts.push(`open ${attOpenFor(Math.max(0, now - e.since))}`);
      if (e.off) {
        const day = new Date(e.off * 1000).toISOString().slice(0, 10);
        const off = [...new Set((e.items || []).filter((i) => i.off).map(attDevice).filter(Boolean))];
        const some = (e.devices || []).length > 1 && off.length && off.length < e.devices.length;
        parts.push(some ? `${off.join(", ")} off since ${day}` : `device off since ${day}`);
      }
      return parts.join(" · ");
    }
    // Network first: the items lmice marks network (a device's internet
    // down or cut: a VPN that broke or holds the internet off, no default
    // route), each as one sentence and its one button's action, the
    // critical ones first. This page is reached over the tailnet, which
    // keeps working while the internet does not.
    function attentionNetwork(data) {
      const items = (data?.items || []).filter((i) => i.network);
      const rank = { critical: 0, warn: 1 };
      return items.sort((a, b) => (rank[a.severity] ?? 2) - (rank[b.severity] ?? 2)).map((i) => {
        const device = attDevice(i);
        return { id: i.id, device, severity: i.severity, title: attShort(i.title, device), detail: i.detail || "", fix: i.fix || "", action: i.action && i.action.kind !== "open" ? i.action : null };
      });
    }
    // An entry's page, at its device's section where the entry is about
    // one device and the page has a section per device (data-section).
    const DEVICE_SECTIONS = { devices: "device-", servers: "server-" };
    function attPageRoute(e) {
      const devices = e.devices || [];
      return devices.length === 1 && DEVICE_SECTIONS[e.page] ? `${e.page}/${DEVICE_SECTIONS[e.page]}${devices[0]}` : e.page;
    }
    // attention-groups:end
    // attention-sentence:begin (read by pagescript_test.go through node)
    // The sentence at the top: how much needs you, in plain words. Each
    // number counts the rows below it, as the menu's count does: a group
    // of many items is one row.
    function attentionSentence(tiers, incomplete) {
      const n = (t) => tiers[t].length;
      const now = n("now"), todo = n("todo"), look = n("look"), later = n("later");
      if (incomplete && !now && !todo && !look) return "Some checks failed.";
      if (!now && !todo && !look) return later ? `Nothing needs you now. ${later} for later.` : "Nothing needs you now.";
      const parts = [];
      if (now) parts.push(`${now} ${now === 1 ? "thing needs" : "things need"} you now`);
      if (todo) parts.push(`${todo} ${todo === 1 ? "step is" : "steps are"} yours to do`);
      if (look) parts.push(`${look} ${look === 1 ? "thing is" : "things are"} worth a look`);
      const last = parts.pop();
      return (parts.length ? `${parts.join(", ")} and ${last}` : last).replace(/^./, (c) => c.toUpperCase()) + ".";
    }
    // The record's words said for a person (personText), before drawing.
    function attentionForPerson(data) {
      const plain = (x) => Object.assign({}, x, { title: personText(x.title), detail: personText(x.detail), fix: personText(x.fix) });
      return Object.assign({}, data, { items: (data?.items || []).map(plain), groups: data?.groups ? data.groups.map(plain) : data?.groups });
    }
    // attention-sentence:end
    // A logbook line's kind: appeared or raised with its severity, resolved
    // as done.
    function attEventCell(e) {
      if (e.kind === "resolved") return `${pill("done")} resolved`;
      const level = { critical: "critical", warn: "warn" }[e.severity] || "info";
      return `${pill(level)} ${esc(e.kind === "raised" ? `raised to ${e.severity}` : "appeared")}`;
    }
    function attCommandLine(command) {
      return `<span class="att-cmd"><code>${esc(command)}</code><button type="button" class="att-copy" data-att-copy="${esc(command)}" aria-label="Copy the command ${esc(command)}">Copy</button></span>`;
    }
    // The command each of Attention's buttons runs, as its job does (the
    // confirmation shows it; with changes off the page shows it to copy).
    const ATT_FIX_COMMANDS = {
      "server-update": (id) => `lmice servers update ${id} --yes --format json`,
      "server-reboot": (id) => `lmice servers reboot ${id} --yes --format json`,
      "backups-pull": () => "lmice backups pull --yes --format json",
      "clean-emergency": (id, device) => `lmice clean --emergency --device ${device} --yes --format json`,
      "agents-desktop-on": (id, device) => `lmice agents desktop on --device ${device} --yes --format json`,
      "org-fix": (id, device) => `lmice org fix ${device} ${id} --yes --format json`,
      "service-restart": (id, device) => `lmice services restart ${id} --device ${device} --yes`,
      "deps-fix": (id, device) => `lmice deps fix -d ${device} --advisory ${id} -y`,
      "vpn-off": (id, device) => `lmice vpn off -d ${device} -y`,
    };
    function renderAttention(data) {
      showAttentionCount(data);
      data = attentionForPerson(data);
      const canChange = state.caps?.actions_enabled;
      const can = canChange ? "" : "disabled";
      const tiers = attentionTiers(data);
      state.attOpen = state.attOpen || new Set();
      const devs = (e) => e.devices.length ? `<span class="att-where">${e.devices.map(esc).join(", ")}</span>` : "";
      // A step lmice can run (lmice steps) has its job as its action: its
      // button runs that job of fixed words. A reminder whose action opens
      // a page (PAGE or PAGE/SECTION) has a button that goes there.
      state.stepJobs = [];
      const todoRow = (e) => {
        const i = e.items[0], a = e.action || i.action || {}, job = a.kind && a.kind !== "open";
        let act = "";
        if (job) {
          const n = state.stepJobs.push(a) - 1;
          act = `<button class="primary" data-step-job="${n}" type="button" ${can}>${esc(a.label)}…</button> <span class="muted" id="stepMessage-${n}" role="status"></span>`;
        } else if (a.kind === "open") act = `<button class="primary" data-open-page="${esc(a.id)}" type="button">${esc(a.label)}</button>`;
        if (e.group) return row(e, act, `<ol class="att-items">${e.items.map((s) => `<li><b>${esc(personText(s.title))}</b><span class="muted">${esc(personText(s.fix))}</span></li>`).join("")}</ol>`);
        return row(e, act, `${i.detail ? `<p>${esc(personText(i.detail))}</p>` : ""}<p class="att-how">${esc(personText(i.fix))}</p>`);
      };
      const findingAction = (e) => {
        const i = e.items[0], a = !e.group && i.action;
        const parts = [];
        // Changes off here: the command to run (or the fix in words), not a
        // greyed button.
        if (a && a.kind !== "open" && (canChange || (!e.command && (e.group || !i.fix)))) parts.push(`<button class="primary" data-fix="${esc(a.kind)}" data-id="${esc(a.id || "")}" data-device="${esc(a.device || "")}" data-label="${esc(a.label)}" data-title="${esc(personText(i.title))}" type="button" ${can}>${esc(a.label)}…</button>`);
        else if (e.command) parts.push(attCommandLine(e.command));
        else if (!e.group && i.fix) parts.push(`<span class="att-how">${esc(personText(i.fix))}</span>`);
        if (e.page && PAGES[e.page]) parts.push(`<button type="button" class="att-page" data-open-page="${esc(attPageRoute(e))}">Open ${esc(PAGES[e.page][0])}</button>`);
        return parts.join("");
      };
      // One line each in an opened group: its title (with its device when
      // the entry spans several), its detail (expandable when long), and its
      // fix inline so a grouped item never forces a CLI fallback.
      const itemLine = (i, many) => {
        const d0 = attDevice(i), t = many ? `${d0}: ${attShort(i.title, d0, false)}` : attShort(i.title, d0, false);
        const d = String(i.detail || ""), fix = String(i.fix || "");
        const showDetail = d && !t.toLowerCase().includes(d.slice(0, 40).toLowerCase());
        const detailHtml = !showDetail ? "" : d.length > 220
          ? `<details class="att-item-more"><summary class="muted">${esc(d.slice(0, 220))}…</summary><span class="muted">${esc(d)}</span></details>`
          : `<span class="muted">${esc(d)}</span>`;
        const fixHtml = fix ? `<span class="att-how">Fix: ${esc(fix)}</span>` : "";
        return `<li><b>${esc(t)}</b>${detailHtml}${fixHtml}</li>`;
      };
      const drawer = (e) => {
        if (!e.group) {
          const i = e.items[0];
          return `${i.detail ? `<p>${esc(personText(i.detail))}</p>` : ""}${i.fix ? `<p class="att-how">${esc(personText(i.fix))}</p>` : ""}`;
        }
        return `<ul class="att-items">${e.items.map((i) => itemLine(i, e.devices.length > 1)).join("")}</ul>`;
      };
      const now = Date.now() / 1000;
      const age = (e) => { const a = attAge(e, now); return a ? `<span class="att-age${e.since && now - e.since >= 86400 ? " old" : ""}">${esc(a)}</span>` : ""; };
      const row = (e, action, body) => {
        const open = state.attOpen.has(e.key);
        return `<li class="att-row ${e.tier}"><details data-att-key="${esc(e.key)}"${open ? " open" : ""}><summary><span class="att-title">${esc(personText(e.title))}</span>${devs(e)}${age(e)}</summary><div class="att-drawer">${body}</div></details>${action ? `<div class="att-act">${action}</div>` : ""}</li>`;
      };
      const finding = (e) => row(e, findingAction(e), drawer(e));
      // Network first: what is wrong in one sentence and the one button
      // that gives the internet back (with changes off, its command).
      const netRow = (n) => {
        const a = n.action;
        const command = a ? (a.command || ATT_FIX_COMMANDS[a.kind]?.(a.id || "", a.device || "") || "") : "";
        let act = "";
        if (a && canChange && ATT_FIX_COMMANDS[a.kind]) act = `<button class="primary" data-fix="${esc(a.kind)}" data-id="${esc(a.id || "")}" data-device="${esc(a.device || "")}" data-label="${esc(a.label)}" data-title="${esc(n.device ? `${n.device}: ${n.title}` : n.title)}" type="button">${esc(a.label)}…</button>`;
        else if (command) act = attCommandLine(command.replace(/ --yes --format json$/, " -y"));
        else if (n.fix) act = `<span class="att-how">${esc(personText(n.fix))}</span>`;
        return `<li class="att-row now"><p class="att-line"><b>${esc(personText(n.title))}</b>${n.device ? ` <span class="att-where">${esc(n.device)}</span>` : ""}${n.detail ? `<br><span class="muted">${esc(personText(n.detail))}</span>` : ""}</p>${act ? `<div class="att-act">${act}</div>` : ""}</li>`;
      };
      const network = attentionNetwork(data);
      const networkBox = network.length ? `<section class="att-tier att-net" aria-labelledby="att-h-net"><h3 id="att-h-net">Network</h3><p class="muted att-note">The internet is down or cut on ${esc([...new Set(network.map((n) => n.device).filter(Boolean))].join(", ") || "a device")}. This page comes over the tailnet, which keeps working without the internet; the button gives the internet back.</p><ul class="att-list">${network.map(netRow).join("")}</ul></section>` : "";
      const section = (id, name, note, rows) => rows ? `<section class="att-tier ${id}" aria-labelledby="att-h-${id}"><h3 id="att-h-${id}">${name}</h3>${note ? `<p class="muted att-note">${note}</p>` : ""}<ul class="att-list">${rows}</ul></section>` : "";
      const failed = (data.sources || []).filter((s) => s.status !== "ok");
      const when = (t) => new Date(t * 1000).toLocaleString();
      const recent = (data.recent || []).map((e) => `<tr><td class="muted">${esc(when(e.at))}</td><td>${attEventCell(e)}</td><td>${esc(personText(e.title))}</td></tr>`).join("");
      // The list is the last regular run's record (lmice attention last):
      // its age, and Check now, which runs that check now (one at a time).
      const ran = data.run_at || 0;
      const checked = ran ? `Checked ${esc(attOpenFor(Math.max(0, now - ran)))} ago (${esc(when(ran))})` : "No check is recorded yet";
      $("view").innerHTML = `<div class="att">` +
        (ran ? `<p class="att-sum">${esc(attentionSentence(tiers, failed.length > 0))}</p>` : `<p class="att-sum">No check is recorded yet.</p>`) +
        `<p class="muted att-meta">${checked}${data.notify ? ` · only imminent danger goes to your phone` : " · notifications not set up"}${data.scheduled ? " · checked every 30 minutes" : ""}</p>` +
        `<p class="att-check">${attCheckNow(data, canChange)}</p>` +
        (failed.length ? `<p class="att-failed">${pill("warn")} Could not check: ${failed.map((s) => `${esc(s.name)} (${esc(personText(s.detail))})`).join("; ")}. Check the source errors: ${attCommandLine("lmice attention --format json")}</p>` : "") +
        networkBox +
        section("now", "Now", "", tiers.now.map(finding).join("")) +
        section("todo", "For you to do", "Steps only you can take. Each goes by itself once it is done; never sent to your phone.", tiers.todo.map(todoRow).join("")) +
        section("look", "To look at", "", tiers.look.map(finding).join("")) +
        section("later", "Later", "", tiers.later.map(finding).join("")) +
        (ran && !data.items.length && !failed.length ? `<div class="empty">All clear: devices, servers, backups, deploys and agent desktops are fine.</div>` : "") +
        `<details class="att-more" id="attentionRecent"${state.attRecentOpen ? " open" : ""}><summary>What changed lately</summary><p class="muted">Every item that appeared or was resolved, warnings too (only critical ones reach your phone). <code>lmice attention log</code></p>${recent ? `<div class="scroll"><table><tbody>${recent}</tbody></table></div>` : `<p class="muted">Nothing recorded yet; the 30-minute check records what appears and what gets resolved.</p>`}` +
        `<details id="attentionLog"${state.attentionLog.open ? " open" : ""}><summary>The last 30 days</summary><div id="attentionLogResult" class="muted">Opening the logbook…</div></details></details>` +
        `<details class="att-more"><summary>Notifications and checks</summary><p>${data.notify ? `Only imminent danger (a threat, data about to be lost, production down) goes to <code>${esc(data.notify)}</code>` : "Notifications are not set up"}; ${data.scheduled ? "checked every 30 minutes" : "not checked automatically"}. Check now runs the same check at once and sends what is new.</p>` +
        `<p class="muted">On your phone: install the ntfy app, add the ntfy server and topic from <code>~/.config/linuxmice/attention.toml</code> (reachable over the tailnet only). <code>lmice attention last</code> shows the same list; <code>lmice attention notify</code> is Check now.</p></details>` +
        `</div>`;
      const recentBox = $("attentionRecent");
      if (recentBox) recentBox.addEventListener("toggle", () => { state.attRecentOpen = recentBox.open; });
      const book = $("attentionLog");
      if (book) book.addEventListener("toggle", () => { state.attentionLog.open = book.open; if (book.open) loadAttentionLog(); });
      if (state.attentionLog.open) loadAttentionLog();
      // A check going on (the timer's or Check now's): the record is asked
      // for again until it ends.
      if (data.running && !state.attChecking) attentionFollow();
    }
    // attention-page:end
    // Check now: its button, or while a check runs, what it waits for.
    function attCheckNow(data, canChange) {
      if (data.running || state.attChecking) {
        const since = data.running_since ? ` since ${new Date(data.running_since * 1000).toLocaleTimeString()}` : "";
        return `<button type="button" disabled>Checking…</button> <span class="muted" role="status">A check is running${esc(since)} (about a minute); the list follows when it ends.</span>`;
      }
      if (!canChange) return `<span class="muted">Check now needs changes turned on here (MICEDALE_ACTIONS=1); in a terminal:</span> ${attCommandLine("lmice attention notify")}`;
      return `<button type="button" class="primary" data-att-check>Check now</button> <span class="muted">Every device and server, about a minute; one check at a time.</span>${state.attCheckError ? ` <span class="bad" role="status">${esc(state.attCheckError)}</span>` : ""}`;
    }
    // While a check runs, the record is asked for every 10 s.
    let attFollowTimer = 0;
    function attentionFollow() {
      clearTimeout(attFollowTimer);
      attFollowTimer = setTimeout(async () => {
        try {
          const view = await api("/v1/linuxmice/attention?refresh=1");
          state.views.attention = view;
          showAttentionCount(view.data);
          if (state.tab === "attention") render();
          else if (view.data?.running) attentionFollow();
        } catch (_) { attentionFollow(); }
      }, 10000);
    }
    // Check now runs lmice attention notify as a job. micedale hands a
    // second press the job already running; a press while the timer's run
    // goes on waits for that run (lmice attention notify --wait).
    async function attentionCheck() {
      state.attChecking = true;
      state.attCheckError = "";
      render();
      try {
        const job = await startJob({ kind: "attention-notify" });
        if (job.state !== "done") state.attCheckError = `The check did not finish: ${job.view?.error || job.state}`;
      } catch (error) { state.attCheckError = `The check did not start: ${error.message}`; }
      state.attChecking = false;
      try { state.views.attention = await api("/v1/linuxmice/attention?refresh=1"); showAttentionCount(state.views.attention.data); } catch (_) { /* the next visit asks */ }
      if (state.tab === "attention") render();
    }
    document.addEventListener("click", (event) => {
      if (event.target.closest("button[data-att-check]")) attentionCheck();
    });
    // An entry stays open when the page is drawn again (every refresh).
    document.addEventListener("toggle", (event) => {
      const key = event.target.dataset?.attKey;
      if (key === undefined || !state.attOpen) return;
      if (event.target.open) state.attOpen.add(key); else state.attOpen.delete(key);
    }, true);
    // Copy: the command onto the clipboard, the button says so for a moment.
    document.addEventListener("click", async (event) => {
      const button = event.target.closest("button[data-att-copy]");
      if (!button) return;
      const text = button.dataset.attCopy;
      let done = false;
      try { await navigator.clipboard.writeText(text); done = true; } catch {
        const area = document.createElement("textarea");
        area.value = text; document.body.appendChild(area); area.select();
        try { done = document.execCommand("copy"); } catch {}
        area.remove();
      }
      button.textContent = done ? "Copied" : "Select it";
      setTimeout(() => { button.textContent = "Copy"; }, 1600);
    });
    // Try again on a part that could not be shown: the page is made again,
    // its own view and every part it keeps asked for afresh.
    document.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-retry]");
      if (!button) return;
      if (button.dataset.retry === "diff") { runDiff(); return; }
      if (button.dataset.retry === "page") { location.reload(); return; }
      button.disabled = true;
      button.textContent = "Trying…";
      for (const k of Object.keys(state)) if (k.endsWith("Html")) state[k] = null;
      if (state.tab === "vault") { loadVault(); return; }
      load(true);
    });

    // Attention's logbook, 30 days, newest first; read when it is first
    // opened and kept for 5 minutes, and kept open when the Attention view is
    // drawn again. The page's own search (/) filters its rows, as every table.
    async function loadAttentionLog() {
      const book = state.attentionLog;
      try {
        if (!book.view || Date.now() - book.at > 5 * 60 * 1000) {
          const view = await api("/v1/linuxmice/attentionlog");
          if (view.error) throw viewError(view);
          book.view = view.data;
          book.at = Date.now();
        }
      } catch (error) {
        const failed = $("attentionLogResult");
        if (failed) failed.textContent = "The logbook could not be read: " + error.message;
        return;
      }
      const box = $("attentionLogResult");
      if (!box) return;
      const d = book.view, all = `${(d.events || []).length} of ${d.total} entries`;
      const rows = (d.events || []).slice().reverse().map((e) => `<tr><td class="muted">${esc(new Date(e.at * 1000).toLocaleString())}</td><td>${attEventCell(e)}</td><td>${esc(personText(e.title))}</td></tr>`).join("");
      box.className = "";
      box.innerHTML = rows ? `<p class="muted">${all}; the book begins ${esc(new Date(d.begins * 1000).toLocaleDateString())}. The search above (/) finds a device or a word in it.</p><div class="scroll"><table><tbody>${rows}</tbody></table></div>` : `<p class="muted">Nothing in the last 30 days.</p>`;
    }

