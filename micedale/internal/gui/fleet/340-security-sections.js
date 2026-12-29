// Device sections: lmice eol, harden, link, watch, standby --fleet -o json; the actions-off notice; rename.

    // lmice eol: runtimes past their end of life or behind their latest patch
    // on every device and server, Chromium builds that tools downloaded too.
    async function loadEol() {
      const box = $("eolResult");
      if (!box) return;
      box.innerHTML = `<div class="panel muted">Reading every device's runtimes…</div>`;
      try {
        const view = await api("/v1/linuxmice/eol");
        if (view.error) throw viewError(view);
        const rows = [], away = [];
        for (const d of view.data.devices || []) {
          if (d.status !== "ok") { away.push(d.device); continue; }
          // End of life first: those are the Attention warnings.
          const listed = (d.runtimes || []).filter((r) => r.status === "end-of-life" || r.status === "behind").sort((a, b) => (a.status === "end-of-life" ? 0 : 1) - (b.status === "end-of-life" ? 0 : 1));
          for (const r of listed) {
            const why = r.status === "behind" ? `${esc(r.latest)} is out` : `its line ${esc(r.cycle)} ended ${esc(r.eol)}`;
            rows.push(`<tr><td><b>${esc(d.device)}</b></td><td>${pill(r.status === "end-of-life" ? "warn" : "info")} ${esc(r.status)}</td><td class="mono name">${esc(r.name)} ${esc(r.version)}${r.where ? `<br><span class="muted">${esc(r.where)}</span>` : ""}</td><td>${why}</td><td class="detail">${esc(r.note || "")}</td></tr>`);
          }
        }
        const table = rows.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>State</th><th>Runtime</th><th>Why</th><th>Note</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : `<div class="empty">Every runtime is on a supported line and its latest patch.</div>`;
        box.innerHTML = `<div class="panel"><h3>Runtimes and browser builds</h3><p class="muted">Node, Python, Go, PHP and the others on every device, and the Chromium that Playwright or Puppeteer downloaded (it only gets fixes through a newer release of that tool). End of life is an Attention warning; behind means a newer patch of its line is out. Support dates from endoflife.date, Chrome's stable version from Google. <code>lmice eol</code></p>${table}${away.length ? `<p class="muted">Not reached: ${away.map(esc).join(", ")}</p>` : ""}</div>`;
      } catch (error) {
        if ($("eolResult")) $("eolResult").innerHTML = `${failBox("Runtimes", error)}`;
      }
    }

    // lmice harden: TCP with IPv4 options and IPv6 fragments dropped, multipath TCP off, per
    // Linux device and server; the interim step while a kernel fix is out.
    async function loadHarden() {
      const box = $("hardenResult");
      if (!box) return;
      box.innerHTML = `<div class="panel muted">Reading every Linux device and server…</div>`;
      try {
        const view = await api("/v1/linuxmice/harden");
        if (view.error) throw viewError(view);
        const rows = (view.data.devices || []).map((d) => {
          const state = d.status !== "ok" ? pill(d.status === "offline" ? "offline" : "warn") + ` ${esc(d.status)}` : d.hardened ? `${pill("ok")} hardened` : d.ipv4_options_dropped === "on" ? `${pill("warn")} partly` : `${pill("warn")} open`;
          const buttons = d.status !== "ok" ? "" : d.hardened
            ? jobButton("Take back…", "harden-off", `lmice harden off --device ${d.device}`, "Removes the rules, turns multipath TCP back on and lets SCTP load again; its files are kept as .bak-DATE.", { device: d.device })
            : jobButton("Harden…", "harden-apply", `lmice harden apply --device ${d.device}`, "Drops TCP packets that carry IPv4 options and incoming IPv6 fragments (all but loopback's), turns multipath TCP off and keeps SCTP from loading (now and at every boot). Ordinary traffic is unaffected.", { device: d.device }) + " " +
              jobButton("Until reboot…", "harden-apply", `lmice harden apply --until-reboot --device ${d.device}`, "The same, only until the next restart: nothing is written that lasts.", { device: d.device, a: "until-reboot" });
          return `<tr><td><b>${esc(d.device)}</b></td><td>${state}</td><td class="detail">${esc(personText(d.detail))}</td><td>${buttons}</td></tr>`;
        }).join("");
        box.innerHTML = `<div class="panel"><h3>Network hardening</h3><p class="muted">Ordinary TCP never carries IPv4 options; attacks on the kernel's TCP handshake do (CVE-2026-98432). Connection tracking's IPv6 reassembly can record one port while another is delivered (CVE-2026-139281), so incoming IPv6 fragments are dropped before it. Go programs open multipath TCP listeners by default since Go 1.24. Any program, one in a container too, can load SCTP, whose kernel flaw took nginx2root to root. <code>lmice harden</code></p><div class="scroll"><table><thead><tr><th>Device</th><th>State</th><th>Detail</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
      } catch (error) {
        if ($("hardenResult")) $("hardenResult").innerHTML = `${failBox("Hardening", error)}`;
      }
    }

    // lmice link: the PCs that reach the fleet one way (a work laptop)
    // and answer this device about themselves through their link: health,
    // power, hardware and version, nothing with names. Nothing logs in to
    // them; each PC calls out at logon.
    async function loadLinks() {
      const box = $("linkResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/links");
        if (view.error) throw viewError(view);
        const links = view.data.links || [];
        if (!links.length) { box.innerHTML = ""; return; }
        const when = (t) => t ? new Date(t).toLocaleString() : "";
        const rows = links.map((l) => `<tr><td><b>${esc(l.pc)}</b><br><span class="muted mono">${esc(l.from)}</span></td>
          <td>${l.connected ? pill("ok") + ` since ${esc(when(l.since))}` : pill("offline") + ` <span class="muted">last seen ${esc(when(l.seen))}</span>`}</td>
          <td>${l.connected ? `${l.home ? "at home" : "away"}, ${l.plugged ? "plugged in" : "on battery"}${l.awake ? ", kept awake" : ""}` : ""}${l.why ? `<br><span class="muted">${esc(l.why)}</span>` : ""}</td>
          <td class="mono">${esc(l.version || "")}</td>
          <td>${l.connected ? `<button data-link-ask="link-health" data-pc="${esc(l.pc)}" type="button">Health</button> <button data-link-ask="link-power" data-pc="${esc(l.pc)}" type="button">Power</button>` : ""}</td></tr>`).join("");
        box.innerHTML = `<h3>Linked PCs</h3><div class="panel"><p class="muted">PCs that reach the fleet one way and answer this device about themselves: they call out at logon over their own SSH, nothing logs in to them, and they answer only health, power, hardware and version (no programs, services, logins or files; those are read at the PC's own keyboard). At home and plugged in, a PC that locks itself within 10 minutes stays awake. <code>lmice link</code>, <code>lmice health -d PC</code>; on the PC <code>lmice link on -y</code> or <code>off -y</code>.</p>
          <div class="scroll"><table><thead><tr><th>PC</th><th>Link</th><th>Where</th><th>lmice</th><th></th></tr></thead><tbody>${rows}</tbody></table></div><pre class="detail" id="linkAnswer" hidden></pre></div>`;
        box.querySelectorAll("[data-link-ask]").forEach((b) => b.addEventListener("click", async () => {
          const out = $("linkAnswer");
          out.hidden = false;
          out.textContent = `Asking ${b.dataset.pc}…`;
          try {
            const answer = await api(`/v1/linuxmice/${b.dataset.linkAsk}?device=${encodeURIComponent(b.dataset.pc)}`);
            if (answer.error) throw new Error(answer.error);
            out.textContent = JSON.stringify(answer.data, null, 2);
          } catch (error) { out.textContent = `${b.dataset.pc}: ${error.message}`; }
        }));
      } catch (error) {
        box.innerHTML = `${failBox("Linked PCs", error)}`;
      }
    }

    // lmice watch: which device watches which, so someone is told when one
    // stops answering; the device this GUI runs on cannot report its own
    // death, so the panel names it when no other device watches it.
    async function loadWatch() {
      const box = $("watchResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/watch");
        if (view.error && !view.data) throw viewError(view);
        const report = view.data || {};
        const watchers = (report.watchers || []).filter((w) => (w.targets || []).length);
        const when = (t) => t ? new Date(t).toLocaleString() : "";
        const now = (t) => t.state === "answers" ? pill("ok") : t.state === "down" ? pill("critical") + ` since ${esc(when(t.since))}` : t.state === "not answering" ? pill("warn") + ` since ${esc(when(t.since))}` : `<span class="muted">${esc(t.state)}</span>`;
        const rows = watchers.flatMap((w) => w.targets.map((t) => `<tr><td><b>${esc(t.device)}</b></td><td>${esc(w.device)}<br><span class="muted">checks ${esc(w.schedule || "?")}, after ${esc(w.after || "")}</span></td>
          <td>${now(t)}${t.error && t.state !== "answers" ? `<br><span class="muted">${esc(t.error)}</span>` : ""}${t.told ? `<br><span class="muted">the phone was told</span>` : ""}${t.push_error ? `<br><span class="muted">last push failed: ${esc(t.push_error)}</span>` : ""}</td>
          <td class="mono">${esc(w.push || "")}</td></tr>`)).join("");
        const gap = report.unwatched ? `<p>${pill("warn")} ${esc(report.unwatched)}</p>` : "";
        // The Linux devices that can watch (schedule on or off): their
        // timer, a test push, and a device to watch (lmice watch set/test/schedule).
        const able = (report.watchers || []).filter((w) => w.schedule === "on" || w.schedule === "off");
        const others = (w) => fleetDevices().filter((n) => n !== w.device && !(w.targets || []).some((t) => t.device === n));
        const controls = able.map((w) => `<tr><td><b>${esc(w.device)}</b></td><td>${pill(w.schedule)} ${esc(w.detail || "")}</td><td class="toolbar">${w.schedule === "on"
          ? jobButton("Timer off…", "watch-schedule-off", `lmice watch schedule off -d ${w.device} -y`, "Stops this device's 5-minute check; what it watches stays written.", { device: w.device }, "danger")
          : jobButton("Timer on…", "watch-schedule-on", `lmice watch schedule on -d ${w.device} -y`, "Asks the devices it watches every 5 minutes over the fleet's SSH and pushes once when one has not answered for a while.", { device: w.device })}
          ${(w.targets || []).length ? jobButton("Test push…", "watch-test", `lmice watch test -d ${w.device} -y`, "Sends one notice now through its push channel, so you see it arrives.", { device: w.device }) : ""}
          ${others(w).length ? `<select data-watch-pick="${esc(w.device)}" aria-label="A device ${esc(w.device)} watches">${others(w).map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("")}</select> <button type="button" data-watch-set="${esc(w.device)}" ${state.caps?.actions_enabled ? "" : "disabled"}>Watch it…</button>` : ""}</td></tr>`).join("");
        box.innerHTML = `<h3>Who watches</h3><div class="panel"><p class="muted">A device that is not the one it watches asks it over the fleet's SSH every 5 minutes and pushes to the phone once when it has not answered for a while (nothing when it answers again: that is no danger), through its own ntfy on the tailnet, never a server outside the fleet. <code>lmice watch --fleet</code>; <code>lmice watch set DEVICE --push own -d WATCHER -y</code>, then <code>lmice watch test -d WATCHER -y</code> and <code>lmice watch schedule on -d WATCHER -y</code>.</p>${gap}
          ${rows ? `<div class="scroll"><table><thead><tr><th>Watched</th><th>By</th><th>Now</th><th>Pushes to</th></tr></thead><tbody>${rows}</tbody></table></div>` : ""}
          ${controls ? `<div class="scroll"><table><thead><tr><th>Watcher</th><th>Its timer</th><th></th></tr></thead><tbody>${controls}</tbody></table></div>` : ""}</div>`;
      } catch (error) {
        box.innerHTML = `${failBox("Who watches", error)}`;
      }
    }

    // lmice standby: a takeover on demand from the newest backup (the
    // repositories as plain git on the device the person is at), or a warm
    // copy where one is set; while a takeover stands, every page shows a
    // banner (standbyBanner), since this GUI may be the controller's.
    // Top bar host/OS/read-only badge and expandable notice (OS-aware).
    // Read-only instructions stay collapsed behind the header pill until
    // clicked so pages are not pushed down.
    function renderHeaderStatus() {
      const slot = $("headerStatus");
      const caps = state.caps;
      if (!slot || !caps) return;
      const host = caps.device ? `<span class="header-host" title="Connected machine">${esc(caps.device)}</span>` : "";
      const osTag = osShortLabel(caps.os);
      const osBadge = osTag ? `<span class="os-badge" title="Operating system">${esc(osTag)}</span>` : "";
      let mode = "";
      if (!caps.available) mode = `<span class="pill bad">lmice missing</span>`;
      else if (!caps.actions_enabled) {
        const open = !$("capsNotice")?.hidden;
        mode = `<button type="button" class="header-ro" id="readOnlyPill" aria-expanded="${open}" aria-controls="capsNotice" title="Changes are off in this GUI. Click for enable instructions.">Read-only</button>`;
      }
      slot.innerHTML = host + osBadge + mode;
    }
    function capsNotice() {
      const box = $("capsNotice");
      const caps = state.caps;
      if (!box || !caps) return;
      const osKind = normalizedOS(caps.os);
      if (!caps.available) {
        const where = osKind === "windows" ? "install lmice.exe (or set MICEDALE_LMICE to its path)" : "the linuxmice-cli package, or a build in ~/.local/bin; or set MICEDALE_LMICE to where it is";
        box.innerHTML = `<div class="panel notice" role="status"><p><b>lmice is not installed on this machine</b>, so no page can show anything yet.</p><p class="muted">Install lmice (${where}), then <button type="button" data-retry="page">Try again</button></p></div>`;
        box.hidden = false;
      } else if (!caps.actions_enabled) {
        const restartNote = osKind === "windows" ? ` Then restart micedale (or restart lmice-app).` : "";
        const shellLabel = osKind === "windows" ? "In PowerShell on this PC:" : "To turn changes on, on this machine:";
        box.innerHTML = `<div class="panel notice" role="status"><p><b>Changes are off in this GUI.</b> Every page shows; a change shows its command to copy and run in a terminal, or its button stays greyed.</p><p class="fail-next"><span class="muted">${shellLabel}</span> ${attCommandLine(actionsOnCommand())}${restartNote ? `<span class="muted">${restartNote}</span>` : ""} <button type="button" data-caps-hide>Close</button></p></div>`;
        box.hidden = !state.capsNoticeOpen;
      } else {
        state.capsNoticeOpen = false;
        box.hidden = true;
      }
      renderHeaderStatus();
    }
    document.addEventListener("click", (event) => {
      if (event.target.closest("#readOnlyPill")) {
        state.capsNoticeOpen = !state.capsNoticeOpen;
        capsNotice();
        return;
      }
      if (!event.target.closest("button[data-caps-hide]")) return;
      state.capsNoticeOpen = false;
      capsNotice();
    });
    function standbyBanner(report) {
      const box = $("standbyBanner");
      if (!box) return;
      const taken = (report.standbys || []).filter((s) => s.state === "taken over");
      box.hidden = !taken.length;
      box.innerHTML = taken.map((s) => `<div class="panel">${pill("critical")} <b>${esc(s.device)} has taken over from ${esc(s.for)}</b> (${esc(personText(s.detail))}). Push to and read from ${esc(s.device)} until the hand-back: <code>${esc(s.hand_back || "")}</code></div>`).join("");
    }
    async function loadStandby() {
      const box = $("standbyResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/standby");
        if (view.error && !view.data) throw viewError(view);
        const report = view.data || {};
        standbyBanner(report);
        const standbys = (report.standbys || []).filter((s) => s.state !== "none");
        const state = (s) => s.state === "ready" ? pill("ok") : s.state === "taken over" ? pill("critical") + " taken over" : s.state === "stale" ? pill("warn") + " stale" : `<span class="muted">${esc(s.state)}</span>`;
        const rows = standbys.map((s) => `<tr><td><b>${esc(s.device)}</b><br><span class="muted">for ${esc(s.for)}${s.auto ? `, by itself after ${esc(s.auto)}` : ""}; timer ${esc(s.schedule)}</span></td>
          <td>${state(s)}<br><span class="muted">${esc(personText(s.detail))}</span>${(s.where || []).map((w) => `<br><span class="muted">${esc(w)}</span>`).join("")}</td>
          <td>${s.take_over ? `<code>${esc(s.take_over)}</code>` : ""}${s.hand_back ? `<code>${esc(s.hand_back)}</code>` : ""}${(s.steps || []).map((x) => `<br><span class="muted">to do: ${esc(x)}</span>`).join("")}</td></tr>`).join("");
        box.innerHTML = `<h3>Standby</h3><div class="panel"><p class="muted">When the controller is gone, its repositories come back on the device you are at, from the newest nightly backup, with nothing running before: <code>lmice standby take-over --from-backup -y</code> there (where the backup key is; elsewhere add <code>--key-on DEVICE</code>), refused while the controller answers or shows online in Tailscale. They are served as plain git by that device's own SSH; <code>lmice standby hand-back -y</code> pushes what changed into the returning controller's Forgejo, nothing forced, and removes the copy. Not Forgejo's web pages (Forgejo is built for Linux only). Optional, for a Linux device that is on anyway: a warm copy of Forgejo and the GUI every 15 minutes, <code>lmice standby set DEVICE -y</code>. <code>lmice standby --fleet</code>.</p>
          ${rows ? `<div class="scroll"><table><thead><tr><th>Standby</th><th>Now</th><th>Take over / hand back</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">No takeover stands and no device keeps a warm copy.</p>`}</div>`;
      } catch (error) {
        box.innerHTML = `${failBox("Standby", error)}`;
      }
    }

    // lmice fleet rename: a device gets another name everywhere that says
    // what it is now (the fleet folder's records, this device's list, its
    // own name and tailnet name, each reachable device's list); the plan
    // first (a dry run, which reads the machine), the change asked first.
    function loadRename() {
      const box = $("renameResult");
      if (!box) return;
      const can = state.caps?.actions_enabled ? "" : "disabled";
      const others = fleetDevices().filter((d) => d !== state.caps?.device);
      box.innerHTML = `<h3>Rename a device</h3><div class="panel"><p class="muted">A device's new name goes everywhere that says what it is now, in one step: the fleet folder's records (the fleet file, keys, hardware, its tweaks file), this device's list and its pinned host key, the machine's own name and its tailnet name, and each reachable device's own list and pinned host keys (each kept as .bak); then it checks the machine answers by its new name and lists the pages that still name the old one in words, for you to reword. History (the change log, the changelog, the open list) keeps the old name. Windows takes its new name at its next restart, which lmice never starts. A new name is small letters, digits and hyphens, 15 at most. <code>lmice fleet rename OLD NEW -n</code></p>
          <div class="toolbar"><select id="renameFrom">${others.map((d) => `<option>${esc(d)}</option>`).join("")}</select><input id="renameTo" placeholder="new name" maxlength="15"><input id="renameWhy" placeholder="why (optional)"><button id="renamePlanButton" type="button">Show the plan</button><button id="renameButton" type="button" ${can}>Rename…</button></div>
          <p class="muted" id="renameMessage" role="status"></p><pre class="detail" id="renameAnswer" hidden></pre></div>`;
      const message = (text) => { $("renameMessage").textContent = text; };
      const names = () => {
        const from = $("renameFrom").value, to = $("renameTo").value.trim();
        if (!from || !/^[a-z]([a-z0-9-]{0,13}[a-z0-9])?$/.test(to)) { message("pick the device and type its new name: small letters, digits and hyphens, a letter first, 15 at most"); return null; }
        return { from, to };
      };
      const planText = (p) => {
        const lines = (p.changes || []).map((c) => `  ${c.file}:${c.line}  ${c.becomes.trim()}`).join("\n");
        const moves = (p.moves || []).map((m) => `  ${m.from} -> ${m.to.split("/").pop()}`).join("\n");
        const m = p.machine || {};
        const machine = m.error ? `not reached (${m.error}): its names stay until a run again when it is on` : m.reached ? `its name ${m.computer}${m.pending && m.pending.toLowerCase() !== (m.computer || "").toLowerCase() ? ` (${m.pending} at its next restart)` : ""} and its tailnet name ${m.tailnet || "(none)"} become ${p.to}${m.windows ? "; Windows takes it at its next restart" : ""}` : "not a device lmice reaches";
        return `${p.from} becomes ${p.to}\n\nRecords (one commit in the fleet folder):\n${lines || "  none left"}\n\nFiles named after it:\n${moves || "  none"}\n\nThis device's list: ${p.in_inventory ? "renamed (.bak kept)" : "nothing to do"}\nThis device's pinned host key: ${p.known_hosts ? "renamed, the key kept (.bak kept)" : "nothing to do"}\nThe machine: ${machine}\nEach reachable device's own list and pinned host keys: renamed (.bak kept)\n\nPages that name ${p.from} in words, left to you (reword what says what it is now, keep what is history):\n${(p.pages || []).map((g) => `  ${g.file}: line ${g.lines.slice(0, 5).join(", ")}${g.lines.length > 5 ? ` and ${g.lines.length - 5} more` : ""}`).join("\n") || "  none"}\n\nStays as it is:\n${(p.left || []).map((l) => "  - " + l).join("\n")}`;
      };
      $("renamePlanButton").addEventListener("click", async () => {
        const n = names();
        if (!n) return;
        const out = $("renameAnswer");
        out.hidden = false;
        out.textContent = `Reading the records and ${n.from}'s own names…`;
        try {
          const answer = await api(`/v1/linuxmice/rename-plan?device=${encodeURIComponent(n.from)}&name=${encodeURIComponent(n.to)}`);
          if (answer.error) throw new Error(answer.error);
          out.textContent = planText(answer.data);
        } catch (error) { out.textContent = `${n.from}: ${error.message}`; }
      });
      $("renameButton").addEventListener("click", () => {
        const n = names();
        if (!n) return;
        const why = $("renameWhy").value.trim();
        askConfirm(`lmice fleet rename ${n.from} ${n.to}${why ? ` --why "${why}"` : ""} -y`, "Renames it in the fleet folder's records (one commit, pushed), this device's list and each reachable device's list (each kept as .bak), and the machine's own name and tailnet name; a tweak records it. History keeps the old name. Windows takes its new name at its next restart, when it suits you. Show the plan first to see each line.", async () => {
          message("renaming…");
          try {
            const job = await startJob({ kind: "fleet-rename", id: n.from, a: n.to, b: why });
            const d = job.view?.data;
            if (job.state !== "done" || d?.error) throw new Error(d?.error?.message || job.view?.error || "not done");
            message(`${n.from} is ${n.to}: ${(d?.done || []).join("; ")}`);
          } catch (error) { message(`not all done: ${error.message}`); }
        });
      });
    }
