// Devices page: lmice fleet status and health --fleet -o json; power, recover, disk, audits and join panels.
    function healthCells(h, d) {
      if (!h || !h.os) {
        if (!h && state.views?.health && !state.healthLoading) {
          if (d?.local) {
            return `<td colspan="7" class="detail"><span class="muted">${d.windows || normalizedOS(d.os) === "windows" ? "Local Windows PC — open Windows for live telemetry" : "Local device"}</span></td>`;
          }
          return `<td colspan="7" class="detail">${deviceDetail(d?.detail || "not in fleet health report")}</td>`;
        }
        return `<td colspan="7" class="detail">${deviceDetail(h?.detail || "loading health…")}</td>`;
      }
      const disk = h.disks.reduce((worst, d) => (!worst || d.used_percent > worst.used_percent ? d : worst), null);
      const hottest = h.temperatures.reduce((top, t) => (!top || t.celsius > top.celsius ? t : top), null);
      const fan = h.fans[0];
      return `<td>${h.cpu_percent != null ? `${h.cpu_percent}% busy<br><span class="muted">` : ""}${h.load ? `${h.load[0].toFixed(1)} / ${h.cores} cores` : "—"}${h.cpu_percent != null ? "</span>" : ""}</td>` +
        `<td>${h.memory ? `${h.memory.used_percent.toFixed(0)}%` : "—"}${h.memory_pressure ? `<br><span class="muted">pressure ${esc(h.memory_pressure)}${h.compressed_kib ? `, ${bytes(h.compressed_kib * 1024)} compressed` : ""}</span>` : ""}</td>` +
        `<td>${disk ? `${disk.used_percent.toFixed(0)}% <span class="muted">${bytes(disk.available_kib * 1024)} free</span>${h.os === "Windows" ? "" : `<br><button data-disk="${esc(h.device)}" type="button">What fills it?</button>`}` : "—"}</td>` +
        `<td>${hottest ? `${hottest.celsius.toFixed(0)} °C${hottest.sensor.startsWith("ACPI\\ThermalZone") ? `<br><span class="muted" title="${esc(hottest.sensor)}">the board's zone, not the CPU</span>` : ""}` : `<span class="muted">n/a</span>`}</td>` +
        `<td>${fan ? `${fan.rpm}${fan.max_rpm ? ` / ${fan.max_rpm}` : ""} rpm` : `<span class="muted">n/a</span>`}</td>` +
        `<td>${h.power ? `<select data-power="${esc(h.device)}" aria-label="Power profile of ${esc(h.device)}" ${state.caps?.actions_enabled ? "" : "disabled"}>${h.power.available.map((p) => `<option value="${esc(p)}" ${p === h.power.profile ? "selected" : ""}>${esc(p)}</option>`).join("")}</select>` : h.mac_power ? `<span title="lmice power -d ${esc(h.device)}">${h.mac_power.sleep_disabled ? "sleep off: stays on with the lid closed" : "lid closed: sleeps"}</span>` : h.os === "Windows" ? "" : `<span class="muted">n/a</span>`}${h.mac_power || h.os === "Windows" ? `<br><button data-power-panel="${esc(h.device)}" type="button">Lid and sleep</button>` : `${h.os === "Linux" ? `<br><button data-power-panel="${esc(h.device)}" type="button">Screen and sleep</button>` : ""}<br><button data-recover-panel="${esc(h.device)}" type="button">Comes back by itself?</button>`}</td>` +
        `<td class="detail">${deviceDetail(h.detail, `${h.top_processes.length ? `<br>busiest: ${esc(h.top_processes.slice(0, 3).map((p) => `${p.command} ${p.cpu_percent.toFixed(0)}%`).join(", "))}` : ""}${h.battery ? `<br>battery ${h.battery.percent}% ${esc(h.battery.state)}` : ""}${(h.findings || []).filter((f) => f.fix).map((f) => `<br><span class="muted">${esc(f.code)}:</span> <code>${esc(personText(f.fix))}</code>`).join("")}`)}</td>`;
    }
    // device-detail:begin (read by devices_page_test.go through node)
    // The Devices table's detail cell: a short detail as it is; a long one,
    // or one with more lines (busiest, battery, fixes), as its first
    // sentence up to 90 characters, the whole behind a disclosure.
    function deviceDetail(text, more = "") {
      const full = String(text || "");
      if (full.length <= 90 && !more) return esc(full);
      let short = full.split(/(?<=[.;:])\s/)[0];
      if (short.length > 90) short = short.slice(0, 90).replace(/\s+\S*$/, "") + "…";
      const hidden = short !== full;
      if (!hidden && !more) return esc(full);
      const extra = (more.match(/<br>/g) || []).length;
      return `<details class="dev-detail"><summary title="${esc(full)}">${esc(short || "details")}${extra ? ` <span class="muted">(${extra} more)</span>` : ""}</summary><div>${hidden ? esc(full) : ""}${hidden ? more : more.replace(/^<br>/, "")}</div></details>`;
    }
    // device-detail:end
    // Lid, sleep and a Mac's Low Power Mode (lmice power -d D, configurable
    // from the GUI): what each does now
    // and a button for the other choice, each a job running lmice power
    // lid|sleep|lowpower -d D after the confirm dialog says what changes.
    // power-panel:begin
    const LID = ["stays on", "sleeps", "hibernates", "shuts down"];
    function powerPanel() {
      const p = state.power;
      if (!p) return "";
      const head = `<h3 id="powerPanel">Screen and sleep: ${esc(p.device)}</h3>`;
      if (!p.row) return head + `<p class="muted" role="status">${esc(p.message)}</p>`;
      const off = state.caps?.actions_enabled ? "" : "disabled";
      const btn = (kind, id, a, label) => `<button data-power-do="${kind}" data-id="${esc(id)}" data-a="${esc(a)}" type="button" ${off}>${esc(label)}…</button>`;
      const idle = (s) => s === 0 ? "never" : `after ${Math.round(s / 60)} min`;
      const sleepSet = (now) => `${now === "never" ? "" : `${btn("power-sleep", "never", "", "Never sleep plugged in")} `}<input id="powerMinutes" type="number" min="1" max="1440" placeholder="minutes" aria-label="minutes before it sleeps"> ${btn("power-sleep", "minutes", "", "Sleep after these minutes")}`;
      const rows = [];
      let note = "";
      const w = p.row.windows, m = p.row.mac, c = p.row.cinnamon;
      const screen = (seconds, fixed = false) => {
        if (seconds == null) return;
        const buttons = [];
        if (seconds !== 300) buttons.push(btn("power-screen", "5", "", "Turn off after 5 minutes"));
        if (seconds) buttons.push(btn("power-screen", "never", "", "Keep display on"));
        rows.push(["Display on AC", idle(seconds), fixed ? "Managed by policy" : buttons.join(" ")]);
      };
      if (c) {
        screen(c.display_seconds);
        rows.push(["Sleep on AC", idle(c.sleep_seconds), sleepSet(idle(c.sleep_seconds))]);
        const locked = c.lock_enabled && c.idle_activation && c.idle_seconds > 0;
        rows.push(["Session lock", locked ? idle(c.idle_seconds + c.lock_delay_seconds) : "off on idle", locked ? "" : btn("power-lock", "5", "", "Lock after 5 minutes")]);
      }
      if (w) {
        const fixed = (what) => (w.policy || []).includes(`${what} plugged in`);
        screen(w.display_seconds?.[0], fixed("display"));
        if (!w.lock_seconds && w.battery === 0 && w.display_seconds?.[0] && !fixed("display")) rows.push(["Lock on display off", "No inactivity policy", btn("power-lock", "screen", "", "Enable lock after restart")]);
        if (w.lid) rows.push(["Closing the lid", `plugged in: ${LID[w.lid[0]] ?? w.lid[0]}; on battery: ${LID[w.lid[1]] ?? w.lid[1]}`, fixed("lid") ? `<span class="muted">fixed by a policy</span>` : w.lid[0] === 0 ? btn("power-lid", "sleep", "", "Sleep when the lid closes") : btn("power-lid", "stay-on", "", "Stay on with the lid closed")]);
        if (w.sleep_seconds) rows.push(["Sleep when idle", `plugged in: ${idle(w.sleep_seconds[0])}; on battery: ${idle(w.sleep_seconds[1])}`, fixed("sleep") ? `<span class="muted">fixed by a policy</span>` : sleepSet(idle(w.sleep_seconds[0]))]);
        note = `Changes are for plugged in only: on battery a closed laptop keeps sleeping (one running in a bag overheats). Staying on with the lid closed takes both: the lid stays on and it never sleeps. ${w.lock_seconds ? `Windows locks on display power-off or ${idle(w.lock_seconds)} without input once the policy is active.` : "It does not lock itself when idle: lock it first (Windows+L)."}`;
      }
      if (m) {
        const ac = m.settings?.ac || {}, battery = m.settings?.battery || {};
        if (m.managed_by) {
          note = `A configuration profile (${m.managed_by}, the organisation's MDM) sets these: they are changed where the profile is made, not here.`;
        } else {
          rows.push(["Closing the lid", m.sleep_disabled ? "stays on: sleep is off altogether, plugged in and on battery" : "sleeps", m.sleep_disabled ? btn("power-lid", "sleep", "", "Sleep when the lid closes") : btn("power-lid", "stay-on", "", "Stay on with the lid closed")]);
          if (ac.displaysleep != null) screen(Number(ac.displaysleep) * 60);
          if (ac.sleep != null) rows.push(["Sleep when idle", `plugged in: ${ac.sleep === "0" ? "never" : `after ${ac.sleep} min`}${battery.sleep != null ? `; on battery: ${battery.sleep === "0" ? "never" : `after ${battery.sleep} min`}` : ""}${m.sleep_disabled ? " (counts once sleep is on again)" : ""}`, sleepSet(ac.sleep === "0" ? "never" : "")]);
          if (battery.lowpowermode != null || ac.lowpowermode != null) {
            const lp = (v) => v === "1" ? "on" : v === "0" ? "off" : "—";
            const both = battery.lowpowermode === "1" && (ac.lowpowermode ?? "1") === "1";
            rows.push(["Low Power Mode", `on battery: ${lp(battery.lowpowermode)}; plugged in: ${lp(ac.lowpowermode)}`, [battery.lowpowermode === "1" ? "" : btn("power-lowpower", "on", "battery", "On, on battery"), both ? "" : btn("power-lowpower", "on", "always", "On, always"), battery.lowpowermode === "1" || ac.lowpowermode === "1" ? btn("power-lowpower", "off", "always", "Off") : ""].filter(Boolean).join(" ")]);
          }
          note = "On a Mac closing the lid is one switch for plugged in and on battery. pmset needs root: a Mac without passwordless sudo answers with the exact sudo pmset line for a terminal there, after which the same button records it. Each change is a tweak with its way back.";
        }
      }
      return head + `<div class="panel">${rows.length ? `<table><tbody>${rows.map((r) => `<tr><th>${esc(r[0])}</th><td>${esc(r[1])}</td><td>${r[2]}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">${esc(p.row.detail || "no lid or sleep settings here")}</p>`}<p class="muted">${esc(note)} <code>lmice power -d ${esc(p.device)}</code></p><p class="muted" id="powerMessage" role="status">${esc(p.message || "")}</p></div>`;
    }
    // power-panel:end
    // Whether a Linux machine comes back by itself (lmice power recover -d
    // D): after a kernel freeze, a full hang, a power cut and a hung USB
    // network adapter, each part's
    // state, and one button that turns the missing parts on (a job running
    // lmice power recover on -d D after the confirm dialog lists them).
    function recoverPanel() {
      const r = state.recover;
      if (!r) return "";
      const head = `<h3 id="recoverPanel">Comes back by itself: ${esc(r.device)}</h3>`;
      if (!r.row) return head + `<p class="muted" role="status">${esc(r.message)}</p>`;
      const title = { freeze: "Kernel freeze", hang: "Full hang", "power-cut": "Power cut", adapter: "Adapter hang" };
      const parts = r.row.parts || [];
      const fixes = parts.filter((p) => p.state === "off" && p.fix);
      const rows = parts.map((p) => `<tr><th>${esc(title[p.name] || p.name)}</th><td>${esc(p.state)}</td><td>${esc(p.now)}${p.fix ? `<br><span class="muted">recover on: ${esc(personText(p.fix))}</span>` : ""}${p.by_hand ? `<br><span class="muted">${esc(p.by_hand)}</span>` : ""}</td></tr>`).join("");
      const off = state.caps?.actions_enabled ? "" : "disabled";
      const button = fixes.length ? `<p><button data-recover-do="${esc(r.device)}" type="button" ${off}>Turn the missing parts on…</button></p>` : "";
      return head + `<div class="panel">${parts.length ? `<table><tbody>${rows}</tbody></table>` : `<p class="muted">${esc(r.row.detail || "")}</p>`}${button}<p class="muted">A freeze: the kernel's lockup detectors crash a stuck kernel and it restarts after 10 s. A full hang: a hardware watchdog that systemd resets restarts a machine where nothing runs. A power cut: the BIOS powers it on when the power returns. An adapter hang: a USB network adapter NetworkManager keeps failing to connect is reset on its USB port, as unplugging it would. Each part lmice turns on is recorded as a tweak. <code>lmice power recover -d ${esc(r.device)}</code></p><p class="muted" id="recoverMessage" role="status">${esc(r.message || "")}</p></div>`;
    }
    function loadRecover(device, message) {
      state.recover = { device, message: message || "asking the device…" };
      openDevicePanel("recover", !message);
      api(`/v1/linuxmice/power-recover?device=${encodeURIComponent(device)}`)
        .then((view) => { const row = view.data?.devices?.[0]; if (!row) throw viewError(view); if (state.recover?.device !== device) return; state.recover.row = row; state.recover.message = message || ""; })
        .catch((error) => { if (state.recover?.device === device) state.recover.message = `failed: ${error.message}`; })
        .finally(() => drawDevicePanel());
    }
    function loadPower(device, message) {
      state.power = { device, message: message || "asking the device…" };
      openDevicePanel("power", !message);
      api(`/v1/linuxmice/power?device=${encodeURIComponent(device)}`)
        .then((view) => { const row = view.data?.devices?.[0]; if (!row) throw viewError(view); if (state.power?.device !== device) return; if (row.windows || row.mac || row.cinnamon) state.power.row = row; state.power.message = row.windows || row.mac || row.cinnamon ? (message || "") : (row.detail || "no lid or sleep settings here"); })
        .catch((error) => { if (state.power?.device === device) state.power.message = `failed: ${error.message}`; })
        .finally(() => drawDevicePanel());
    }
    // What a power button changes, for the confirm dialog.
    function powerNote(kind, id, a, row) {
      if (kind === "power-screen") return `On AC, the screen ${id === "never" ? "stays on" : "turns off after " + id + " minutes of inactivity"}. System sleep and battery settings stay unchanged.`;
      if (kind === "power-lock") return id === "screen" ? "After the next restart, Windows will lock all users on display power-off or after 24 hours without input. Only available on unmanaged desktops without an existing policy." : "Cinnamon will lock after five minutes of inactivity on AC and battery.";
      const mac = !!row.mac;
      if (kind === "power-lid" && id === "stay-on") return mac ? "Sleep goes off altogether (pmset -a disablesleep 1): macOS has one switch for plugged in and on battery, so a closed Mac in a bag stays on too and warms up. Recorded as tweak power-lid." : "Plugged in, closing the lid leaves it on; on battery it still sleeps. Closing the lid then no longer locks it: lock it first (Windows+L). It also needs Never sleep plugged in to stay on. Recorded as tweak power-lid.";
      if (kind === "power-lid") return mac ? "Closing the lid sleeps it again, plugged in and on battery (pmset -a disablesleep 0, macOS's default). Recorded as tweak power-lid." : "Plugged in, closing the lid sleeps it again; on battery as it is. Recorded as tweak power-lid.";
      if (kind === "power-sleep") return `Plugged in, it ${id === "never" ? "never sleeps when idle" : `sleeps after ${id} min idle`}${mac ? " (pmset -c sleep)" : "; on battery as it is"}. Recorded as tweak power-sleep.`;
      return id === "on" ? `Low Power Mode on ${a === "always" ? "plugged in and on battery (pmset -a lowpowermode 1)" : "on battery only (pmset -b lowpowermode 1)"}. Apple says it reduces energy use to increase battery life; it names no change to the network, timers or SSH, and lmice has not measured one. Recorded as tweak power-lowpower.` : "Low Power Mode off, plugged in and on battery (pmset -a lowpowermode 0, macOS's default). Recorded as tweak power-lowpower.";
    }
    // `lmice space --device D` as lines: how full, the biggest things in the
    // home folder, what lies outside it, then the rebuildable build output.
    function diskText(r) {
      // A WSL device answers with itself and the Windows it runs on.
      if (r.devices) return r.devices.map((d) => `${d.device}\n\n${diskText(d)}`).join("\n\n");
      if (r.status !== "ok" && r.status !== "full") return `${r.device}: ${r.status} - ${r.detail}`;
      const kib = (n) => bytes(n * 1024).padStart(9);
      const sum = (items) => items.reduce((total, i) => total + i.kib, 0);
      const lines = [];
      if (r.disk) {
        lines.push(`${bytes(r.disk.used_kib * 1024)} of ${bytes(r.disk.size_kib * 1024)} used, ${bytes(r.disk.free_kib * 1024)} free`, "", "Biggest in the home folder:");
        r.home.slice(0, 12).forEach((i) => lines.push(`${kib(i.kib)}  ~/${i.path}`));
        if (r.home.length > 12) lines.push(`${kib(sum(r.home.slice(12)))}  … ${r.home.length - 12} smaller`);
        lines.push(`${kib(Math.max(0, r.disk.used_kib - sum(r.home)))}  outside the home folder (the system, programs, container images)`, "");
      }
      // A Windows PC's own view: every drive, what grows by
      // itself, the games by store, the biggest programs.
      if ((r.drives || []).length) {
        lines.push("Drives:");
        r.drives.forEach((d) => lines.push(`${d.drive}:  ${bytes(d.used_kib * 1024)} of ${bytes(d.size_kib * 1024)} used, ${bytes(d.free_kib * 1024)} free`));
        lines.push("");
      }
      if ((r.places || []).length) {
        lines.push("Places that grow by themselves:");
        r.places.forEach((p) => lines.push(`${kib(p.kib)}  ${p.path}  (${p.kind})`));
        lines.push("");
      }
      if ((r.games || []).length) {
        lines.push(`Games: ${r.games.length}, ${bytes(sum(r.games) * 1024)}`);
        r.games.slice(0, 15).forEach((g) => lines.push(`${kib(g.kib)}  ${g.store.padEnd(6)} ${g.name}  (${g.path})`));
        lines.push("");
      }
      if ((r.programs || []).length) {
        lines.push("Biggest programs (as their installers recorded them):");
        r.programs.slice(0, 10).forEach((p) => lines.push(`${kib(p.kib)}  ${p.path}`));
        lines.push("");
      }
      lines.push(`Rebuildable, part of the above: ${r.detail}`);
      // An old program copy in retired/ goes 30 days after it was moved there.
      const note = (e) => e.kind === "retired" ? `  (old program copy, ${e.stale ? "30+ days: lmice clean removes it" : `moved there ${e.age_days} day(s) ago, kept until 30`})` : e.stale ? "" : "  (in use)";
      r.entries.slice(0, 10).forEach((e) => lines.push(`${kib(e.kib)}  ${e.path.startsWith("/") ? "" : "~/"}${e.path}${note(e)}`));
      // Agent worktrees: a finished one's build output goes at any age, one
      // at work is left alone; a checkout merged into main with nothing
      // uncommitted goes too (git worktree remove; its branch then goes by the branch rule below).
      const worktrees = r.worktrees || [];
      const count = (s) => worktrees.filter((w) => w.state === s).length;
      if (worktrees.length) {
        lines.push(`Agent worktrees: ${worktrees.length}: ${count("finished")} finished (lmice clean takes their build output at any age), ${count("working")} not finished, ${count("active")} at work (left alone)`);
        const removable = worktrees.filter((w) => w.removable);
        const checkouts = (list) => list.reduce((n, w) => n + (w.checkout_kib || 0), 0);
        const stay = {};
        worktrees.filter((w) => !w.removable).forEach((w) => { stay[w.keep] = (stay[w.keep] || 0) + 1; });
        const why = Object.entries(stay).map(([k, n]) => `${n} ${k}`).join(", ");
        lines.push(`Their checkouts: ${bytes(checkouts(worktrees) * 1024)}; ${removable.length} merged into main with nothing uncommitted (${bytes(checkouts(removable) * 1024)}): lmice clean removes them with git worktree remove${why ? `; staying: ${why}` : ""}`);
        // A worktree anywhere (beside its repository, in a scratch folder)
        // counts; one kept by ignored files that are no build output names
        // them, so a person can check (a copied .env, a test run's data/).
        worktrees.filter((w) => !w.removable && (w.kept_files || []).length).forEach((w) => lines.push(`  stays, keeps ${w.kept_files.join(", ")}: ${w.path.startsWith("/") ? "" : "~/"}${w.path}`));
      }
      // Local git branches: a merged one checked out nowhere and a day old
      // goes (git branch -d); one not merged for 14+ days is only listed.
      const branches = r.branches || [];
      const merged = branches.filter((b) => b.removable).length;
      const leftover = branches.filter((b) => b.leftover);
      if (merged || leftover.length) {
        lines.push(`Git branches other than main: ${branches.length}; ${merged} merged into main, checked out nowhere and a day old: lmice clean removes them with git branch -d`);
        if (leftover.length) lines.push(`Not merged into main for 14+ days, never removed (merge or delete each): ${leftover.length}`);
        leftover.forEach((b) => lines.push(`  ~/${b.repo}: ${b.name}  (${b.age_days} days, ${b.ahead} commit${b.ahead === 1 ? "" : "s"} ahead)`));
      }
      if (r.reclaimable_kib) lines.push(`Free ${bytes(r.reclaimable_kib * 1024)} with: lmice clean --device ${r.device}`);
      if (r.status === "full") lines.push(`Short of room: lmice clean --emergency --device ${r.device} clears rebuildable output oldest first until the larger of 20 GB and 15% is free (Attention does it on its own when the disk is critical)`);
      return lines.join("\n");
    }
    // The 5-minute disk check beside the disk view: the device's clean job
    // (lmice clean schedule), read from its schedules, switched with one
    // button (lmice schedules on|off clean).
    function loadDiskCheck(device) {
      api(`/v1/linuxmice/schedules?device=${encodeURIComponent(device)}`)
        .then((view) => {
          if (state.disk?.device !== device) return;
          const d = view.data;
          if (!d || !Array.isArray(d.schedules)) throw new Error(view.error || d?.detail || "no answer");
          const job = d.schedules.find((s) => s.name === "clean");
          state.disk.check = { on: !!job?.on, last: job?.last || "", result: job?.last_result || "" };
        })
        .catch((error) => { if (state.disk?.device === device) state.disk.check = { error: error.message }; })
        .finally(() => drawDevicePanel());
    }
    // What fills a device's disk (What fills it?), with its disk check.
    function diskPanel() {
      const d = state.disk;
      if (!d) return "";
      return `<h3>What fills ${esc(d.device)}'s disk</h3>${d.text ? `<pre class="detail">${esc(d.text)}</pre>` : `<p class="muted" role="status">${esc(d.message)}</p>`}${diskCheckPanel(d)}`;
    }
    function diskCheckPanel(disk) {
      const c = disk.check;
      if (!c) return `<p class="muted" role="status">reading the disk check…</p>`;
      if (c.error) return `<p class="muted">disk check: ${esc(c.error)} (<code>lmice schedules --device ${esc(disk.device)}</code>)</p>`;
      const button = c.on
        ? jobButton("Stop the disk check…", "schedule-off", `lmice schedules off clean --device ${disk.device}`, "Stops the 5-minute disk check there; a critical disk then waits for Attention's 30-minute run.", { id: "clean", device: disk.device }, "danger")
        : jobButton("Check the disk every 5 minutes…", "schedule-on", `lmice schedules on clean --device ${disk.device}`, "Every 5 minutes, lmice clean --emergency --auto runs there: nothing while the disk is fine; when it is critical it clears rebuildable build output, oldest first, until the larger of 20 GB and 15% is free. Once a day it also removes the program copies that have been in ~/.local/share/linuxmice/retired for 30+ days. As your account, without the network.", { id: "clean", device: disk.device });
      return `<div class="panel" id="diskCheck"><p>${pill(c.on ? "on" : "off")} <b>Disk check every 5 minutes</b>: ${c.on ? `a critical disk is cleared on its own${c.last ? `; last run ${esc(c.last)}` : ""}${c.result === "failed" ? ` ${pill("failed")}` : ""}` : "off; a critical disk waits for Attention's 30-minute run"}</p><div class="toolbar">${button} ${jobButton("Clear old build output…", "clean", `lmice clean --device ${disk.device} -y`, "Removes the build output, tool caches and old releases unused for 14 days, the build output of finished agent worktrees and their checkouts once merged into main with nothing uncommitted (git worktree remove), local git branches merged into main, checked out nowhere and a day old (git branch -d; git branch NAME HASH brings one back), and program copies retired 30 days ago; each is checked again right before it goes. Other source and data stay.", { planfirst: "clean-plan", device: disk.device })}</div><p class="muted"><code>lmice clean schedule on|off -d ${esc(disk.device)}</code></p></div>`;
    }
    // Health comes separately (it asks every device). A cached answer is
    // shown at once and asked again until a fresh one arrives; a failure is
    // shown instead of "loading" forever.
    function loadHealth(tries) {
      state.healthLoading = true;
      api("/v1/linuxmice/health").then((view) => {
        state.views.health = view;
        state.healthLoading = false;
        if (view.stale && tries < 10) setTimeout(() => { if (state.tab === "devices") loadHealth(tries + 1); }, 3000);
        if (state.tab === "devices") render();
      }).catch((error) => {
        state.views.health = { available: true, error: `health: ${error.message}` };
        state.healthLoading = false;
        if (state.tab === "devices") render();
      });
    }
    // device-state:begin (read by devices_page_test.go through node)
    // A site node reached through lmice-reader is read-only by design:
    // calm pill, never red "not answering".
    function deviceReadOnly(d) {
      return !!d && (d.state === "limited" || d.read_only === true || /lmice-read/i.test(String(d.detail || "")));
    }
    function isDeviceReadOnly(id) {
      const list = state.views?.devices?.data?.devices || [];
      return deviceReadOnly(list.find((d) => d.id === id));
    }
    // A device that does not answer is off when Tailscale says it is
    // offline and it is not one the fleet keeps on (its GUI device and
    // release host), as Attention's away list judges it: off is the
    // owner's choice, shown calm. One that should answer and does not
    // (Tailscale sees it, or it is kept on) stays red.
    function deviceOff(d, keptOn = []) {
      return !deviceReadOnly(d) && d.state === "unreachable" && /is offline \(Tailscale/.test(d.detail || "") && !keptOn.includes(d.id);
    }
    function deviceLastSeen(d) { return (String(d.detail || "").match(/last seen (\d{4}-\d{2}-\d{2})/) || [])[1] || ""; }
    // Online (and read-only) first, then the ones that should answer and do not, then the
    // ones that are off; otherwise in the fleet's order.
    function devicesInOrder(devices, keptOn = []) {
      const rank = (d) => d.state === "online" || d.state === "locked" || deviceReadOnly(d) ? 0 : deviceOff(d, keptOn) ? 2 : 1;
      return devices.map((d, i) => [d, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map(([d]) => d);
    }
    // The SSH column: held, read-only, off with the day it was last seen, or the state.
    function deviceStateCell(d, held, keptOn = []) {
      if (held) return pill("held");
      if (deviceReadOnly(d)) {
        return `<span class="pill ro" title="${esc(personText(d.detail || "read-only node (lmice-reader)"))}">read-only</span>${d.duration_ms ? `<br><span class="muted">${d.duration_ms} ms</span>` : ""}`;
      }
      if (deviceOff(d, keptOn)) {
        const seen = deviceLastSeen(d);
        return `<span class="dev-off" title="${esc(personText(d.detail))}">off${seen ? ` · last seen ${esc(seen)}` : ""}</span>`;
      }
      // One the fleet keeps on that does not answer is an alarm, in words.
      const sub = d.local ? `<br><span class="muted">local</span>` : d.duration_ms != null ? `<br><span class="muted">${d.duration_ms} ms</span>` : "";
      return `${d.state === "unreachable" ? pill("not answering", "bad") : pill(d.state)}${sub}`;
    }
    // The devices the fleet keeps on (lmice fleet standalone: gui_device,
    // release_host, about 50 ms): never off by choice.
    function keptOnDevices() {
      const s = state.views.standalone?.data;
      if (!s && !state.standaloneLoading) {
        state.standaloneLoading = true;
        api("/v1/linuxmice/standalone").then((view) => { state.views.standalone = view; if (state.tab === "devices") render(); }).catch(() => { state.views.standalone = { data: {} }; });
      }
      return [s?.gui_device, s?.release_host].filter(Boolean);
    }
    // device-state:end
    // Add a device, below the device table and closed until opened
    // (#devices/add opens it): a new machine's line, the machines waiting
    // to join, and the old way by hand.
    function addDevicePanel() {
      const open = state.addOpen || state.section === "add" || !!state.joinCode;
      return `
        <details class="add-device" id="addDevice" data-section="add"${open ? " open" : ""}><summary>Add a device</summary>
        <div class="panel">
          <p>Pick the new machine's system and make its line: it works once, for 15 minutes. Paste it on the new machine, which must be on the fleet's network (signed in to your tailnet, or with the fleet's WireGuard tunnel up): it installs lmice there and asks to join under its name on that network. Nothing is let in until you, signed in here, click <b>Let it in</b> below.</p>
          <div class="toolbar"><select id="joinSystem" aria-label="the new machine's system"><option value="linux">Linux</option><option value="macos">macOS</option><option value="windows">Windows</option></select><button data-make-code type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Make the line…</button></div>
          <div id="joinLine">${joinLinePanel()}</div>
          <h4>Waiting to join</h4>
          <div id="askedResult"><p class="muted">reading…</p></div>
          <p class="muted"><code>lmice fleet code --os SYSTEM -y</code> · <code>lmice fleet asked</code> · <code>lmice fleet asked let-in NAME -y</code></p>
        </div>
        <details><summary>Or add a device by hand, in a terminal</summary>
        <div class="panel">
          <p>Joining asks for the new device's password once, so it runs in a terminal, not here:</p>
          <ol>
            <li>On the new Linux device: <code>sudo apt install openssh-server</code> and join the tailnet (<code>curl -fsSL https://tailscale.com/install.sh | sh</code>, then <code>sudo tailscale up</code>).</li>
            <li>On any fleet device: <code>lmice fleet join NAME --target USER@ADDRESS --install-packages -y</code></li>
            <li>Then use <strong>Sync &amp; move</strong> here (or <code>lmice workspace carry -d DEVICE --to NAME -y</code>) to move your work onto it.</li>
          </ol>
          <p>A device that already lets this machine in with its key (like a laptop made with the WSL kit) can be joined from here:</p>
          <div class="toolbar"><input id="joinName" placeholder="name"><input id="joinTarget" placeholder="user@address"><select id="joinVia"><option value="">directly</option>${fleetDevices().map((d) => `<option value="${esc(d)}">via ${esc(d)}</option>`).join("")}</select><button data-join type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Join…</button></div>
        </div>
        </details>
        </details>
`;
    }
    function renderDevices(data) {
      const health = state.views.health?.data?.devices || [];
      if (!state.views.health && !state.healthLoading) loadHealth(0);
      const healthMeta = state.views.health ? `<div class="meta">${meta(state.views.health)}</div>` : "";
      const keptOn = keptOnDevices();
      $("view").innerHTML = healthMeta + `<div class="scroll device-list"><table class="devices"><thead><tr><th>Device</th><th>SSH</th><th>Health</th><th>CPU load</th><th>Memory</th><th>Disk</th><th>Temp</th><th>Fan</th><th>Power</th><th>Detail</th></tr></thead><tbody>${devicesInOrder(data.devices, keptOn).map((d) => {
        const h = health.find((x) => x.device === d.id);
        const off = deviceOff(d, keptOn);
        const ro = deviceReadOnly(d);
        const isWin = !!(d.windows || normalizedOS(d.os || h?.os) === "windows");
        const osTag = osShortLabel(d.os || (d.windows ? "windows" : "") || h?.os);
        const osBadge = osTag ? ` <span class="os-badge">${esc(osTag)}</span>` : "";
        const localBadge = d.local || d.id === state.caps?.device ? ` <span class="muted">(this PC)</span>` : "";
        const heldWhy = d.held || ((d.detail || "").includes(" is held until ") ? d.detail : "");
        const held = heldWhy !== "";
        const isProtected = !!(d.local || d.head || d.id === state.caps?.device || keptOn.includes(d.id));
        const hold = isProtected ? "" : held
          ? `${pill("held")} <span class="muted">${esc((heldWhy.match(/held until ([^:]*)/) || [])[1] || "")}</span> <button data-hold-off="${esc(d.id)}" type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Release…</button>`
          : `<select id="holdFor-${esc(d.id)}" aria-label="how long"><option value="1h">1 h</option><option value="3h">3 h</option><option value="4h" selected>4 h</option><option value="12h">12 h</option></select> <button data-hold="${esc(d.id)}" type="button" title="No changes until then (rolls, installs, fixes, restarts, settings); reads such as Attention and health go on" ${state.caps?.actions_enabled ? "" : "disabled"}>Hold…</button>`;
        const forget = isProtected ? "" : `<div class="dev-forget">${jobButton("Forget…", "fleet-forget", `lmice fleet forget ${d.id}`, `${d.id} leaves the fleet's records: its entry in the fleet file and this device's list, and the keys keys.toml credits to it, commented out with the date (kept as history, nothing deleted). No machine changes: its keys where they may log in, a WireGuard membership and its tailnet node stay (lmice fleet forget ${d.id} -n names each, with its command). A device out of our hands is Lost devices' instead.`, { id: d.id }, "danger")}</div>`;
        const manage = isProtected ? "" : `<details class="dev-manage"${held ? " open" : ""}><summary>Manage</summary><div class="dev-manage-body">${hold}${forget}</div></details>`;
        const winLinks = isWin ? `<button data-open-page="windows" data-ops-pick="${esc(d.id)}" type="button">Windows</button><button data-open-page="debloat" data-ops-pick="${esc(d.id)}" type="button">Debloat</button>` : "";
        const addedBtn = ro ? "" : `<button data-added="${esc(d.id)}" type="button" title="What lmice put on this machine and what lmice uninstall would take off or keep (read-only)">What lmice added</button>`;
        return `<tr data-section="device-${esc(d.id)}"${off ? ` class="dev-off"` : ""}><td><b>${esc(d.id)}</b>${osBadge}${localBadge}<br><span class="muted mono">${esc(d.target || "")}</span>${dataStays(d.data)}<div class="dev-quick">${isWin ? winLinks : `<button data-describe="${esc(d.id)}" type="button">Describe</button><button data-tweaks="${esc(d.id)}" type="button">Tweaks</button>`}${addedBtn}</div>${manage}</td><td>${deviceStateCell(d, held, keptOn)}</td>${off ? `<td colspan="8" class="muted">not read while it is off</td>` : `<td>${!h ? (d.local && state.views.health && !state.healthLoading ? `<span class="muted">local</span>` : "") : stateOff(h.status) ? `<span class="muted">not read</span>` : pill(h.status)}</td>${healthCells(h, d)}`}</tr>`;
      }).join("")}</tbody></table></div>
        <div id="devicePanel">${devicePanelHtml()}</div>
        ${addDevicePanel()}
        <h3 class="audits-head">Checks across the fleet</h3>
        ${DEVICE_AUDITS.map(auditSection).join("")}
        <details class="panel"><summary>About health and power readings</summary><p class="muted">Health comes from a small read-only probe (<code>lmice health --fleet</code>); macOS does not expose temperatures or fans without extra tools. Power is the machine's own profile: power-saver keeps it cool and quiet and makes long jobs slower (<code>lmice power set PROFILE --device D</code>); on a Mac, what closing the lid does (<code>lmice power --device D</code>). On a Mac, memory is judged by macOS's own pressure, not by how full it looks. The same probe reads what keeps a device current: releases older than this device's (a device that was off missed the rolls), on a Mac lmice's jobs that failed or hang, unsigned programs, macOS updates left for two weeks, the firewall, and coding agents whose instructions are a copy instead of a link; each says its fix here and is an Attention item.</p></details>
        ${health.some((h) => h.tailnet_lock === false) ? `<div class="panel"><p>${pill("warn")} <b>Tailnet Lock is off</b> on ${health.filter((h) => h.tailnet_lock === false).map((h) => esc(h.device)).join(", ")}. Tailscale cannot read your traffic (it is end-to-end encrypted), but its servers could add a device to your tailnet. With Tailnet Lock on, only devices you sign can join. Turn it on once in a terminal: <code>tailscale lock init</code> with the keys of two or three of your devices (<code>tailscale lock status</code> shows them), and keep the printed disablement secrets offline.</p></div>` : ""}
        <div class="panel"><div class="toolbar"><span><strong>Copy files between devices</strong> <span class="muted">Browse and transfer files side-by-side without overwriting existing paths.</span></span><button type="button" data-open-page="files">Open Files</button></div></div>`;
      const table = $("view").querySelector("table.devices");
      for (const row of table.tBodies[0].rows) {
        for (const cell of row.cells) {
          if (cell.colSpan === 1 && cell.cellIndex > 0) {
            cell.dataset.label = table.tHead.rows[0].cells[cell.cellIndex].textContent;
          }
        }
      }
      followAudits($("view"));
      loadAsked();
      loadLinks();
      loadWatch();
      loadStandby();
      loadLost();
      loadRename();
      loadPrivacy();
      loadSignins();
      loadEvents();
      loadHeat();
      loadMalware();
      loadIntrusion();
      loadSSH();
      loadDeps();
    }

    // device-audits:begin (read by pagescript_test.go through node)
    // The Devices page's checks across the fleet, each a closed section
    // under the table with a one-line summary of what it found, so the page
    // opens on its table (drawn open, its 24 sections made it 133,000 px
    // tall). Each section's loader writes into its NAMEResult box as
    // before; the summary follows what the box shows: how many rows carry
    // a red or an amber mark, reading, or could not be read. A box its
    // loader leaves empty (a check that is off here) hides its section;
    // #devices/NAME opens one.
    const DEVICE_AUDITS = [["link", "Linked PCs"], ["watch", "Who watches"], ["standby", "Standby"], ["lost", "Lost devices"], ["rename", "Rename a device"], ["privacy", "Privacy"], ["egress", "What leaves the fleet"], ["signins", "Sign-in files"], ["heat", "Heat and noise"], ["malware", "Known malware in arriving files"], ["events", "Events"], ["intrusion", "Signs of a break-in"], ["ssh", "SSH"], ["deps", "Third-party packages"]];
    function auditSection([id, title]) {
      return `<details class="audit" data-section="${id}" data-audit="${id}" hidden${state.auditOpen?.has(id) ? " open" : ""}><summary><span class="audit-title">${esc(title)}</span> <span class="audit-sum muted"></span></summary><div id="${id}Result" class="audit-body"></div></details>`;
    }
    // The summary line from what a box shows: counts of rows (a table row,
    // a list item, a paragraph) that carry a red or an amber mark.
    function auditLine(seen) {
      if (seen.failed) return "could not be read";
      if (seen.reading) return "reading…";
      const parts = [seen.bad ? `${seen.bad} to act on` : "", seen.warn ? `${seen.warn} to look at` : ""].filter(Boolean);
      return parts.length ? parts.join(", ") : seen.ok ? "all ok" : "";
    }
    function auditSeen(body) {
      const rows = (cls) => new Set([...body.querySelectorAll(`.pill.${cls}`)].map((p) => p.closest("tr, li, h4, p") || p)).size;
      const only = body.children.length === 1 ? body.firstElementChild : null;
      return { failed: !!body.querySelector(".panel.fail"), reading: !!only && only.matches(".panel.muted, .panel.running, p.muted") && !only.querySelector("table"), bad: rows("bad"), warn: rows("warn"), ok: rows("ok") };
    }
    function drawAudit(section) {
      const body = section.querySelector(".audit-body");
      section.hidden = !body.innerHTML.trim();
      // The section's own heading, as its loader names it, is the summary's title.
      const head = body.querySelector(":scope > h3, :scope > .panel:first-child > h3:first-child");
      if (head) section.querySelector(".audit-title").textContent = head.textContent;
      section.querySelector(".audit-sum").textContent = auditLine(auditSeen(body));
    }
    function followAudits(root) {
      for (const section of root.querySelectorAll("details.audit")) {
        drawAudit(section);
        new MutationObserver(() => drawAudit(section)).observe(section.querySelector(".audit-body"), { childList: true, subtree: true });
      }
    }
    // device-audits:end
    // A new machine's one-time line (lmice fleet code) and the machines that
    // asked to join with one (lmice fleet asked): Let it in runs lmice fleet
    // join for it, Refuse moves its ask aside; both ask first.
    function joinLinePanel() {
      const j = state.joinCode;
      if (!j) return "";
      if (j.error) return `<p>${pill("failed")} ${esc(j.error)}</p>`;
      const left = Math.ceil((new Date(j.expires) - Date.now()) / 60000);
      if (left <= 0) return `<p class="muted">That line has expired; make a new one.</p>`;
      return `<p><strong>On the new ${esc({ linux: "Linux machine", macos: "Mac", windows: "Windows PC" }[j.system] || "machine")}${j.system === "windows" ? ", in PowerShell" : ", in a terminal"}:</strong></p><div class="toolbar"><code style="user-select:all;overflow-wrap:anywhere">${esc(j.line)}</code><button type="button" data-copy-line="${esc(j.line)}">Copy</button>${(j.line.match(/\/join\/([A-Z0-9]{4}-[A-Z0-9]{4})\.(sh|ps1)/) || [])[1] ? `<button type="button" data-cancel-code="${esc(j.line.match(/\/join\/([A-Z0-9]{4}-[A-Z0-9]{4})\.(sh|ps1)/)[1])}">Cancel this line…</button>` : ""}</div><p class="muted" id="joinLeft">Works once, for ${left} more minute${left === 1 ? "" : "s"}.${j.system === "macos" ? " The Mac needs Remote Login on (System Settings, General, Sharing)." : j.system === "linux" ? " The machine needs an SSH server (Debian, Ubuntu: sudo apt install openssh-server)." : " Windows asks once for administrator rights, for its own SSH server."}</p>`;
    }
    async function loadAsked() {
      const box = $("askedResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/asked?refresh=1");
        if (!view.data) throw viewError(view);
        const can = state.caps?.actions_enabled ? "" : "disabled";
        // A name a fleet device has already, or an ask older than a day, is
        // never let in: only Refuse is offered.
        const mark = (r) => r.in_fleet ? `<br>${pill("blocker")} <span class="muted">a fleet device's or server's name already: a join line never takes it over</span>` : r.expired ? `<br>${pill("warn")} <span class="muted">expired (asked over 24 hours ago)</span>` : "";
        const rows = (view.data.requests || []).map((r) => `<tr><td><b>${esc(r.name)}</b>${mark(r)}</td><td>${esc(r.os)}</td><td class="mono">${esc(r.user)}@${esc(r.address)}</td><td>${esc(new Date(r.asked).toLocaleString())}</td><td>${r.in_fleet || r.expired ? "" : `<button type="button" data-let-in="${esc(r.name)}" data-target="${esc(r.user)}@${esc(r.address)}" ${can}>Let it in…</button> `}<button type="button" class="danger" data-refuse="${esc(r.name)}" data-system="${esc(r.os)}" ${can}>Refuse…</button></td></tr>`).join("");
        const skipped = ((view.data.skipped || []).length ? `<p class="muted">Not offered (not plain): ${view.data.skipped.map(esc).join("; ")}</p>` : "") + (view.data.devices_error ? `<p>${pill("warn")} ${esc(view.data.devices_error)}: none is offered until lmice can say which names the fleet's devices have.</p>` : "");
        if ($("askedResult")) $("askedResult").innerHTML = (rows ? `<div class="scroll"><table><thead><tr><th>Machine</th><th>System</th><th>Reached as</th><th>Asked</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">No machine waits to join.</p>`) + skipped + `<p class="muted" id="askedMessage" role="status"></p>`;
      } catch (error) {
        if ($("askedResult")) $("askedResult").innerHTML = `${failBox("Waiting to join", error)}`;
      }
    }
    // While a line is live, the minutes left and the waiting list follow.
    setInterval(() => {
      const j = state.joinCode;
      if (document.hidden || state.tab !== "devices" || !j || j.error || new Date(j.expires) < Date.now() - 60000) return;
      if ($("joinLine")) $("joinLine").innerHTML = joinLinePanel();
      loadAsked();
    }, 15000);
