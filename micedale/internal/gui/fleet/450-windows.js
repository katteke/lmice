// Debloat, Windows and Display pages: lmice debloat, windows and display -d D -o json.

    // lmice debloat -d D (ADR 0131): the catalogue with each item's state on
    // the PC; Plan runs the same command with -n and shows every value as it
    // is and as it would be, then Apply or Undo runs it with -y after the
    // confirm dialog. Nothing here re-applies by itself.
    function showDebloat(data) {
      const d = (data.devices || [])[0];
      if (!d) { $("opsResult").innerHTML = failBox(`Debloat on ${state.opsDevice}`, "lmice debloat answered for no device"); return; }
      if (d.status !== "ok") { $("opsResult").innerHTML = `<div class="panel"><p>${pill(d.status === "offline" ? "offline" : "failed")} ${esc(d.detail || d.status)}</p></div>`; return; }
      const off = !state.caps?.actions_enabled || (d.mdm || []).length ? "disabled" : "";
      const button = (verb, id, label) => `<button type="button" data-debloat-do="${verb}" data-device="${esc(d.device)}" data-id="${esc(id)}" ${off}>${esc(label)}</button>`;
      const rows = (d.items || []).map((i) => `<tr><td>${pill(i.state)}</td><td><b>${esc(personText(i.title))}</b><br><span class="muted mono">${esc(i.id)}</span></td><td class="detail">${esc(i.why || "")}${i.detail ? `<br><span class="muted">${esc(personText(i.detail))}</span>` : ""}</td><td>${["not-applied", "drifted"].includes(i.state) ? button("apply", i.id, "Plan and apply…") : ""} ${["applied", "drifted"].includes(i.state) && i.tweak ? button("undo", i.id, "Plan and undo…") : ""}</td></tr>`).join("");
      $("opsResult").innerHTML = `<div class="panel"><p>lmice logs in as <b>${esc(d.user || "?")}</b>${d.admin ? ", an administrator" : ", not an administrator: apps and features are read by an administrator only, and most changes need one"}; HKCU values are this account's.${(d.mdm || []).length ? ` ${pill("held")} Enrolled in an MDM (${esc(d.mdm.join(", "))}): read only.` : ""}${d.drifted ? ` ${pill("drifted")} ${d.drifted} item(s) went back; lmice never sets them again by itself.` : ""}</p><div class="toolbar">${button("apply", "", "Plan and apply every essential item…")} ${button("undo", "", "Plan and undo every recorded item…")}</div></div>
        <div id="debloatPlan"></div>
        <div class="scroll"><table><thead><tr><th>State</th><th>Item</th><th>What it does</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="panel"><p class="muted">Never in the catalogue: BitLocker, Defender, SmartScreen, Windows Update, UAC or the firewall turned off, Edge or OneDrive removed. A value a policy holds is left alone. An app is removed for every account with its provisioned copy; undo reinstalls it from the Store where its Store id is known, and the plan says when it is not.</p><p><code>lmice debloat -d ${esc(d.device)}</code> · <code>lmice debloat apply ITEM... -d ${esc(d.device)} -n</code> · <code>lmice debloat undo ITEM... -d ${esc(d.device)} -y</code></p></div>`;
    }
    // A debloat plan (-n -o json): each item with every value as it is and
    // as it would be.
    function debloatPlanHtml(view) {
      const d = view?.data;
      if (!d || d.error) return `<p>${esc(d?.error?.message || view?.error || "no plan")}</p>`;
      return (d.plan || []).map((i) => `<p><b>${esc(i.id)}</b> ${pill(i.state)} ${esc(i.detail || "")}</p>${(i.changes || []).length ? `<div class="scroll"><table><thead><tr><th>Value</th><th>Now</th><th>Would be</th></tr></thead><tbody>${i.changes.map((c) => `<tr><td class="mono">${esc(c.action)}</td><td class="mono">${esc(c.now)}</td><td class="mono">${esc(c.new)}</td></tr>`).join("")}</tbody></table></div>` : ""}${(i.one_way || []).map((a) => `<p class="muted">${esc(a)}: no Store id is known, so lmice cannot reinstall it.</p>`).join("")}`).join("");
    }

    function showWindows(d) {
      const gb = (b) => b == null ? "?" : bytes(b);
      const card = (title, value, level) => `<div class="card"><strong>${esc(title)}</strong><span>${level ? pill(level) + " " : ""}${esc(value)}</span></div>`;
      $("opsMessage").textContent = `${d.windows} (build ${d.build}), up ${d.uptime_hours ?? "?"} h`;
      $("cards").innerHTML = [
        card("Machine", d.machine),
        card("Memory free", `${gb(d.memory_free_bytes)} of ${gb(d.memory_bytes)}${d.wsl ? `; WSL holds ${gb(d.wsl_memory_bytes)}` : ""}`),
        card("C:", `${gb(d.disk_c_free_bytes)} free of ${gb(d.disk_c_bytes)}`),
        card("Security", `Defender ${d.defender_on === false ? "off" : d.defender_on ? "on" : "unknown"}, firewall ${d.firewall_off.length ? "partly off" : "on"}`, d.defender_on === false || d.firewall_off.length ? "critical" : "ok"),
        card("Updates", d.restart_pending ? "restart pending" : "nothing waiting", d.restart_pending ? "warn" : "ok"),
        d.battery_percent != null ? card("Battery", `${d.battery_percent}%${d.on_power ? ", on power" : ""}`) : "",
        ...d.gpus.map((g) => card(g.name, `${g.temperature_c ?? "?"} °C, ${g.watts == null ? "?" : g.watts.toFixed(0)} W, ${g.power_state}, ${g.busy_percent ?? 0}% busy`, (g.temperature_c ?? 0) >= 85 ? "critical" : "ok")),
      ].join("");
      const list = (items) => items.length ? items.map((x) => `<li>${x}</li>`).join("") : "<li class=\"muted\">none</li>";
      $("opsResult").innerHTML = `<div class="panel">${d.notes.length ? `<ul>${list(d.notes.map(esc))}</ul>` : "<p>Nothing needs attention.</p>"}</div>
        <div class="panel"><p><b>Most memory</b></p><ul>${list(d.heaviest.map(([n, b]) => `${esc(n)} <span class="muted">${gb(b)}</span>`))}</ul>
        <p><b>Starts with Windows</b> (${d.startup_programs.length})</p><ul>${list(d.startup_programs.map(esc))}</ul>
        <p><b>lmice tasks</b></p><ul>${list(d.tasks.map(([t, s]) => `${esc(t)}: ${esc(s)}`))}</ul>
        <p class="muted">${d.wsl ? "Read through the device's LinuxMice WSL distribution (the older way; switch it with Let lmice in below)" : "Read over the PC's own SSH as PowerShell; no WSL"}; nothing in Windows is changed. <code>lmice windows --device ${esc(d.device)}</code></p>
        <div class="toolbar"><button data-windows-space="${esc(d.device)}" type="button">What fills C:?</button>${d.wsl ? "" : jobButton("Lock lmice's access…", "windows-ssh-lock", `lmice windows ssh off --device ${d.device}`, "Locks it: lmice can then run nothing there; its SSH only answers a request to unlock, which you make from here (Unlock). Every request is logged on the PC. It stays locked until you unlock it.", { device: d.device }, "danger")}${jobButton(d.wsl ? "Let lmice in (Windows' own SSH)…" : "Check its SSH (tailnet, keys only)…", "windows-ssh", `lmice windows ssh --device ${d.device}`, d.wsl ? "Asks for administrator rights on the PC's screen (someone there clicks Yes), then turns on Windows' own SSH server: tailnet only, keys only, the fleet keys. Then the PC can be joined as plain Windows." : "Makes sure the PC's SSH server starts with Windows, takes only keys and only the tailnet, and knows the fleet keys. Changes nothing that is already so.", { device: d.device })}<span class="muted" id="spaceMessage" role="status"></span></div><pre class="detail" id="spaceResult" hidden></pre></div>`;
    }

    function showDisplay(d) {
      const canChange = state.caps?.actions_enabled;
      // A Windows PC answers with its screens and the virtual monitor of
      // the Virtual Display Driver, not connectors.
      if (!Array.isArray(d.connectors)) { $("opsResult").innerHTML = displayWindowsPanel(d, canChange); return; }
      const rows = d.connectors.map((c) => `<tr><td><b>${esc(c.name)}</b></td><td>${pill(c.status === "connected" ? "ok" : "unknown")} <span class="muted">${esc(c.status)}</span></td><td>${c.enabled ? "in use" : ""}</td><td>${c.virtual_screen ? "virtual screen" : ""}</td></tr>`).join("");
      const on = !!(d.virtual_connector && d.at_boot);
      const layout = d.aside_for ? `, out of the desktop while ${d.aside_for} is connected` : d.mirrors ? `, mirroring ${d.mirrors}` : d.extends_next_to ? `, next to ${d.extends_next_to}` : "";
      $("cards").innerHTML = `<div class="card"><strong>Virtual screen</strong><span>${on ? esc(`${d.virtual_connector}, ${d.virtual_size}${layout}`) : "off"}</span></div>`;
      const lost = on && d.extends_next_to ? `<p>${pill("warn")} It extends the desktop next to the real screen ${esc(d.extends_next_to)}, where nobody sees it: windows that open there get lost. Turning it on again takes it out of the desktop while a real screen is connected.</p><button data-display="on" type="button" ${canChange ? "" : "disabled"}>Take it out…</button>` : "";
      $("opsResult").innerHTML = `<div class="scroll"><table><thead><tr><th>Connector</th><th>State</th><th></th><th></th></tr></thead><tbody>${rows}</tbody></table></div><div class="panel"><p>A virtual screen lets remote desktop (RustDesk) work with no monitor or dummy plug: the graphics driver is told a monitor is on a free connector. It stays after restarts; nothing about the boot changes. While a real monitor is connected (a dock, a cable) it is out of the desktop; when none is left it comes back.</p>${lost}<button data-display="${on ? "off" : "on"}" type="button" ${canChange && (on || d.supported) ? "" : "disabled"}>${on ? "Turn off…" : "Turn on…"}</button><p><code>lmice display --device ${esc(d.device)}</code> · <code>lmice display virtual on|off --device ${esc(d.device)}</code></p></div>`;
    }
