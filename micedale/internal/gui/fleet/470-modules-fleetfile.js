// Modules and Fleet file pages: lmice modules and lmice fleet file -o json; settings, drills, fleet diff.

    // modules-hide:begin (read by pagefixes_test.go through node)
    // Locally working pages that a remote head's module flags must never hide on Windows.
    const LOCAL_WINDOWS_PAGES = new Set(["windows", "checkouts", "changes"]);
    function applyModuleVisibility(modules, root = document, os = state.caps?.os) {
      const keepLocal = String(os || "").toLowerCase().trim().startsWith("win");
      state.offModules = new Set();
      for (const m of modules || []) {
        if (!m.on) state.offModules.add(m.id);
        for (const page of m.pages || []) {
          if (page.id === "changes" || (keepLocal && LOCAL_WINDOWS_PAGES.has(page.id))) continue;
          const b = root.querySelector(`[data-tab="${page.id}"]`);
          if (b) b.hidden = !m.on;
        }
      }
      // Hide any .page-group accordion whose pages are all hidden (no ghost groups).
      for (const group of root.querySelectorAll("#tabs .page-group")) {
        const shown = [...group.querySelectorAll("button[data-tab]")].some((b) => !b.hidden);
        group.hidden = !shown;
      }
    }
    // modules-hide:end
    // Pages that belong to a module hide when it is off here; lmice names
    // each module's pages (`lmice modules -o json`, pages).
    async function hideOffModules() {
      try {
        const view = await api("/v1/linuxmice/modules");
        applyModuleVisibility(view.data?.modules || []);
      } catch (_) { /* an older lmice has no modules: show everything */ }
      finally { $("tabs")?.removeAttribute("data-modules-loading"); }
    }

    // What a module brings once it is on, as `lmice modules on ID` says it
    // before it asks: its commands, Attention's checks, its pages, what runs
    // on its own and a measured cost.
    function moduleBrings(m) {
      return [
        `commands: ${m.commands.map((c) => `lmice ${c}`).join(", ")}`,
        `Attention: ${m.attention || "none"}`,
        `pages: ${(m.pages || []).map((p) => p.name).join(", ") || "none"}`,
        m.runs ? `runs: ${m.runs}` : "",
        m.cost ? `cost: ${m.cost}` : "",
      ].filter(Boolean);
    }

    function renderModules(data) {
      const canChange = state.caps?.actions_enabled;
      state.modulesList = data.modules;
      $("cards").innerHTML = `<div class="card"><strong>${esc(personText(data.detail))}</strong><span>core: ${data.core.map(esc).join(" ")}</span></div>`;
      const rows = data.modules.map((m) => `<tr><td><b style="white-space:nowrap">${esc(m.id)}</b><br><span class="muted">${esc(m.name)}</span></td><td>${esc(m.about)}<br><span class="muted">${moduleBrings(m).map(esc).join(" · ")}</span></td><td>${pill(m.on ? "ok" : "off")}</td><td><button data-module="${esc(m.id)}" data-module-on="${m.on ? "0" : "1"}" type="button" ${canChange ? "" : "disabled"}>${m.on ? "Switch off…" : "Switch on…"}</button></td></tr>`).join("");
      const startsOff = data.default === "off" ? "A module is off here until it is switched on: this machine runs the core and what was switched on, nothing else. " : "";
      $("view").innerHTML = `<div class="scroll"><table><thead><tr><th>Module</th><th>What it does, and what it brings</th><th>Here</th><th></th></tr></thead><tbody>${rows}</tbody></table></div><div class="panel"><p>${startsOff}<code>lmice modules</code> · <code>lmice modules on ID -n</code> (what it brings) · <code>lmice modules on ID</code> · <code>lmice modules off ID</code>. The choice is per machine, kept in its own <code>${esc(modulesFilePath())}</code>.</p></div>`;
    }

    function renderFleetFile(data) {
      const canChange = state.caps?.actions_enabled;
      const list = (label, items) => items?.length ? `<tr><th>${label}</th><td>${items.map(esc).join(", ")}</td></tr>` : "";
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.name)}</strong><span>${data.devices.length} machines · ${esc(data.fleet_file)}</span></div>`;
      const devices = data.devices.map((d) => `<div class="panel"><h3>${esc(d.name)}</h3><p>${esc(d.does)}</p><table><tbody>
        ${list("lmice settings", d.linuxmice)}
        ${list("Runs the services of", d.runs)}
        ${list("Files", d.files)}
        ${list("Services", d.services)}
        ${list("Timers", d.schedules)}
        ${list("Tools", d.tools)}
        ${d.restore ? `<tr><th>Backup</th><td>restored from last night's backup on a rebuild</td></tr>` : ""}
        ${d.data === "local" ? `<tr><th>Data</th><td>stays on it (<code>data = "local"</code>): lmice manages it (settings, versions, health, tweaks) and copies or shows none of its files, repositories, history or screen on another device; its files above are not captured</td></tr>` : ""}
        ${list("Checks", d.checks)}
      </tbody></table><div class="toolbar"><button data-fleet-apply="${esc(d.name)}" type="button" ${canChange ? "" : "disabled"}>Make ${esc(d.name)} match…</button></div></div>`).join("");
      // Servers from attention.toml: LinuxMice manages their Linux, but the
      // fleet file does not declare them, so no capture or rebuild knows them.
      const servers = (data.servers || []).length ? `<h3>Servers</h3><p class="muted">From attention.toml's [[server]], not declared in the fleet file: no capture or rebuild knows them.</p>` + data.servers.map((s) => `<div class="panel"><h3>${esc(s.name)}</h3><p>${esc(s.does)}</p><table><tbody><tr><th>Reached through</th><td>the SSH alias ${esc(s.ssh)}</td></tr>${list("Applications belong to", s.owners)}</tbody></table></div>`).join("") : "";
      $("view").innerHTML = `<div class="panel"><div class="toolbar"><button class="primary" data-fleet-diff type="button">Check for drift</button><button data-fleet-capture type="button" ${canChange ? "" : "disabled"}>Capture and commit now…</button><span class="muted" id="fleetMessage" role="status"></span></div><div id="fleetDrift"></div></div>` + devices + servers +
        `<div class="panel"><p>A fresh machine becomes one of these from the device that holds the backup key: <code>lmice fleet rebuild -d NEW-MACHINE --as DEVICE</code>. Prove it first with <code>--drill</code> on a spare machine: the drill records the spare's state first and tears itself down when it ends (the integrations' services and the boot and backup timers they put in place, the units, HTTPS sites, firewall rules and serve ports it added, the restored copies removed and what was there put back); <code>--keep</code> leaves it up as a standby, recorded as the tweak rebuild-drill. Every night the device that keeps the fleet file captures what each machine runs and commits it (<code>lmice fleet schedule on</code>).</p><div id="fleetDrills"></div></div>`;
      $("view").insertAdjacentHTML("beforeend", `<h3>lmice's settings</h3><div class="panel" id="settingsBox"></div>`);
      showDrills(false);
      showSettings();
    }

    // lmice config: lmice's settings as one view, each part with the file it
    // comes from (lmice.toml first), and one part's settings on demand
    // (lmice config PART); read-only, a secret's value hidden by lmice.
    async function showSettings() {
      const box = $("settingsBox");
      if (!box) return;
      box.innerHTML = `<p class="muted">Reading lmice's settings…</p>`;
      try {
        const view = await api("/v1/linuxmice/config");
        if (!view.data) throw viewError(view);
        const parts = view.data.parts || [];
        box.innerHTML = `<p class="muted">${view.data.exists ? `From ${esc(view.data.file)} first` : `${esc(view.data.file)} does not exist yet`}; each part below names the file it is read from. <code>lmice config</code></p><table><tbody>${parts.map((p) => `<tr><th>${esc(p.name)}</th><td>${esc(p.source || "")}</td><td><button data-config-part="${esc(p.name)}" type="button">Show</button></td></tr>`).join("")}</tbody></table><pre id="configPart" hidden></pre>`;
      } catch (error) {
        box.innerHTML = `${failBox("lmice's settings", error)}`;
      }
    }
    $("view").addEventListener("click", async (event) => {
      const b = event.target.closest("button[data-config-part]");
      if (!b || state.tab !== "fleetfile") return;
      const pre = $("configPart");
      pre.hidden = false;
      pre.textContent = "reading…";
      try {
        const view = await api(`/v1/linuxmice/config?name=${encodeURIComponent(b.dataset.configPart)}`);
        pre.textContent = view.data ? JSON.stringify(view.data, null, 2) : `failed: ${view.error || "no answer"}`;
      } catch (error) { pre.textContent = `failed: ${error.message}`; }
    });

    // lmice drill --fleet: a rebuild drill's copy on a machine, kept on
    // purpose or not, with what its teardown takes down.
    async function showDrills(refresh) {
      const box = $("fleetDrills");
      if (!box) return;
      box.innerHTML = `<p class="muted">Looking for rebuild drills' copies…</p>`;
      try {
        const view = await api(`/v1/linuxmice/drill${refresh ? "?refresh=1" : ""}`);
        if (!view.data) throw viewError(view);
        const canChange = state.caps?.actions_enabled;
        const devices = view.data.devices || [];
        const copies = devices.filter((d) => d.status === "copy");
        const away = devices.filter((d) => !["copy", "none", "unsupported"].includes(d.status)).map((d) => `${d.device} (${d.status})`);
        const row = (label, items) => (items || []).length ? `<tr><th>${label}</th><td>${items.map(esc).join("<br>")}</td></tr>` : "";
        const blocks = copies.map((d) => {
          const p = d.plan || {};
          const copiesOf = (p.restored || []).map((r) => r.aside ? `${r.place} (put back: ${r.aside})` : r.place);
          return `<h4>${esc(d.device)} ${pill(d.kept ? "ok" : "warn")} ${esc(d.role)}'s drill, begun ${esc(d.began)} from ${esc(d.from)}${d.kept ? `, kept as a standby since ${esc(d.kept)}` : ", not kept"}</h4><div class="scroll"><table><tbody>${row("Stop", (p.stop || []).map((s) => `${s.name}'s services (${s.line})`))}${row("Disable", p.units)}${row("Stop containers", p.containers)}${row("Remove HTTPS sites", p.https_sites)}${row("Delete firewall rules", p.firewall_rules)}${row("Serve off", (p.serve_ports || []).map(String))}${row("Remove copies", copiesOf)}${row("Note", p.notes)}<tr><th>Stays</th><td class="muted">${esc(p.stays || "")}</td></tr></tbody></table></div><p><button type="button" data-drill-end="${esc(d.device)}" ${canChange ? "" : "disabled"}>Tear down…</button>${d.kept ? "" : ` <input data-drill-why="${esc(d.device)}" maxlength="200" placeholder="why it stays (one line)" aria-label="Why ${esc(d.device)}'s copy is kept"> <button type="button" data-drill-keep="${esc(d.device)}" ${canChange ? "" : "disabled"}>Keep it…</button>`} <span class="muted" id="drillMessage-${esc(d.device)}" role="status"></span></p>`;
        }).join("");
        box.innerHTML = `<h3>Rebuild drills' copies</h3>${blocks || `<p class="muted">No machine holds a rebuild drill's copy.</p>`}${away.length ? `<p class="muted">Not read: ${away.map(esc).join(", ")}</p>` : ""}<p class="muted"><code>lmice drill --fleet</code> · <code>lmice drill end -d D -n</code></p>`;
      } catch (error) { box.innerHTML = `${failBox("Rebuild drills", error)}`; }
    }

    async function showFleetDrift() {
      $("fleetMessage").textContent = "comparing every machine with the file…";
      try {
        const view = await api("/v1/linuxmice/fleetdiff?refresh=1");
        const rows = view.data.devices.map((d) => `<tr><td><b>${esc(d.device)}</b></td><td>${pill(d.state === "same" ? "ok" : d.state === "drifted" ? "warn" : "unknown")}</td><td class="detail">${esc(personText(d.detail))}${(d.files || []).slice(0, 8).map(([path, how]) => `<br><span class="muted">${esc(how)}</span> ${esc(path)}`).join("")}${(d.missing || []).map((m) => `<br><span class="muted">missing</span> ${esc(m)}`).join("")}${(d.not_kept || []).map((k) => `<br><span class="muted">not kept</span> ${esc(k)}`).join("")}</td></tr>`).join("");
        $("fleetDrift").innerHTML = `<div class="scroll"><table><thead><tr><th>Machine</th><th>State</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table></div>`;
        $("fleetMessage").textContent = "";
      } catch (error) { $("fleetMessage").textContent = `failed: ${error.message}`; }
    }
