// Setup page: lmice fleet status -o json and the setup compare and apply jobs.

    function renderSetup() {
      const devices = fleetDevices();
      const s = state.setup;
      if (!s.device) s.device = state.caps?.device && devices.includes(state.caps.device) ? state.caps.device : devices[0] || "";
      const canChange = state.caps?.actions_enabled;
      const busy = s.running ? "disabled" : "";
      const option = (d, selected, label) => `<option value="${esc(d)}" ${d === selected ? "selected" : ""}>${esc(label || d)}</option>`;
      let html = `<div class="panel"><p>Everything that makes a device yours lives in one file on it (<code>~/.config/linuxmice/setup.toml</code>, with a copy on the release host): packages you installed, flatpaks, your tools, the checkouts in ~/Documents/github and dotfiles. <em>Apply</em> adds what a device lacks, translating package names between Mint and Arch/Omarchy; it never removes or overwrites anything.</p><div class="toolbar">
          <label>Device <select id="setupDevice">${devices.map((d) => option(d, s.device)).join("")}</select></label>
          <label>like <select id="setupLike">${option("", s.like, "its own setup")}${devices.filter((d) => d !== s.device).map((d) => option(d, s.like, `${d}'s setup`)).join("")}</select></label>
          <button data-setup="setup-check" class="primary" type="button" ${busy}>Check</button>
          <button data-setup="setup-save" type="button" ${busy} ${canChange ? "" : "disabled"}>Save ${esc(s.device)}'s setup…</button>
        </div></div>`;
      if (s.running) html += `<div class="empty">running <code>${esc(s.running)}</code>… (checking a device takes up to a minute; applying can take a while)</div>`;
      else if (s.result) html += renderSetupResult(s.result, canChange);
      $("view").innerHTML = html;
    }

    function renderSetupResult(job, canChange) {
      const view = job.view || {};
      let html = `<div class="meta">${meta(view)}</div>`;
      const d = view.data;
      if (!d) return html + `<div class="empty">${esc(view.error || view.output || view.hint || job.state)}</div>`;
      if (d.schema_version === "linuxmice.setup.save.v1") {
        return html + `<div class="card"><strong>${esc(d.device)} ${pill(d.success ? "done" : "failed")}</strong><span>${esc(personText(d.detail))} · ${d.packages} packages · ${d.flatpaks} flatpaks · ${d.tools} tools · ${d.repos} repositories · ${d.files} files${d.kept_edits ? " · your skip, files and rename kept" : ""}</span></div>`;
      }
      const c = d.counts;
      html += `<div class="cards"><div class="card"><strong>${esc(d.device)} ${pill(c.failed ? "failed" : c.missing || c.unavailable ? "attention" : "same")}</strong><span>${esc(personText(d.detail))}</span></div><div class="card"><strong>Setup file</strong><span class="mono">${esc(d.setup_path)} (${esc(d.source_system)} → ${esc(d.system)}${d.omarchy ? ", Omarchy" : ""})</span></div><div class="card"><strong>Counts</strong><span>${c.ok} ok · ${c.missing} missing · ${c.review || 0} to confirm · ${c.unavailable} unavailable · ${c.skipped} skipped${d.executed ? ` · ${c.added} added · ${c.failed} failed` : ""}</span></div></div>`;
      const labels = { package: "Packages", language: "Languages", flatpak: "Flatpaks", repo: "Repositories", tool: "Tools", file: "Files" };
      for (const [kind, label] of Object.entries(labels)) {
        const items = d.items.filter((i) => i.kind === kind);
        if (!items.length) continue;
        const open = items.filter((i) => !["ok", "skipped"].includes(i.state));
        const skipped = items.filter((i) => i.state === "skipped");
        const ok = items.length - open.length - skipped.length;
        html += `<h3>${esc(label)} <span class="muted">${ok} of ${items.length} in place</span></h3>`;
        if (open.length) html += `<div class="scroll"><table><tbody>${open.map((i) => `<tr><td class="mono name">${esc(i.name)}${kind === "package" && i.target && i.target !== i.name ? ` <span class="muted">→ ${esc(i.target)}</span>` : ""}</td><td>${pill(i.state)}</td><td class="detail">${esc(personText(i.detail))}</td></tr>`).join("")}</tbody></table></div>`;
        if (skipped.length) html += `<details><summary class="muted">${skipped.length} skipped</summary><div class="scroll"><table><tbody>${skipped.map((i) => `<tr><td class="mono name">${esc(i.name)}</td><td class="detail">${esc(personText(i.detail))}</td></tr>`).join("")}</tbody></table></div></details>`;
      }
      if (c.review) html += `<div class="panel"><p><b>To confirm.</b> Apply never installs a suggested name: an equal name on another distribution is not proof of the same software, and the AUR is community-built. Add the ones you trust to <code>[rename.${esc(d.system)}]</code> in <span class="mono">${esc(d.setup_path)}</span>, or list them under <code>skip</code>.</p></div>`;
      if (d.next?.length) html += `<div class="panel"><p><b>Run by hand on ${esc(d.device)}</b></p><pre class="mono">${d.next.map(esc).join("\n")}</pre></div>`;
      if (!d.executed && c.missing && canChange) html += `<button class="danger" data-setup="setup-apply" type="button">Apply: add ${c.missing} item(s) to ${esc(d.device)}…</button>`;
      return html;
    }

    async function runSetupJob(kind) {
      const s = state.setup;
      const like = s.like && s.like !== s.device ? ` --like ${s.like}` : "";
      const command = { "setup-check": `lmice setup --device ${s.device}${like} --format json`, "setup-save": `lmice setup save --device ${s.device} --yes --format json`, "setup-apply": `lmice setup apply --device ${s.device}${like} --yes --format json` }[kind];
      const run = async () => {
        s.running = command;
        renderSetup();
        try { s.result = await startJob({ kind, device: s.device, b: s.like }); } catch (error) { s.result = { state: "failed", view: { error: error.message } }; }
        s.running = "";
        if (state.tab === "setup") renderSetup();
      };
      if (kind === "setup-check") { run(); return; }
      const note = kind === "setup-save"
        ? "Writes the setup file from what is on the device now; your skip, files and rename entries are kept and the old file stays as a backup."
        : "Installs the missing packages, flatpaks and tools, clones missing repositories and copies missing files. Nothing is removed, upgraded or overwritten. Package installs need passwordless sudo on the device; otherwise the exact command is shown.";
      askConfirm(command, note, run);
    }
