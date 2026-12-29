// Tools page: lmice tools --fleet -o json, tools roll --pending and tools installer.

    function renderTools(data) {
      const text = filterText();
      const canChange = state.caps?.actions_enabled;
      $("view").innerHTML = offLast(data.devices, (d) => d.status === "offline").map((d) => {
        if (d.status !== "ok") return `<div class="card" style="margin-bottom:8px"><strong>${esc(d.device)} ${pill(d.status === "offline" ? "offline" : "error")}</strong><span>${esc(personText(d.detail))}</span></div>`;
        const rows = d.tools.filter((t) => t.state !== "not-installed" && (!text || t.name.includes(text)));
        return `<h3>${esc(d.device)} <span class="muted">${esc(personText(d.detail))}</span></h3><div class="scroll" style="margin-bottom:16px"><table><thead><tr><th>Tool</th><th>State</th><th>Running</th><th>Autostart</th><th>Detail</th><th></th></tr></thead><tbody>${rows.map((t) => {
          // A tool already at the newest release is offered no install.
          const update = (t.state === "outdated" && t.updatable ? `<button data-tool="${esc(t.name)}" data-device="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Update…</button> ` : "") +
            (t.releasable && t.state !== "current" ? `<button data-release="install" data-id="${esc(t.name)}" data-device="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Install release…</button>` : "");
          const dirty = t.uncommitted_changes ? `<br><span class="muted">${t.uncommitted_changes} uncommitted change(s) in the checkout would be built in</span>` : "";
          const from = t.installed_from === "release" ? ` <span class="muted">release</span>` : t.installed_from === "source" ? ` <span class="muted">from source</span>` : "";
          return `<tr><td>${esc(t.name)}</td><td>${pill(t.state === "outdated" ? "behind" : t.state)}${from}</td><td>${t.running ? "yes" : "—"}</td><td>${t.autostart ? "yes" : "—"}</td><td class="detail">${esc(personText(t.updatable || t.state !== "outdated" ? t.detail : t.detail + "; deployed by the services integration"))}${dirty}</td><td>${update}</td></tr>`;
        }).join("")}</tbody></table></div>`;
      }).join("") + (() => {
        const releasable = [...new Set(data.devices.flatMap((d) => (d.tools || []).filter((t) => t.releasable).map((t) => t.name)))];
        return releasable.length ? `<div class="panel"><p><strong>Releases.</strong> Build a tool once on the release host and upload it to Forgejo; <em>Install release</em> then puts the newest one on a device in seconds, checksum-checked, with the previous version kept for rollback (<code>lmice tools publish NAME</code>, <code>lmice tools install NAME --device D [--version V]</code>). The registry keeps the newest 20 releases of each tool: publishing removes older ones, and devices keep their own three newest either way (<code>lmice tools prune</code>).</p>${releasable.map((name) => `<button data-release="publish" data-id="${esc(name)}" type="button" ${canChange ? "" : "disabled"}>Publish ${esc(name)}…</button>`).join(" ")} <button data-release="prune" type="button" ${canChange ? "" : "disabled"}>Remove old releases…</button></div>` : "";
      })() + (() => {
        const names = [...new Set(data.devices.flatMap((d) => (d.tools || []).filter((t) => t.state !== "not-installed").map((t) => t.name)))];
        return names.length ? `<div class="panel"><p><strong>Ship everywhere.</strong> Publish once and update every device that has the tool (<code>lmice tools roll NAME</code>). A device the roll does not reach is remembered, and Attention's run finishes the roll there once it is reachable again (Pending rolls below).</p>${names.map((n) => jobButton(`Roll ${n}…`, "tools-roll", `lmice tools roll ${n}`, "Builds once on the release host, then installs it on every device that has it.", { id: n })).join(" ")}</div>` : "";
      })() + `<p class="muted">Update builds from each device's own checkout in ~/Documents/github; the previous install is kept as a backup and a running tool is restarted (<code>lmice tools update NAME --device DEVICE</code>).</p><div class="panel" id="toolsPending" hidden></div><div class="panel" id="toolsInstaller"></div>`;
      showPendingRolls();
      showInstaller();
    }

    // lmice tools roll --pending: the approved rolls that missed a device
    // (offline when they ran), each device with why and since when, and
    // whether it is reachable now. Attention's run finishes them on its
    // own; the button does it at once. Hidden when nothing is pending.
    async function showPendingRolls() {
      const box = $("toolsPending");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/rollspending");
        const d = view.data;
        if (!d || d.error) throw viewError(view);
        if (!(d.tools || []).length) { box.hidden = true; return; }
        const when = (s) => s ? new Date(s * 1000).toLocaleString() : "—";
        const rows = d.tools.flatMap((t) => (t.devices || []).map((x) => `<tr><td>${esc(t.tool)} <span class="muted">${esc(t.published)}</span></td><td><b>${esc(x.device)}</b></td><td>${pill(x.state === "planned" ? "reachable" : x.state)}</td><td>${esc(when(x.since_unix_seconds))}</td><td class="detail">${esc(personText(x.detail))}</td></tr>`)).join("");
        const reachable = d.status === "planned";
        box.hidden = false;
        box.innerHTML = `<h3>Pending rolls</h3><p class="muted">An approved roll that did not reach a device finishes there once the device is reachable: Attention's run does it every 30 minutes with the roll's approval, nothing published again. A held device waits.</p><div class="scroll"><table><thead><tr><th>Tool</th><th>Device</th><th>Now</th><th>Pending since</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table></div>${reachable ? `<div class="toolbar">${jobButton("Finish pending rolls now…", "tools-roll-pending", "lmice tools roll --pending -y", "Brings each pending device that is reachable now to the newest release, as the roll would have; publishes nothing. Offline and held devices stay pending.", {})}</div>` : ""}<p class="muted"><code>lmice tools roll --pending</code></p>`;
      } catch (error) { box.hidden = false; box.innerHTML = `${failBox("Pending rolls", error)}`; }
    }

    // tools-paths:begin (read by pagefixes_test.go through node)
    function normalizeInstallerPaths(text) {
      return String(text ?? "")
        .replace(/%LOCALAPPDATA%\\lmice\b/gi, "%USERPROFILE%\\.lmice")
        .replace(/\$env:LOCALAPPDATA\\lmice\b/gi, "$env:USERPROFILE\\.lmice");
    }
    // tools-paths:end
    // lmice tools installer: the lines that install lmice on another
    // machine (Linux, macOS and WSL with curl; Windows with irm: lmice.exe,
    // then it joins this fleet or stays on its own), from the folder this
    // micedale serves at /install/. The same text the command prints.
    async function showInstaller() {
      const box = $("toolsInstaller");
      if (!box) return;
      box.innerHTML = `<p class="muted">Reading the install site…</p>`;
      try {
        const view = await api("/v1/linuxmice/installer");
        const d = view.data;
        if (!d) throw viewError(view);
        const title = `<h3>Install lmice on another machine</h3>`;
        if (!d.built) {
          box.innerHTML = `${title}<p class="muted">${esc(personText(d.detail))}</p><p class="muted"><code>lmice tools installer</code></p>`;
          return;
        }
        const norm = (s) => normalizeInstallerPaths(s);
        const line = (label, text) => `<p><strong>${esc(label)}</strong></p><div class="toolbar"><code style="user-select:all;overflow-wrap:anywhere">${esc(norm(text))}</code><button type="button" data-copy-line="${esc(norm(text))}">Copy</button></div>`;
        const windows = d.join ? "Windows, in PowerShell (lmice.exe, then it joins this fleet: one administrator prompt)" : "Windows, in PowerShell (lmice.exe, a fleet of one: the site has no fleet.pub to join with)";
        // The products the lines offer beside lmice (lmice tools installer build --with).
        const products = (d.products || []).length ? `<p><strong>Products the lines offer beside lmice</strong> (in a terminal they ask once which to add, none by default; each downloads only that machine's build, checked against lmice's release key): ${d.products.map((p) => `${esc(p.name)} ${esc(p.version)} (${esc((p.targets || []).join(", "))})`).join(" · ")}</p>${line("All of them without the question, Linux, macOS and WSL (leave out the ones not wanted)", d.unix_with)}${line("All of them without the question, Windows (a product with no Windows build is skipped)", d.windows_with)}` : "";
        const commands = `${line("Linux, macOS and WSL, in a terminal", d.unix)}${line(windows, d.windows)}${d.windows_standalone ? line("Windows, kept on its own (a work laptop)", d.windows_standalone) : ""}${d.windows_reach ? line(`Windows, reaching this fleet one way through ${(d.reach || []).join(", ")} (a work laptop: it reaches the fleet, nothing reaches it; then run the lmice fleet reach command it prints here)`, d.windows_reach) : ""}${d.unix_uninstall ? line("Linux and macOS, taking lmice off a machine again (or lmice uninstall -y there; lmice uninstall -n shows what it would do; your settings are kept in one folder)", d.unix_uninstall) : ""}${d.windows_uninstall ? line("Windows, taking lmice off a PC again (also Settings, Apps, lmice, Uninstall)", d.windows_uninstall) : ""}${products}`;
        box.innerHTML = `${title}<p class="muted">lmice ${esc(d.version)}, built for ${esc((d.targets || []).join(", "))}, from ${esc(d.base)} (Windows installs into <code>%USERPROFILE%\\.lmice</code>).</p><details class="tools-install"><summary>Install &amp; uninstall commands</summary>${commands}<p>${esc(norm(d.about))}</p><p class="muted">Folder ${esc(norm(d.dir))} (publishing lmice rebuilds it). <code>lmice tools installer</code> · <code>lmice tools installer build -y</code> · keep a machine on its own: <code>lmice fleet standalone --repo NAME -y</code> · let a PC reach the fleet one way: <code>lmice fleet reach PC --key LINE --from ADDRESS -y</code></p></details>`;
      } catch (error) { box.innerHTML = `${failBox("Install site", error)}`; }
    }
    $("view").addEventListener("click", async (event) => {
      const b = event.target.closest("button[data-copy-line]");
      if (!b) return;
      try {
        await navigator.clipboard.writeText(b.dataset.copyLine);
        b.textContent = "Copied";
      } catch (_) { b.textContent = "Select the line and copy it"; }
      setTimeout(() => { b.textContent = "Copy"; }, 2500);
    });
