// Files page (lmice files) and Remove a program page (lmice remove -o json).

    function renderRemoveForm() {
      const devices = fleetDevices();
      $("cards").innerHTML = "";
      $("meta").textContent = "";
      $("view").innerHTML = `<div class="panel"><div class="toolbar"><input id="rmName" placeholder="program, e.g. opencode" value="${esc(state.rmName || "")}" autocomplete="off" spellcheck="false"><label><input type="checkbox" id="rmData" ${state.rmData ? "checked" : ""}> also its settings and data</label><button class="primary" id="rmPlan" type="button">Show what would go</button><span class="muted" id="rmMessage" role="status"></span></div>
        <div class="toolbar">${devices.map((d) => `<label><input type="checkbox" class="rmDevice" value="${esc(d)}" ${(state.rmDevices || []).includes(d) ? "checked" : ""}> ${esc(d)}</label>`).join(" ")}</div></div><div id="rmResult"></div>`;
      $("rmPlan").addEventListener("click", planRemove);
      if (state.rmPlan) showRemove(state.rmPlan);
    }

    // ---- Files (lmice files, ADR 0090) ----------------------------------
    state.files = state.files || null;
    // files-state:begin (read by pagescript_test.go through node)
    function filesState() {
      if (state.files) return state.files;
      // The FROM side opens on a device that answers: one that is off is
      // still in the list, never the first choice.
      const here = state.caps?.device || "";
      const status = state.views.devices?.data?.devices || [];
      const others = fleetDevices().filter((d) => d !== here);
      const other = others.find((d) => !stateOff(status.find((x) => x.id === d)?.state)) || others[0] || here;
      state.files = { from: { device: other, path: "~", data: null, error: "" }, to: { device: here, path: "~/Downloads", data: null, error: "" }, picked: new Set(), hidden: false, busy: false, log: [] };
      return state.files;
    }
    // files-state:end
    async function renderFiles(force) {
      if (!fleetDevices().length) {
        try { state.views.devices = await api("/v1/linuxmice/devices"); } catch (_) { /* the panes say so */ }
      }
      const f = filesState();
      $("cards").innerHTML = "";
      $("meta").innerHTML = "<code>$ lmice files --device D FOLDER</code> · <code>lmice files copy DEVICE:PATH DEVICE:FOLDER</code>";
      ["verdict", "hostDevice"].forEach((id) => { $(id).style.display = "none"; });
      $("view").innerHTML = `<div class="files-grid">${filesPane("from")}<div class="files-go"><div class="files-conduit" id="filesConduit"></div><button class="primary" id="filesBring" type="button">Bring… →</button><div class="what" id="filesWhat"></div><div class="files-conduit" id="filesConduit2"></div><label class="muted"><input type="checkbox" id="filesHidden" ${f.hidden ? "checked" : ""}> show hidden</label></div>${filesPane("to")}</div><div class="panel files-log" id="filesLog"></div>`;
      for (const side of ["from", "to"]) {
        $(`files-${side}-device`).addEventListener("change", (e) => { f[side].device = e.target.value; f[side].path = side === "to" ? "~/Downloads" : "~"; if (side === "from") f.picked.clear(); filesLoad(side); });
        $(`files-${side}-path`).addEventListener("keydown", (e) => { if (e.key === "Enter") { f[side].path = e.target.value.trim() || "~"; if (side === "from") f.picked.clear(); filesLoad(side); } });
        $(`files-${side}-up`).addEventListener("click", () => { const p = f[side].data?.parent; if (p) { f[side].path = p; if (side === "from") f.picked.clear(); filesLoad(side); } });
        $(`files-${side}-home`).addEventListener("click", () => { f[side].path = "~"; if (side === "from") f.picked.clear(); filesLoad(side); });
        $(`files-${side}-list`).addEventListener("click", (e) => filesClick(side, e));
      }
      $("filesHidden").addEventListener("change", (e) => { f.hidden = e.target.checked; filesShow("from"); filesShow("to"); });
      $("filesBring").addEventListener("click", filesBring);
      filesShowLog();
      // lmice inbox: what arrived by Taildrop from the phone (or any device).
      $("view").insertAdjacentHTML("beforeend", `<div class="panel" id="inboxCard"><p class="muted">Inbox: reading…</p></div>`);
      api("/v1/linuxmice/inbox").then((view) => {
        const d = view.data;
        if (!d || d.error) throw viewError(view);
        const rows = (d.recent || []).map((a) => `<tr><td class="mono">${esc(a.at)}</td><td>${esc(a.name)}</td><td class="muted num">${esc(bytes(a.bytes))}</td></tr>`).join("");
        $("inboxCard").innerHTML = `<h3>Inbox</h3><p>Taildrop files from your phone or any device land in <code>${esc(d.folder)}</code>. The receiver is ${pill(d.receiver === "running" ? "on" : "off")}.</p>
          ${d.receiver === "running" ? "" : jobButton("Turn on…", "inbox-on", "lmice inbox on", "Receives Taildrop files into ~/Documents/Inbox (or the fleet file's inbox_folder) all the time; makes this account Tailscale's operator.")}
          ${rows ? `<table><tr><th>When</th><th>File</th><th>Size</th></tr>${rows}</table>` : `<p class="muted">Nothing received yet. On the iPhone: Share → Tailscale → this device.</p>`}`;
      }).catch((error) => { if ($("inboxCard")) $("inboxCard").innerHTML = `${failBox("Inbox", error)}`; });
      for (const side of ["from", "to"]) { if (force || !f[side].data) filesLoad(side); else filesShow(side); }
    }
    function filesPane(side) {
      const f = filesState();
      const devices = fleetDevices();
      if (f[side].device && !devices.includes(f[side].device)) devices.push(f[side].device);
      return `<section class="files-pane"><header><span class="role">${side === "from" ? "FROM" : "INTO"}</span><select id="files-${side}-device" aria-label="${side === "from" ? "Device to bring from" : "Device to bring to"}">${devices.map((d) => `<option ${d === f[side].device ? "selected" : ""}>${esc(d)}</option>`).join("")}</select><button id="files-${side}-up" type="button" title="Up one folder" aria-label="Up one folder">↑</button><button id="files-${side}-home" type="button" title="Home folder" aria-label="Home folder">~</button><input class="files-path" id="files-${side}-path" value="${esc(f[side].path)}" spellcheck="false" autocomplete="off" aria-label="Folder"></header><div class="files-list" id="files-${side}-list"><div class="hint">loading…</div></div></section>`;
    }
    async function filesLoad(side) {
      const f = filesState();
      const want = `${f[side].device}\u0000${f[side].path}`;
      f[side].want = want;
      f[side].error = "";
      const list = $(`files-${side}-list`);
      if (list) list.innerHTML = `<div class="hint">reading ${esc(f[side].device)}…</div>`;
      try {
        const view = await api(`/v1/linuxmice/files?${new URLSearchParams({ device: f[side].device, path: f[side].path, refresh: "1" })}`);
        if (f[side].want !== want) return;
        if (!view.data) throw new Error((view.error || "no answer").split("\n").filter(Boolean).pop());
        f[side].data = view.data;
        f[side].path = view.data.path;
      } catch (error) {
        if (f[side].want !== want) return;
        f[side].data = null;
        f[side].error = error.message;
      }
      if (state.tab === "files") filesShow(side);
    }
    function filesShow(side) {
      const f = filesState();
      const list = $(`files-${side}-list`);
      if (!list) return;
      const input = $(`files-${side}-path`);
      if (input && document.activeElement !== input) input.value = f[side].path;
      const d = f[side].data;
      if (!d) { list.innerHTML = `<div class="hint">${esc(f[side].error || "loading…")}</div>`; filesSummary(); return; }
      const when = (t) => t ? new Date(t * 1000).toLocaleDateString(undefined, { year: "2-digit", month: "short", day: "numeric" }) : "";
      const rows = d.entries.filter((e) => f.hidden || !e.name.startsWith("."));
      list.innerHTML = rows.length ? `<table><tbody>${rows.map((e) => {
        const cls = [e.folder ? "folder" : "file", side === "from" && f.picked.has(e.path) ? "picked" : "", side === "to" && !e.folder ? "dim" : ""].join(" ");
        const pick = side === "from" ? `<td><input type="checkbox" data-pick="${esc(e.path)}" ${f.picked.has(e.path) ? "checked" : ""} aria-label="Bring ${esc(e.name)}"></td>` : "";
        return `<tr class="${cls}" data-path="${esc(e.path)}" data-folder="${e.folder ? 1 : 0}">${pick}<td class="n" title="${esc(e.name)}">${esc(e.name)}</td><td class="s">${e.folder ? "" : bytes(e.bytes)}</td><td class="d">${esc(when(e.modified))}</td></tr>`;
      }).join("")}</tbody></table>` : `<div class="hint">This folder is empty.</div>`;
      filesSummary();
    }
    function filesClick(side, event) {
      const f = filesState();
      const row = event.target.closest("tr[data-path]");
      if (!row || f.busy) return;
      const path = row.dataset.path;
      const box = event.target.closest("input[data-pick]");
      if (side === "from" && (box || row.dataset.folder !== "1")) {
        // A tick, or a click on a file, picks it.
        if (f.picked.has(path)) f.picked.delete(path); else f.picked.add(path);
        filesShow("from");
        return;
      }
      if (row.dataset.folder === "1") { f[side].path = path; if (side === "from") f.picked.clear(); filesLoad(side); }
    }
    function filesSummary() {
      const f = filesState();
      const button = $("filesBring");
      if (!button) return;
      const n = f.picked.size;
      const to = filesTarget();
      button.disabled = f.busy || !n || !to || !state.caps?.actions_enabled;
      button.textContent = f.busy ? "Bringing…" : n > 1 ? `Bring ${n} →` : "Bring →";
      $("filesWhat").innerHTML = !state.caps?.actions_enabled ? "Changes are switched off on this node." : !n ? "Tick files or folders on the left." : !to ? "Open the folder they go into on the right." : `${n === 1 ? esc([...f.picked][0].split("/").pop()) : `${n} items`} from <b>${esc(f.from.device)}</b> into <code>${esc(to)}</code>${f.to.data ? "" : " (made when it is brought)"}`;
    }
    // Where Bring copies to: the open folder, or a typed one that is not
    // there yet (lmice makes it).
    function filesTarget() {
      const f = filesState();
      if (f.to.data) return `${f.to.device}:${f.to.data.path}`;
      return /no such folder|keeps its data on it/.test(f.to.error) ? `${f.to.device}:${f.to.path}` : "";
    }
    // A device whose data stays on it (ADR 0120): its folders are not listed
    // here, and a copy onto it shows its exact plan before it is approved.
    function dataStaysOn(device) {
      return (state.views.devices?.data?.devices || []).some((d) => d.id === device && d.data === "local")
        || /keeps its data on it/.test(filesState().to.device === device ? filesState().to.error : "");
    }
    // Onto a device whose data stays on it: lmice's own plan of each copy
    // (every file, its size, where it goes), shown in the question; Yes is
    // the approval (ADR 0120).
    async function filesPlanOnto(items, to) {
      const f = filesState();
      const lines = [];
      let count = 0, total = 0;
      for (const p of items) {
        const job = await startJob({ kind: "files-copy-plan", a: `${f.from.device}:${p}`, b: to });
        const plan = job.view?.data;
        if (!plan?.files) throw new Error((job.view?.error || "no plan").split("\n").filter(Boolean).pop());
        lines.push(`${plan.from_device}:${plan.from_path} -> ${plan.to_device}:${plan.to_path}`);
        plan.files.forEach((file) => lines.push(`  ${bytes(file.bytes).padStart(9)}  ${file.path}`));
        count += plan.count; total += plan.total_bytes;
      }
      return { lines, count, total };
    }
    async function filesBring() {
      const f = filesState();
      const items = [...f.picked];
      const to = filesTarget();
      const commands = items.map((p) => `lmice files copy "${f.from.device}:${p}" "${to}"`);
      let planText = "", note = `Copies ${items.length === 1 ? "it" : `these ${items.length}`} over the fleet's SSH${f.from.device !== state.caps?.device && f.to.device !== state.caps?.device ? `, through ${state.caps?.device}` : ""}. Nothing on ${f.to.device} is overwritten.`;
      if (dataStaysOn(f.to.device)) {
        try {
          const plan = await filesPlanOnto(items, to);
          planText = `\n\nWhat will be copied (${plan.count} file(s), ${bytes(plan.total)}):\n${plan.lines.join("\n")}`;
          note = `${f.to.device} keeps its data on it (data = "local"): approve exactly these files onto it. Nothing comes back from it, and nothing on it is overwritten.`;
        } catch (error) {
          f.log.unshift(`${pill("failed")} plan: ${esc(error.message)}`);
          if (state.tab === "files") filesShowLog();
          return;
        }
      }
      askConfirm(commands.join("\n$ ") + planText, note, async () => {
        f.busy = true; filesSummary();
        ["filesConduit", "filesConduit2"].forEach((id) => $(id)?.classList.add("live"));
        for (const p of items) {
          const started = Date.now();
          let line;
          try {
            const job = await startJob({ kind: "files-copy", a: `${f.from.device}:${p}`, b: to });
            const r = job.view?.data;
            line = r?.copied ? `${pill("ok")} <b>${esc(p.split("/").pop())}</b> → <code>${esc(r.to_device)}:${esc(r.to_path)}</code> <span class="muted">${esc(personText(r.detail))} · ${Math.round((Date.now() - started) / 1000)} s${r.route !== "direct" ? ` · ${esc(r.route)}` : ""}</span>`
              : `${pill("failed")} <b>${esc(p.split("/").pop())}</b>: ${esc((job.view?.error || "no answer").split("\n").filter(Boolean).pop())}`;
            if (r?.copied) f.picked.delete(p);
          } catch (error) { line = `${pill("failed")} <b>${esc(p.split("/").pop())}</b>: ${esc(error.message)}`; }
          f.log.unshift(line);
          f.log = f.log.slice(0, 30);
          if (state.tab === "files") filesShowLog();
        }
        f.busy = false;
        ["filesConduit", "filesConduit2"].forEach((id) => $(id)?.classList.remove("live"));
        if (state.tab === "files") { filesShow("from"); filesLoad("to"); }
      });
    }
    function filesShowLog() {
      const f = filesState();
      const log = $("filesLog");
      if (!log) return;
      log.style.display = f.log.length ? "" : "none";
      log.innerHTML = `<h3>Brought</h3>${f.log.map((l) => `<p>${l}</p>`).join("")}`;
    }

    async function planRemove() {
      state.rmName = $("rmName").value.trim(); state.rmData = $("rmData").checked;
      state.rmDevices = [...document.querySelectorAll(".rmDevice:checked")].map((x) => x.value);
      if (!state.rmName || !state.rmDevices.length) { $("rmMessage").textContent = "name a program and tick at least one machine"; return; }
      $("rmMessage").textContent = "looking on each machine…";
      const params = new URLSearchParams({ name: state.rmName, refresh: "1" });
      state.rmDevices.forEach((d) => params.append("device", d));
      if (state.rmData) params.set("data", "1");
      try {
        const view = await api(`/v1/linuxmice/remove-plan?${params}`);
        if (view.error && !view.data) throw viewError(view);
        state.rmPlan = view.data; showRemove(view.data); $("rmMessage").textContent = "";
      } catch (error) { $("rmMessage").textContent = `failed: ${error.message}`; }
    }

    function showRemove(d) {
      const canChange = state.caps?.actions_enabled;
      const how = { apt: "Debian package (apt-get remove, settings kept)", pacman: "Arch package", brew: "Homebrew formula", npm: "npm package, moved aside", file: "file, moved aside" };
      const blocks = d.devices.map((m) => `<div class="panel"><h3>${esc(m.device)} ${pill(m.status === "found" ? "warn" : m.status === "removed" ? "ok" : m.status === "absent" ? "same" : "failed")} <span class="muted">${esc(m.status === "absent" ? "not installed" : m.status === "running" ? "running: stop it first" : m.status)}</span></h3>
        <table><tbody>${m.copies.map((c) => `<tr><td class="mono">${esc(c.path)}</td><td>${esc(how[c.how] || c.how)}</td><td class="detail mono">${esc(c.what)}</td></tr>`).join("")}
        ${m.data.map((x) => `<tr><td class="mono">${esc(x.path)}</td><td>settings or data · ${bytes(x.kib * 1024)}</td><td class="detail">${d.with_data ? "moved aside" : "kept"}</td></tr>`).join("")}
        ${m.done.map((x) => `<tr><td colspan="3" class="detail">${esc(x)}</td></tr>`).join("")}
        ${m.kept_in ? `<tr><td colspan="3" class="detail">undo: <code>sh ${esc(m.kept_in)}/restore.sh</code> on ${esc(m.device)}</td></tr>` : ""}</tbody></table>
        ${!d.executed && m.status === "found" ? `<button class="danger" data-remove="${esc(m.device)}" type="button" ${canChange ? "" : "disabled"}>Remove from ${esc(m.device)}…</button>` : ""}</div>`).join("");
      $("rmResult").innerHTML = blocks;
    }
