// Upkeep and Projects pages: lmice upkeep and lmice projects -o json.

    function renderUpkeep(data) {
      const canChange = state.caps?.actions_enabled;
      const size = (kib) => bytes(kib * 1024);
      $("view").innerHTML = `<div class="panel"><p>Routine care for every device: updates outdated tools whose checkout is clean, and removes build output (target/, node_modules, ...) and tool caches (npm, pnpm, Go) unused for 14 days, plus superseded Codex versions (the current and previous one stay). Apps with a trusted builder are rebuilt when upstream has a newer stable release; a failed health check keeps the previous release. Python virtualenvs and dirty checkouts are left alone; health is only reported.</p>${data.devices.some((d) => d.updates.length || d.reclaimable_folders || (d.app_updates || []).length) ? `<button class="danger" data-upkeep="run" type="button" ${canChange ? "" : "disabled"}>Run upkeep…</button>` : `<p>${pill("same")} nothing to do</p>`}</div>` +
        `<div class="scroll"><table><thead><tr><th>Device</th><th>Health</th><th>Updates</th><th>Old build output</th><th>Left alone</th></tr></thead><tbody>${offLast(data.devices, (d) => !d.reachable).map((d) => {
          if (!d.reachable) return `<tr class="dev-off"><td>${esc(d.device)}</td><td>${pill(d.health.status || "offline")}</td><td colspan="3" class="detail">${esc(d.health.detail)}</td></tr>`;
          const done = data.executed;
          const apps = done
            ? (d.app_results || []).map((a) => `${a.success ? "updated" : "FAILED"} ${esc(a.id)}${a.success ? "" : ` <span class="muted">${esc(personText(a.detail))}</span>`}`)
            : (d.app_updates || []).map((a) => `${esc(a.id)} ${esc(a.installed)} → ${esc(a.latest)}`);
          const updates = (done ? d.update_results.map((u) => `${u.success ? "updated" : "FAILED"} ${esc(u.tool)}`) : d.updates.map(esc)).concat(apps).join("<br>");
          const cleaned = done ? (d.clean_result ? `freed ${size(d.clean_result.freed_kib)}` : "—") : (d.reclaimable_folders ? `${d.reclaimable_folders} folder(s), ${size(d.reclaimable_kib)}` : "—");
          return `<tr><td>${esc(d.device)}</td><td>${pill(d.health.status)}<br><span class="muted">${esc(d.health.detail)}</span></td><td>${updates || "—"}</td><td>${cleaned}</td><td class="detail">${esc(d.held.join("; "))}</td></tr>`;
        }).join("")}</tbody></table></div>`;
    }

    function renderProjects(data) {
      const canChange = state.caps?.actions_enabled;
      const q = filterText();
      const order = { core: 0, alive: 1, parked: 2, retired: 3 };
      const rows = data.projects
        .filter((p) => !q || `${p.id} ${p.name} ${p.summary} ${p.status}`.toLowerCase().includes(q))
        .sort((a, b) => order[a.status] - order[b.status]);
      const offline = data.devices.filter((d) => d.status !== "ok");
      $("view").innerHTML = `<div class="panel"><p>Every project in the lmice family and where it is installed. <b>core</b>: lmice depends on it · <b>alive</b>: in use, optional · <b>parked</b>: kept for later, not deployed · <b>retired</b>: replaced. Each stays a standalone repository that works without lmice.</p>${data.leftovers ? `<button class="danger" data-projects="tidy" type="button" ${canChange ? "" : "disabled"}>Tidy ${data.leftovers} retired leftover(s)…</button>` : `<p>${pill("ok")} no retired project is installed anywhere</p>`}${offline.length ? `<p class="muted">not checked: ${offline.map((d) => `${esc(d.device)} (${esc(d.status)})`).join(", ")}</p>` : ""}</div>` +
        `<div class="scroll"><table><thead><tr><th>Project</th><th>Status</th><th>On devices</th><th>What it is</th><th>Attention</th></tr></thead><tbody>${rows.map((p) => {
          const replaced = p.replaced_by ? `<br><span class="muted">replaced by ${esc(p.replaced_by)}</span>` : "";
          const note = p.note ? `<br><span class="muted">${esc(p.note)}</span>` : "";
          const uses = p.linuxmice ? `<br><span class="muted">lmice: ${esc(p.linuxmice)}</span>` : "";
          return `<tr><td><strong>${esc(p.name)}</strong><br><span class="muted">${esc(p.repo)}</span></td><td>${pill(p.status)}</td><td>${p.found.map((f) => esc(f.device)).join(", ") || "—"}</td><td>${esc(personText(p.summary))}${replaced}${uses}${note}</td><td class="detail">${p.attention.map(esc).join("<br>")}</td></tr>`;
        }).join("")}</tbody></table></div>`;
    }
