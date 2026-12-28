// Sync & move page: lmice fleet status -o json and the move jobs.

    function renderMove() {
      const devices = fleetDevices();
      const m = state.move;
      const answering = answeringFirst(devices, state.views.devices?.data?.devices);
      if (!m.a) m.a = state.caps?.device && devices.includes(state.caps.device) ? state.caps.device : answering[0] || "";
      if (!m.b || m.b === m.a) m.b = answering.find((d) => d !== m.a) || "";
      const option = (d, selected) => `<option ${d === selected ? "selected" : ""}>${esc(d)}</option>`;
      const canExecute = state.caps?.actions_enabled;
      let html = `<div class="panel"><div class="toolbar">
          <label>Device <select id="moveA">${devices.map((d) => option(d, m.a)).join("")}</select></label>
          <label>and <select id="moveB">${devices.map((d) => option(d, m.b)).join("")}</select></label>
          <button data-plan="plan-sync" class="primary" type="button" ${m.running ? "disabled" : ""}>Plan sync (both ways)</button>
          <button data-plan="plan-switch" type="button" ${m.running ? "disabled" : ""}>Move my work ${esc(m.a)} → ${esc(m.b)} (switch)</button>
          <button data-plan="plan-retire" type="button" ${m.running ? "disabled" : ""}>Can I switch off ${esc(m.a)}? (retire)</button>
          <button data-plan="plan-carry" type="button" ${m.running ? "disabled" : ""}>Plan carry ${esc(m.a)} → ${esc(m.b)}</button>
        </div>
        <p class="muted">Plans change nothing. ${canExecute ? "After a plan, a Run button appears; it asks before running." : "Running changes from this page is turned off on this node (MICEDALE_ACTIONS); copy the command into a terminal instead."}</p>
        <p>${jobButton(`Sync the shared folders of ${state.caps?.device || "this device"} with its pair…`, "sync", "lmice sync -y", "Folders both devices have under ~/Documents, both ways: the newest copy wins, older copies are archived, nothing is deleted. The device paired with this one in sync.toml.", { planfirst: "sync-plan" })} <span class="muted">(lmice sync: this device and the one it is paired with)</span></p></div>`;
      if (m.running) html += `<div class="empty">running <code>${esc(m.running)}</code>… (a sync plan takes a few minutes)</div>`;
      else if (m.result) html += renderJobResult(m.result, canExecute);
      $("view").innerHTML = html;
    }

    function renderJobResult(job, canExecute) {
      const view = job.view || {};
      let html = `<div class="meta">${meta(view)}</div>`;
      if (!view.data) return html + `<div class="empty">${esc(view.error || view.output || view.hint || job.state)}</div>`;
      const d = view.data;
      if (d.schema_version === "linuxmice.workspace.switch.v1") {
        const inner = renderJobResult({ view: Object.assign({}, view, { data: d.sync }) }, false).replace(/^<div class="meta">.*?<\/div>/, "");
        html += `<p>Switch ${esc(d.from)} → ${esc(d.to)}${d.executed ? " (done)" : " (plan)"}</p>` + inner;
        const items = (title, list) => list.length ? `<h3>${esc(title)}</h3><div class="scroll"><table><tbody>${list.map((i) => `<tr><td class="mono name" title="${esc(i.location)}">${esc(i.location)}</td><td class="detail">${esc(personText(i.detail))}</td></tr>`).join("")}</tbody></table></div>` : "";
        html += items(`Work that continues on ${d.to}`, d.moved) + items(`Uncommitted work on ${d.from}`, d.stays);
        html += `<h3>Continue on ${esc(d.to)}</h3><pre class="mono panel">${d.continue_with.map(esc).join("\n")}</pre>`;
        if (!d.executed && canExecute) html += `<button class="danger" data-execute="execute-switch" type="button">Run this switch…</button>`;
        return html;
      }
      if (d.schema_version === "linuxmice.workspace.sync.v1") {
        const steps = d.directions.reduce((n, dir) => n + dir.steps.length, 0);
        html += `<p>${d.executed ? (d.in_sync ? pill("same") + " in sync" : pill("attention") + " not fully in sync") : `${steps} step(s) planned`} · folders: <span class="mono">${esc(d.roots.join(", "))}</span></p>`;
        html += d.directions.map((dir) => `<h3>${esc(dir.from)} → ${esc(dir.to)}: ${dir.steps.length} step(s)${dir.provisional ? " (re-planned after the first direction runs)" : ""}</h3>` + stepsTable(dir.steps)).join("");
        html += attention(d.needs_attention.map((a) => ({ kind: a.kind, where: `${a.location} (${a.device})`, detail: a.detail })));
        html += d.notes.map((n) => `<p class="muted">${esc(n)}</p>`).join("");
        if (!d.executed && steps && canExecute) html += `<button class="danger" data-execute="execute-sync" type="button">Run this sync…</button>`;
      } else if (d.schema_version === "linuxmice.workspace.carry.v1") {
        html += `<p>${d.executed ? (d.ready_after ? pill("ready") + " ready afterwards" : pill("not-ready") + ` ${d.blockers_after} blocker(s) left`) : `${d.steps.length} step(s) planned`} · ${d.blockers_before} blocker(s) before</p>`;
        html += stepsTable(d.steps);
        if (d.needs_attention.length) html += `<h3>Needs a person</h3><pre class="mono panel">${d.needs_attention.map(esc).join("\n")}</pre>`;
        if (!d.executed && d.steps.length && canExecute) html += `<button class="danger" data-execute="execute-carry" type="button">Run this carry…</button>`;
      } else if (Array.isArray(d.findings)) {
        html += `<p>${d.ready ? pill("ready") + ` nothing exists only on ${esc(d.device)}; it can be switched off` : pill("not-ready") + ` ${d.counts.blockers} blocker(s): these exist only on ${esc(d.device)}`}</p>`;
        html += d.findings.length ? `<div class="scroll"><table><thead><tr><th>Severity</th><th>What</th><th>Where</th><th>Detail</th></tr></thead><tbody>${d.findings.map((f) => `<tr><td>${pill(f.severity)}</td><td>${esc(f.code)}</td><td class="mono name" title="${esc(f.location)}">${esc(f.location)}</td><td class="detail">${esc(personText(f.detail))}${f.suggestion ? `<br><em>${esc(f.suggestion)}</em>` : ""}</td></tr>`).join("")}</tbody></table></div>` : "";
      } else if (d.schema_version === "linuxmice.tools.roll.v1") {
        // Every device of the fleet has a line; one the roll was meant to
        // update that does not run the new version is said on top.
        const missed = d.missed || [];
        html += `<p>${missed.length ? pill("attention") + ` not on the new ${esc(d.tool)}: ${esc(missed.join(", "))}` : pill(d.status) + ` ${esc(d.published)}`}</p>`;
        html += `<div class="scroll"><table><thead><tr><th>Device</th><th>State</th><th>Detail</th></tr></thead><tbody>${(d.devices || []).map((r) => `<tr><td class="mono name">${esc(r.device)}</td><td>${pill(r.state)}</td><td class="detail">${esc(personText(r.detail))}</td></tr>`).join("")}</tbody></table></div>`;
      } else {
        html += `<pre class="mono panel">${esc(JSON.stringify(d, null, 2))}</pre>`;
      }
      return html;
    }
    function stepsTable(steps) {
      if (!steps.length) return `<p class="muted">nothing to do</p>`;
      return `<div class="scroll"><table><thead><tr><th>Status</th><th>Step</th><th>Where</th><th>Detail</th></tr></thead><tbody>${steps.map((s) => `<tr><td>${pill(s.status)}</td><td>${esc(s.action)}</td><td class="mono name" title="${esc(s.location)}">${esc(s.location)}</td><td class="detail">${esc(personText(s.detail))}${s.output && s.status === "failed" ? `<pre class="mono">${esc(s.output)}</pre>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
    }
    function attention(items) {
      if (!items.length) return "";
      return `<h3>Needs a person (left alone)</h3><div class="scroll"><table><tbody>${items.map((a) => `<tr><td>${pill(a.kind)}</td><td class="mono name" title="${esc(a.where)}">${esc(a.where)}</td><td class="detail">${esc(personText(a.detail))}</td></tr>`).join("")}</tbody></table></div>`;
    }
    async function runMoveJob(kind) {
      const m = state.move;
      if (m.a === m.b) { m.result = { view: { error: "pick two different devices" } }; renderMove(); return; }
      m.running = kind.startsWith("plan-") ? kind.replace("plan-", "planning ") : kind;
      m.kind = kind;
      renderMove();
      try {
        m.result = await startJob({ kind, a: m.a, b: m.b });
      } catch (error) {
        m.result = { view: { error: error.message } };
      }
      m.running = false;
      if (state.tab === "move") renderMove();
    }
