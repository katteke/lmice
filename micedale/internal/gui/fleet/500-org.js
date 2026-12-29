// Organization and Changes pages: lmice org and lmice changes -o json.

    // Shared change log table renderer for both the core #changes page and #org.
    function renderChangesBlock(changes, q, searching) {
      const sinceOptions = [["", "any time"], ["1d", "last day"], ["7d", "last week"], ["30d", "last 30 days"]].map(([v, l]) => `<option value="${v}"${q.since === v ? " selected" : ""}>${l}</option>`).join("");
      const changesForm = `<form id="changesSearch" class="toolbar"><input name="search" maxlength="200" placeholder="find a command, a device, a word" value="${esc(q.search)}"><select name="since" aria-label="Time window">${sinceOptions}</select><button type="submit">Find</button>${searching ? `<button type="button" data-changes-clear>All recent</button>` : ""}</form>`;
      const when = (t) => new Date(t * 1000).toLocaleString();
      const changeRows = (changes?.changes || []).map((c) => `<tr><td class="muted">${esc(when(c.at))}</td><td>${esc(c.device)}</td><td>${c.outcome === "failure" ? pill("failed") + " " : ""}${esc((c.change || c.command || c.action || "").replace(/\?$/, ""))}${c.error ? `<br><span class="muted">${esc(c.error)}</span>` : ""}</td><td class="muted">${esc(c.via || "")}${c.user ? ` · ${esc(c.user)}` : ""}</td></tr>`).join("");
      const logs = (changes?.devices || []).filter((d) => d.status === "broken").map((d) => `<p>${pill("critical")} the change log on ${esc(d.device)} was altered: ${esc(personText(d.detail))}</p>`).join("");
      return `${changesForm}${logs}` + (changes ? (changeRows ? `<div class="scroll"><table><thead><tr><th>When</th><th>Device</th><th>Change</th><th>By</th></tr></thead><tbody>${changeRows}</tbody></table></div>` : `<div class="empty">${searching ? "No change matches." : "No changes recorded yet."}</div>`) : `<p class="muted">${searching ? "searching the change log…" : "loading the change log…"}</p>`);
    }

    function renderChanges(data) {
      const q = state.changesQuery || { search: "", since: "" };
      const searching = Boolean(q.search || q.since);
      const changes = searching ? state.changesFound?.data : data;
      const list = changes?.changes || [];
      const broken = (changes?.devices || []).filter((d) => d.status === "broken").length;
      $("cards").innerHTML = `<div class="card"><strong>${list.length} ${list.length === 1 ? "record" : "records"}</strong><span>${searching ? "matching filter" : "recent changes"}</span></div>` +
        (broken ? `<div class="card"><strong>${pill("critical")} ${broken} altered</strong><span>hash chain mismatch</span></div>` : "");
      $("view").innerHTML = renderChangesBlock(changes, q, searching) +
        `<div class="panel"><p class="muted">Every change made through lmice is recorded on the device that made it, chained by hash so an edited record shows. <code>lmice changes</code></p></div>`;
    }

    function renderOrg(data) {
      if (data.status === "none") {
        $("cards").innerHTML = "";
        $("view").innerHTML = `<div class="empty">${esc(personText(data.detail))}</div>`;
        return;
      }
      const canChange = state.caps?.actions_enabled;
      const mark = { pass: "ok", fail: "failed", excepted: "exception", "n/a": "n/a", unknown: "unknown" };
      const lock = data.tailnet_lock == null ? "unknown" : data.tailnet_lock ? `${pill("ok")} on` : `${pill("warn")} off`;
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.name)} ${pill(data.status === "ok" ? "ok" : "warn")}</strong><span>${esc(data.kind)} · ${esc(personText(data.detail))}</span></div>` +
        `<div class="card"><strong>People</strong><span>${data.people.map((p) => `${esc(p.name)} (${esc(p.role)})`).join(", ")}</span></div>` +
        `<div class="card"><strong>Tailnet Lock</strong><span>${lock}${data.tailnet_lock === false ? " · <code>tailscale lock init</code> from a trusted device (recovery.md)" : ""}</span></div>`;
      const policies = data.policies.filter((p) => p !== "tailnet-lock");
      const rows = data.devices.map((d) => {
        const cells = policies.map((p) => {
          const c = d.checks.find((x) => x.policy === p);
          if (!c) return `<td class="muted">${d.status === "unreachable" ? "?" : "-"}</td>`;
          const button = c.fixable ? `<br><button data-fix="org-fix" data-id="${esc(p)}" data-device="${esc(d.name)}" data-label="Fix ${esc(p)}" data-title="${esc(d.name)}: ${esc(p)}" type="button" ${canChange ? "" : "disabled"}>Fix…</button>` : "";
          return `<td title="${esc(personText(c.detail))}${c.fix ? ` · fix: ${esc(personText(c.fix))}` : ""}">${pill(mark[c.state] || c.state)}${button}</td>`;
        }).join("");
        return `<tr><td><b>${esc(d.name)}</b><br><span class="muted">${esc(d.purpose || "")}${d.person ? ` · ${esc(d.person)}` : ""}</span></td>${cells}<td class="detail">${esc(personText(d.detail))}</td></tr>`;
      }).join("");
      const notes = data.devices.flatMap((d) => d.checks.filter((c) => c.policy !== "tailnet-lock" && (c.state === "excepted" || c.state === "fail")).map((c) => `<tr><td>${esc(d.name)}</td><td>${pill(mark[c.state])} ${esc(c.policy)}</td><td class="detail">${esc(personText(c.detail))}${c.fix ? `<br><code>${esc(personText(c.fix))}</code>` : ""}</td></tr>`)).join("");
      // A search reads the whole log (lmice changes --since --search); the
      // plain list stays in state.views.changes for the vault and changes pages.
      const q = state.changesQuery || { search: "", since: "" };
      const searching = Boolean(q.search || q.since);
      const changes = (searching ? state.changesFound : state.views.changes)?.data;
      if (!state.views.changes) api("/v1/linuxmice/changes").then((v) => { state.views.changes = v; if (state.tab === "org") render(); }).catch(() => {});
      $("view").innerHTML =
        `<div class="scroll"><table><thead><tr><th>Device</th>${policies.map((p) => `<th>${esc(p)}</th>`).join("")}<th></th></tr></thead><tbody>${rows}</tbody></table></div>` +
        (notes ? `<h3>Exceptions and failures</h3><div class="scroll"><table><tbody>${notes}</tbody></table></div>` : "") +
        (data.access && data.access.status !== "none" ? `<h3>Who can sign in</h3><p>${pill(data.access.status === "ok" ? "ok" : data.access.status === "warn" ? "warn" : "unknown")} ${esc(data.access.detail)}</p>` +
          (data.access.accounts.length ? `<div class="scroll"><table><thead><tr><th>Account</th><th>Person</th><th>Rights</th><th>Last sign-in</th></tr></thead><tbody>${data.access.accounts.map((a) => `<tr><td>${esc(a.email)}</td><td>${a.person ? esc(a.person) : pill("warn") + " unknown"}</td><td>${a.admin ? "admin" : "member"}${a.enabled ? "" : " · disabled"}</td><td class="muted">${esc(a.last_login ? new Date(a.last_login).toLocaleString() : "never")}</td></tr>`).join("")}</tbody></table></div>` : "") +
          (data.access.recent.length ? `<details><summary>Sign-in events this week (${data.access.recent.length})</summary><div class="scroll"><table><tbody>${data.access.recent.map((e) => `<tr><td class="muted">${esc(new Date(e.at).toLocaleString())}</td><td>${pill(e.outcome === "success" ? "ok" : e.outcome === "denied" ? "failed" : e.outcome)} ${esc(e.event)}</td><td>${esc(e.email || "-")}</td><td class="muted">${esc(e.source_ip || "")}</td></tr>`).join("")}</tbody></table></div></details>` : "") : "") +
        `<h3>Changes</h3>${renderChangesBlock(changes, q, searching)}` +
        `<div class="panel"><p>The organization file is <code>${esc(data.file)}</code>: people, devices, the policies every device meets and the exceptions with their reasons. Every change made through lmice is recorded on the device that made it, chained by hash so an edited record shows. <code>lmice org</code> · <code>lmice changes</code></p></div>`;
    }
