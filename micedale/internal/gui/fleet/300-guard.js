// Guard page: lmice guard -d D -o json.

    // While an integration holds each repository's rules (ADR 0113), guard.toml
    // is read by nothing: the page shows that integration's rules and scan.
    function renderGuardHeld(data, rules) {
      const canChange = state.caps?.actions_enabled;
      const dis = canChange ? "" : "disabled";
      const repos = rules.repositories || [];
      const refused = repos.filter((r) => (r.remotes || []).some((m) => !m.allowed));
      const unchecked = repos.filter((r) => !r.checked);
      const hookState = !data.hook_installed ? "warn" : data.hook_current ? "ok" : "warn";
      const hookText = !data.hook_installed ? "pushes are not read yet: install the hook" : data.hook_current ? `every push is checked by ${esc(rules.held_by)}` : "the hook is an older one: update it";
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.device)} ${pill(hookState)}</strong><span>${hookText}</span></div>` +
        `<div class="card"><strong>${repos.length} repositor${repos.length === 1 ? "y" : "ies"} with a rule</strong><span>${refused.length ? `${refused.length} with a remote their rule does not allow` : unchecked.length ? `${unchecked.length} where git skips the check` : `of ${rules.checkouts} checkout(s) read here`}</span></div>` +
        `<div class="card"><strong>${rules.reminders_on ? "Reminders on" : "Reminders off"}</strong><span>${rules.reminders_on ? "work left lying around shows in Attention" : "no [hygiene] table in the rules file"}</span></div>`;
      const remote = (m) => `<div>${pill(m.allowed ? "ok" : "critical")} <span class="mono">${esc(m.name)}</span> → ${esc(m.url || "no URL")}</div>`;
      const rows = repos.map((r) => `<tr><td class="mono">${esc(r.path)}</td><td>${esc(r.rule || "-")}${(r.conflicts || []).length ? ` <span class="muted">(rules ${esc(r.conflicts.join(", "))} all match: refused until one is left)</span>` : ""}</td><td>${esc(r.push || "anywhere")}</td><td>${(r.remotes || []).map(remote).join("") || `<span class="muted">no remotes</span>`}${r.checked ? "" : ` <span class="muted">(git runs hooks from ${esc(r.hooks_path || "elsewhere")}: the check is skipped)</span>`}</td></tr>`).join("");
      $("view").innerHTML = `<div class="panel"><p>Each repository's rules are ${esc(rules.held_by)}'s, in <code>${esc(rules.file)}</code>${rules.file_found ? "" : " (not on this device)"}: found by the repository's first commit wherever a checkout is, so they travel with it. A global git <code>pre-push</code> hook on ${esc(data.device)} runs <code>lmice guard push</code>, which asks ${esc(rules.held_by)} and records a refusal in Changes. Every push is read for consumer mail addresses${rules.personal_words ? ` and ${rules.personal_words} personal word(s)` : ""}${rules.message_words ? `, and each commit message for ${rules.message_words} word(s)` : ""}${rules.allowed_addresses ? `; ${rules.allowed_addresses} address(es) allowed` : ""}.${(rules.allowed_identities || []).length ? ` Only these identities may author and commit a push (a repository's rule may hold its own): ${rules.allowed_identities.map(esc).join(", ")}.` : ""} guard.toml is not read; a rule changes in the rules file.</p>
        <div class="toolbar">${data.hook_installed && data.hook_current ? "" : `<button data-guard="install" type="button" ${dis}>${data.hook_installed ? "Update the hook…" : "Install the hook…"}</button>`}<button data-guard="scan" type="button">Scan what already left</button><button data-guard="actions" type="button" title="Every workflow on this device with each action at a full commit or in GitHub's actions.lock">Check workflow actions</button></div>
        <div id="guardResult"></div></div>
        <h3>Repositories with a rule</h3>${repos.length ? `<div class="scroll"><table><thead><tr><th>Repository</th><th>Rule</th><th>May push to</th><th>Remotes</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">No checkout on ${esc(data.device)} has a rule. Every push is still read for personal data.</div>`}
        ${(rules.unreadable || []).length ? `<div class="panel"><h3>Could not be read</h3>${rules.unreadable.map((u) => `<div class="mono">${esc(u)}</div>`).join("")}</div>` : ""}
        <p><code>lmice guard</code> · <code>lmice guard check</code> · <code>lmice guard scan</code>; <code>--device D</code> for another device</p>`;
    }
    function renderGuard(data) {
      if (data.rules) return renderGuardHeld(data, data.rules);
      const canChange = state.caps?.actions_enabled;
      const dis = canChange ? "" : "disabled";
      const folders = data.folders || [], personal = data.personal || [], allowed = data.allowed || [];
      const bad = folders.flatMap((f) => (f.repositories || []).filter((r) => !r.allowed));
      const unhooked = folders.flatMap((f) => (f.repositories || []).filter((r) => r.hooks_path));
      const hookState = !data.hook_installed ? "warn" : data.hook_current ? "ok" : "warn";
      const hookText = !data.hook_installed ? "pushes are not read yet: install the hook" : data.hook_current ? "every push is read before it leaves" : "the hook is an older one: update it";
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.device)} ${pill(hookState)}</strong><span>${hookText}</span></div>` +
        `<div class="card"><strong>${folders.length} guarded folder${folders.length === 1 ? "" : "s"}</strong><span>${bad.length ? `${bad.length} repository(s) point where they may not` : unhooked.length ? `${unhooked.length} repository(s) skip the hook` : "every repository points where it may"}</span></div>` +
        `<div class="card"><strong>${personal.length} personal word${personal.length === 1 ? "" : "s"}</strong><span>never in a pushed commit, besides consumer mail addresses</span></div>`;
      const where = (f) => [f.tag === "selfhosted" ? "fleet hosts only" : f.tag === "nowhere" ? "nowhere" : "", ...(f.remotes || [])].filter(Boolean).join(", ") || "nowhere";
      const repo = (r) => `<div>${pill(r.allowed ? "ok" : "critical")} <span class="mono">${esc(r.path.replace(/^.*\//, ""))}</span> → ${esc(r.push_url || "no origin")}${r.hooks_path ? ` <span class="muted">(own core.hooksPath ${esc(r.hooks_path)}: git skips the guard here)</span>` : ""}</div>`;
      const rows = folders.map((f) => `<tr><td class="mono">${esc(f.path)}${f.exists ? "" : ` <span class="muted">(not on this device)</span>`}</td><td>${f.tag ? pill(f.tag === "selfhosted" ? "ok" : "warn") + " " + esc(f.tag) : "<span class=\"muted\">rules</span>"}</td><td>${esc(where(f))}</td><td>${esc((f.protected || []).join(", ") || "-")}</td><td>${(f.repositories || []).map(repo).join("") || "<span class=\"muted\">no repositories</span>"}</td></tr>`).join("");
      const chips = (list) => list.length ? list.map((w) => `<span class="mono">${esc(w)}</span>`).join(" · ") : `<span class="muted">none</span>`;
      $("view").innerHTML = `<div class="panel"><p>A global git <code>pre-push</code> hook runs <code>lmice guard push</code> for every push on ${esc(data.device)}, whichever tool pushes. It reads what would leave (added lines, message, author) for consumer mail addresses that are not your own git identity and for your personal words; a hit refuses the push and names commit, file and line. Each repository's rules (where it may go, protected branches, personal words, allowed addresses) are the rules integration's: install it on ${esc(data.device)} (Integrations names it) and declare them in its rules file; lmice has no command that writes them. Until then this device's older settings below are still read, as they are.</p>
        <div class="toolbar">${data.hook_installed && data.hook_current ? "" : `<button data-guard="install" type="button" ${dis}>${data.hook_installed ? "Update the hook…" : "Install the hook…"}</button>`}<button data-guard="scan" type="button">Scan what already left</button><button data-guard="actions" type="button" title="Every workflow on this device with each action at a full commit or in GitHub's actions.lock">Check workflow actions</button></div>
        <div id="guardResult"></div></div>
        <h3>Guarded folders</h3>${folders.length ? `<div class="scroll"><table><thead><tr><th>Folder</th><th>Tag</th><th>May push to</th><th>Pull request only</th><th>Repositories</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">No guarded folders yet. Every push is still read for personal data.</div>`}
        <div class="panel"><h3>Personal words</h3><p>${chips(personal)}</p><h3>Allowed addresses</h3><p>${chips(allowed)}</p>
        <p><code>lmice guard</code> · <code>lmice guard check</code> · <code>lmice guard scan</code>; <code>--device D</code> for another device; the rules: the rules integration's own <code>rules</code> command</p></div>`;
    }
    function showGuardResult(job) {
      const d = job.view?.data, box = $("guardResult");
      if (!box) return;
      if (!d) { box.innerHTML = `<p class="muted">failed: ${esc(job.view?.error || job.state)}</p>`; return; }
      if (d.schema_version === "linuxmice.guard.v1" && "commits" in d) {
        const lines = [...(d.unhooked || []).map((r) => `${pill("warn")} <span class="mono">${esc(r.path)}</span> has its own core.hooksPath (${esc(r.hooks_path || "")}), so git skips the guard there`),
          ...(d.wrong_remotes || []).map((r) => `${pill("critical")} <span class="mono">${esc(r.path)}</span> pushes to ${esc(r.push_url || "?")}, which its ${d.held_by ? "rule" : "folder"} does not allow`),
          ...(d.findings || []).map((f) => `${pill("critical")} <span class="mono">${esc(f.repository)}</span> ${esc(f.commit)} ${esc(f.place)}: ${esc(f.found)}`),
          ...(d.reminders || []).map((r) => `${pill("warn")} <span class="mono">${esc(r.repository)}</span>: ${esc((r.reminders || []).map((m) => m.text).join("; "))}`)];
        box.innerHTML = `<p>Pushed since ${esc(d.since)} on ${esc(d.device)}: ${d.commits} commit${d.commits === 1 ? "" : "s"} in ${d.repositories} repositor${d.repositories === 1 ? "y" : "ies"}. ${lines.length ? "" : pill("ok") + " nothing personal left."}</p>${lines.map((l) => `<div>${l}</div>`).join("")}`;
      }
      // lmice guard actions: every workflow's actions at a full commit or in
      // GitHub's actions.lock (the hook refuses a push that adds or changes
      // one that is not).
      if (d.schema_version === "linuxmice.guard.actions.v1") {
        const rows = (d.devices || []).flatMap((dev) => [`<div>${pill(dev.state === "unlocked" ? "warn" : dev.state === "unread" ? "unknown" : "ok")} <strong>${esc(dev.device)}</strong>: ${esc(dev.detail)}</div>`,
          ...(dev.repositories || []).filter((r) => (r.unlocked || []).length).map((r) => `<div class="mono">${esc(r.path)}: ${(r.unlocked || []).map((u) => `${esc(u.file)}:${u.line} uses ${esc(u.uses)} (${esc(u.why)})`).join("; ")}</div>`)]);
        const fix = (d.findings || [])[0]?.fix;
        box.innerHTML = `<p>GitHub Actions locked to a commit (a full commit in the workflow, or GitHub's <code>actions.lock</code>).</p>${rows.join("")}${fix ? `<p class="muted">Fix: ${esc(fix)}</p>` : ""}`;
      }
    }
