// Schedules, iOS apps, Skills and Inventory pages: lmice schedules, ios, skills, inventory -d D -o json; jobButton and planText for every page.

    function jobButton(label, job, command, note, fields = {}, cls = "") {
      const canChange = state.caps?.actions_enabled;
      // Changes off here: the change's command to run in a terminal, not a
      // greyed button.
      if (!canChange && command) return attCommandLine(command);
      const attrs = Object.entries(fields).map(([k, v]) => ` data-${k}="${esc(v)}"`).join("");
      return `<button class="${cls}" data-job="${esc(job)}" data-command="${esc(command)}" data-note="${esc(note)}"${attrs} type="button" ${canChange ? "" : "disabled"}>${esc(label)}</button>`;
    }

    // What a plan or a change answered, in one paragraph: its error, the
    // items it planned or did (lmice clean's planned and removed), its
    // detail, or its own words.
    function planText(view) {
      const d = view?.data;
      if (d?.error) return d.error.message || String(d.error);
      if (d) {
        const items = d.planned || d.removed || d.items || d.steps;
        const parts = [];
        if (d.detail) parts.push(d.detail);
        const checkouts = (d.executed ? d.removed_checkouts : d.checkouts) || [];
        // lmice clean's merged branches (git branch -d) and the ones not
        // merged for 14+ days, listed and never removed.
        const branches = (d.executed ? d.removed_branches : d.branches) || [];
        const leftover = d.leftover_branches || [];
        // lmice clean's worktree records whose folder is gone (git worktree
        // prune), pruned before the branches.
        const stale = (d.executed ? d.pruned_worktrees : d.stale_worktrees) || [];
        if (Array.isArray(items)) parts.push(items.length ? `${items.length} item(s): ${items.slice(0, 12).map((i) => i.path || i.name || i.title || JSON.stringify(i)).join(", ")}${items.length > 12 ? ", …" : ""}` : checkouts.length || branches.length || stale.length ? "no folders" : "nothing to do");
        // lmice clean's agent worktree checkouts (git worktree remove).
        if (checkouts.length) parts.push(`${checkouts.length} agent worktree checkout(s): ${checkouts.slice(0, 6).map((c) => c.path || c).join(", ")}${checkouts.length > 6 ? ", …" : ""}`);
        if (stale.length) parts.push(`${stale.length} stale worktree record(s) whose folder is gone, git worktree prune: ${stale.slice(0, 6).map((s) => `${s.repo.split("/").pop()} ${s.branch || s.path}`).join(", ")}${stale.length > 6 ? ", …" : ""}`);
        if (branches.length) parts.push(`${branches.length} merged branch(es), git branch -d: ${branches.slice(0, 6).map((b) => `${b.repo.split("/").pop()} ${b.name}`).join(", ")}${branches.length > 6 ? ", …" : ""}`);
        if (leftover.length) parts.push(`${leftover.length} branch(es) not merged for 14+ days, kept: ${leftover.slice(0, 6).map((b) => `${b.repo.split("/").pop()} ${b.name} (${b.age_days} days, ${b.ahead} ahead)`).join(", ")}${leftover.length > 6 ? ", …" : ""}`);
        if (d.freed_kib) parts.push(`${Math.round(d.freed_kib / 1024)} MB freed`);
        if (parts.length) return parts.join(" · ");
        return JSON.stringify(d).slice(0, 600);
      }
      return view?.output || view?.error || "no answer";
    }

    function showSchedules(d) {
      const rows = d.schedules.map((s) => `<tr><td><b>${esc(s.name)}</b></td><td>${pill(s.on ? "on" : "off")}</td><td class="detail">${esc(s.about)}</td><td class="detail">${esc(s.next || "-")}</td><td class="detail">${s.last ? esc(s.last) : "never"} ${s.last_result ? pill(s.last_result === "success" ? "ok" : "failed") : ""}</td><td>${scheduleSwitch(s, d)}</td></tr>`).join("");
      // The Linux lmice's timers only: a Windows PC's tasks are set up by their own commands.
      const known = schedulesWindows(d) ? [] : ["attention", "backups", "github", "tests", "fleet", "https", "tools", "clean"].filter((n) => !d.schedules.some((s) => s.name === n));
      $("opsResult").innerHTML = `<div class="scroll"><table><thead><tr><th>Job</th><th>State</th><th>What it does</th><th>Next run</th><th>Last run</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` +
        (known.length ? `<div class="panel"><p>Not set up on ${esc(d.device)}: ${known.map((n) => jobButton(`Set up ${n}…`, "schedule-on", `lmice schedules on ${n} --device ${d.device}`, "Creates and starts this job's timer on that machine.", { id: n, device: d.device })).join(" ")}</p></div>` : "") +
        `<div class="panel"><p><code>lmice schedules --device ${esc(d.device)}</code> · <code>lmice schedules on|off NAME</code></p></div>`;
    }

    // lmice ios -d MAC: what a build and an install need on that Mac, the
    // iPhones paired with it, the apps it has received, and their buttons.
    function showIOS(d) {
      if (d.error) {
        $("opsMessage").textContent = "pick the Mac with Xcode in the list";
        $("opsResult").innerHTML = `<div class="empty">${esc(d.error.message)}</div>`;
        return;
      }
      state.iosDevice = d.device;
      const yes = (v, ok, no) => `${pill(v ? "ok" : "warn")} ${esc(v ? ok : no)}`;
      $("opsMessage").textContent = d.blockers.length ? `${d.blockers.length} thing(s) in the way` : "ready to build and install";
      const teams = d.teams.map((t) => `<b>${esc(t.id)}</b> ${esc(t.free ? "a free personal team: a build lasts 7 days on the iPhone, 3 apps per device, no TestFlight" : "an Apple Developer Program team (TestFlight)")}`).join("<br>") || "none: sign in to Xcode on the Mac (Settings, Accounts)";
      const phones = d.phones.map((p) => `<tr><td><b>${esc(p.name)}</b></td><td class="detail">${esc(p.model)} · iOS ${esc(p.os || "?")}</td><td>${p.reachable ? `${pill("ok")} reachable (${esc(p.transport)})` : `${pill("off")} not reachable now`}</td><td>${esc(p.developer_mode || "unknown")}</td></tr>`).join("");
      const apps = d.apps.map((a) => {
        const b = a.last_build || {};
        const built = b.result ? `${pill(b.result === "ok" ? "ok" : "failed")} ${esc(b.built || "")}${b.result === "ok" && b.expires ? ` · runs until ${esc(b.expires)}` : ""}` : "not built yet";
        return `<tr><td><b>${esc(a.name)}</b></td><td class="detail">${esc(a.commit || "-")} · ${esc(a.pushed || "")}</td><td class="detail">${built}</td><td>${jobButton("Build…", "ios-build", `lmice ios build ${a.name} -d ${d.device} -y`, "Checks out the code pushed last, builds it with Xcode in the Mac's signed-in session and signs it with its team.", { id: a.name, device: d.device })} ${jobButton("Build and install…", "ios-build-install", `lmice ios build ${a.name} -d ${d.device} --install -y`, "The same, then puts it on the paired iPhone (on the Mac's cable or network).", { id: a.name, device: d.device })} ${jobButton("Install link to my iPhone…", "ios-build-link", `lmice ios build ${a.name} -d ${d.device} --link -y`, "For an iPhone away from the Mac: builds it and shows a link to open on the phone to install it over Tailscale (nothing is pushed to the phone). Tailnet only; the link closes after 20 minutes or a minute after the download, and the copy it served is removed.", { id: a.name, device: d.device })} ${b.result === "ok" ? jobButton("Install…", "ios-install", `lmice ios install ${a.name} -d ${d.device} -y`, "Puts the last good build on the paired iPhone.", { id: a.name, device: d.device }) : ""}</td></tr>`;
      }).join("");
      const [linkApp, linkUntil] = (d.install_link_open || "").split("|");
      const linkOpen = d.install_link_open ? `<div class="panel">${pill("info")} An install link for <b>${esc(linkApp)}</b> is open until ${esc(linkUntil ? new Date(linkUntil).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "?")} (tailnet only; it closes a minute after the download).</div>` : "";
      $("opsResult").innerHTML = d.blockers.map((b) => `<div class="panel">${pill("warn")} ${esc(b)}</div>`).join("") + linkOpen +
        `<div class="panel"><p>Xcode ${esc(d.xcode || "not installed")} on macOS ${esc(d.macos)} · ${yes(d.xcode_components_installed, "its components installed", "its components not installed")} · ${yes(d.signed_in_session, "someone signed in at the Mac (builds sign there)", "nobody signed in at the Mac")} · ${d.signing_identities} signing identit${d.signing_identities === 1 ? "y" : "ies"}${d.job_running ? " · a build or install is running" : ""}</p><p>${teams}</p></div>` +
        `<h3>iPhones</h3>${phones ? `<div class="scroll"><table><thead><tr><th>iPhone</th><th>Model</th><th>Now</th><th>Developer Mode</th></tr></thead><tbody>${phones}</tbody></table></div>` : `<div class="empty">None paired: once, the iPhone on the Mac's cable, unlocked, Trust This Computer.</div>`}` +
        `<h3>Apps</h3>${apps ? `<div class="scroll"><table><thead><tr><th>App</th><th>Pushed</th><th>Last build</th><th></th></tr></thead><tbody>${apps}</tbody></table></div>` : `<div class="empty">No app received yet: push one (lmice ios push NAME --from DIR -d ${esc(d.device)} -y, or on a PC the git line its lmice guide prints).</div>`}` +
        `<div class="panel"><p><code>lmice ios -d ${esc(d.device)}</code> · <code>lmice ios push NAME --from DIR -d ${esc(d.device)} -y</code> · <code>lmice ios build NAME -d ${esc(d.device)} --install -y</code> · <code>lmice ios build NAME -d ${esc(d.device)} --link -y</code></p></div>`;
    }

    function showSkills(d) {
      // `lmice skills --device D` answers with the fleet's shape: one device in it.
      if (Array.isArray(d.devices)) d = d.devices[0] || {};
      if (d.status && d.status !== "ok") { $("cards").innerHTML = ""; $("opsResult").innerHTML = `<div class="empty">${esc(d.device)}: ${esc(d.status)} - ${esc(personText(d.detail))}</div>`; return; }
      const agents = (d.agents || []).map((a) => a.agent);
      const agentName = Object.fromEntries((d.agents || []).map((a) => [a.agent, a.name || a.agent]));
      const stateCell = (s) => s === "linked" ? `${pill("ok")} linked` : s.startsWith("via ") && !s.includes(",") ? `${pill("ok")} ${esc(s)}` : s === "missing" ? `${pill("missing")} missing` : s === "off" ? `${pill("off")} off` : `${pill("warn")} ${esc(s)}`;
      // On and off act on this node's agents, so the buttons show for it only.
      const here = d.device === state.caps?.device;
      const toggle = (s, a) => {
        if (!here) return "";
        const st = s.agents[a] || "missing";
        if (st === "off") return jobButton("Switch on…", "skills-on", `lmice skills on ${s.name} --agent ${a}`, "Links the skill into this agent's skill folder again.", { id: s.name, a });
        if (st.startsWith("linked") || st.startsWith("via ")) return jobButton("Switch off…", "skills-off", `lmice skills off ${s.name} --agent ${a}`, "Removes the link for this agent and keeps it out of later installs. The skill and its collection stay; switching on brings it back.", { id: s.name, a });
        return "";
      };
      const used = (s, a) => `<br><span class="muted">used in ${s.used?.[a] ?? 0} session(s), last ${d.usage_days || 30} days</span>`;
      const rows = (d.skills || []).map((s) => `<tr><td><b>${esc(s.name)}</b><br><span class="muted mono">${esc(s.collection)}</span>${(s.problems || []).map((p) => `<br>${pill("warn")} ${esc(p)}`).join("")}</td>${agents.map((a) => `<td>${stateCell(s.agents[a] || "missing")}${used(s, a)}<br>${toggle(s, a)}</td>`).join("")}<td class="detail">${esc(s.description)}</td></tr>`).join("");
      const others = (d.others || []).map((o) => `<li><b>${esc(o.agent)}</b> ${esc(o.name)} <span class="muted">${esc(o.kind)}, used in ${o.used ?? 0} session(s)</span></li>`).join("");
      const collections = (d.collections || []).map((c) => `<li><code>${esc(c.path)}</code> ${c.state === "ok" ? `<span class="muted mono">${esc(c.commit)}</span>` : `${pill(c.state === "missing" ? "missing" : "warn")} ${esc(c.state)}`}</li>`).join("");
      $("cards").innerHTML = `<div class="card"><strong>${esc(d.device)}</strong><span>${esc(personText(d.detail))}</span></div>`;
      $("opsResult").innerHTML = `<div class="panel"><h3>Collections</h3><ul>${collections || `<li class="muted">none registered: <code>lmice skills add ~/PATH</code> (or a git URL)</li>`}</ul></div>` +
        (rows ? `<div class="scroll"><table><thead><tr><th>Skill</th>${agents.map((a) => `<th>${esc(agentName[a])}</th>`).join("")}<th>What it does</th></tr></thead><tbody>${rows}</tbody></table></div>` : "") +
        `<div class="panel"><div class="toolbar">${jobButton("Link every skill…", "skills-install", `lmice skills install --all --device ${d.device}`, "Links each collection skill into the agents' skill folders on that machine. Folders already there are left alone.", { id: "all", device: d.device })}</div>${others ? `<h3>From elsewhere</h3><ul>${others}</ul>` : ""}<p>A skill is a folder with a SKILL.md; a collection is a folder of them, usually a git checkout, the same path on every machine. Links mean one pull updates every agent. "Used" counts the sessions of the last ${d.usage_days || 30} days in each agent's history on this machine (where it keeps one) that loaded the skill; a skill that is never used may be fine, or may need a clearer description. "Via" means the agent reads another agent's folder (OpenCode reads Claude Code's), so it needs no link of its own. Switching off is per agent and keeps the skill. An integration does the work on each machine (<code>lmice skills --help</code> names it, and where an agent is added). <code>lmice skills --device ${esc(d.device)}</code> · <code>lmice skills off NAME --agent claude</code> · <code>lmice skills install --all --device ${esc(d.device)}</code></p></div>`;
    }

    function showInventory(d) {
      const items = d.items || {};
      const list = (values) => { const names = Array.isArray(values) ? values : Object.entries(values).map(([k, v]) => v && typeof v === "string" ? `${k} ${v}` : k); return names.length ? names.map(esc).join(", ") : `<span class="muted">none</span>`; };
      $("cards").innerHTML = `<div class="card"><strong>${esc(d.device)}</strong><span>${esc(personText(d.detail))}${d.packages_total ? ` · ${d.packages_total} packages in all` : ""}</span></div>`;
      $("opsResult").innerHTML = Object.entries(items).map(([category, values]) => `<div class="panel"><h3>${esc(category)}</h3><p class="detail">${list(values)}</p></div>`).join("") +
        `<div class="panel"><p>Packages are the ones installed on purpose. Take something off with <b>Remove a program</b>. <code>lmice inventory --device ${esc(d.device)}</code> · <b>Compare</b> puts two machines side by side.</p></div>` +
        `<div class="panel"><h3>Runtimes on every device</h3><p class="muted">Node, Python, Go, Java, Electron, downloaded browsers and the like, each copy with its version; Advisories says which are past their end of life. <code>lmice inventory runtimes --fleet</code></p><button type="button" data-runtimes>Read every device</button><div id="runtimesResult"></div></div>`;
    }
    // lmice inventory runtimes --fleet: one table, a row per runtime copy.
    async function loadRuntimes() {
      const box = $("runtimesResult");
      if (!box) return;
      box.innerHTML = `<p class="muted" role="status">reading every device's runtimes…</p>`;
      try {
        const view = await api("/v1/linuxmice/runtimes");
        const d = view.data;
        if (!d || d.error) throw viewError(view);
        const text = filterText();
        const rows = (d.devices || []).flatMap((dev) => {
          if (dev.status !== "ok") return [`<tr><td><b>${esc(dev.device)}</b></td><td colspan="2" class="muted">${esc(dev.status)}: ${esc(dev.detail)}</td></tr>`];
          return Object.entries(dev.items?.runtimes || {}).filter(([name]) => !text || name.toLowerCase().includes(text)).map(([name, version]) => {
            const [runtime, where] = name.split(" @");
            return `<tr><td><b>${esc(dev.device)}</b></td><td>${esc(runtime)}${where ? `<br><span class="muted mono">${esc(where)}</span>` : ""}</td><td class="mono">${esc(version)}</td></tr>`;
          });
        }).join("");
        box.innerHTML = rows ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Runtime</th><th>Version</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">No runtimes found.</p>`;
      } catch (error) { box.innerHTML = `${failBox("Runtimes", error)}`; }
    }
