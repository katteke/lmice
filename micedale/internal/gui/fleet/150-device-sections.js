// Devices page sections that load on their own: lmice ssh, deps, intrusion, heat, malware and events --fleet -o json.

    // lmice ssh: each Linux machine's SSH servers (its own and its
    // containers'), who can reach them, the keys that may log in and whose
    // they are, and the logins by password; allow, revoke and keys-only each
    // ask first, and lmice ssh refuses what is not safe (an unknown key,
    // lmice's own key, passwords off while an address still uses them).
    async function loadSSH() {
      const box = $("sshResult");
      if (!box) return;
      if (state.sshHtml) { box.innerHTML = state.sshHtml; return; }
      box.innerHTML = `<div class="panel muted">Reading every device's SSH server…</div>`;
      try {
        const view = await api("/v1/linuxmice/ssh");
        if (view.error) throw viewError(view);
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const known = view.data.known || [];
        const setting = (s) => `${esc(s.value)}${s.set_in ? `<br><span class="muted">${esc(s.set_in)}${s.tweak ? `, tweak ${esc(s.tweak)}` : ""}</span>` : ""}`;
        const away = [], blocks = [];
        for (const d of view.data.devices || []) {
          if (d.status !== "ok") { away.push(`${d.device} (${d.status})`); continue; }
          const findings = (d.findings || []).map((f) => `<tr><td>${pill(f.severity === "critical" ? "failed" : "warn")} ${esc(f.rule)}</td><td>${esc(f.title.replace(d.device + ": ", ""))}<br><span class="muted">${esc(personText(f.detail))}</span></td><td class="detail"><code>${esc(personText(f.fix))}</code></td></tr>`).join("");
          const servers = (d.servers || []).map((s) => `<tr><td>${esc(s.where)}</td><td>${esc(s.version || "unknown")}<br><span class="muted">${esc(s.libc)}, PAM ${esc(s.use_pam.value)}</span></td><td>${setting(s.password_authentication)}</td><td>${setting(s.kbd_interactive_authentication)}</td><td>${setting(s.permit_root_login)}</td><td>${(s.reach || []).map((r) => `${esc(r.address)}:${r.port} ${esc(r.reach)}${(r.rules || []).length ? `<br><span class="muted">ufw: ${esc(r.rules.join("; "))}</span>` : ""}`).join("<br>") || "not listening"}</td><td class="muted">${esc(s.source)}${s.source_note ? `: ${esc(s.source_note)}` : ""}</td></tr>`).join("");
          const host = (d.servers || []).find((s) => s.where === "host");
          // A Windows PC's sshd is read only: lmice windows ssh sets it, lmice ssh's changes refuse it.
          const windows = host && host.libc === "windows";
          const passwordsOn = !windows && host && (host.password_authentication.value === "yes" || host.kbd_interactive_authentication.value === "yes");
          const keys = (d.keys || []).map((k) => `<tr><td class="mono">${esc(k.fingerprint)}</td><td>${esc(k.comment || "")}</td><td>${k.holder ? esc(k.holder) : `${pill("warn")} nobody confirmed`}</td><td>${k.logins}</td><td>${windows ? "" : `<button type="button" data-ssh-revoke="${esc(k.fingerprint)}" data-ssh-device="${esc(d.device)}" ${can}>Revoke…</button>`}</td></tr>`).join("");
          const accepted = new Set((d.keys || []).map((k) => k.fingerprint));
          const offer = windows ? [] : known.filter((k) => !accepted.has(k.fingerprint));
          const allow = offer.length ? `<div class="toolbar"><select id="sshAllow-${esc(d.device)}" aria-label="a key keys.toml knows">${offer.map((k) => `<option value="${esc(k.fingerprint)}">${esc((k.holder || "").slice(0, 80))} (${esc(k.fingerprint.slice(0, 15))}…)</option>`).join("")}</select><button type="button" data-ssh-allow="${esc(d.device)}" ${can}>Allow…</button></div>` : "";
          const used = (d.password_logins || []).map((s) => `${esc(s.source)} ${s.count}× (${esc((s.methods || []).join(", "))}, last ${esc(s.last)}; ${s.key_logins ? `${s.key_logins} with a key` : "never with a key"})`).join("; ");
          const logins = d.journal === "ok" ? `<p class="muted">Logins by password in the last ${view.data.days} days: ${used || "none"}.</p>` : `<p class="muted">Logins by password: the journal could not be read here.</p>`;
          blocks.push(`<h4>${esc(d.device)} ${(d.findings || []).length ? pill((d.findings || []).some((f) => f.severity === "critical") ? "failed" : "warn") : pill("ok")}</h4>${findings ? `<div class="scroll"><table><thead><tr><th>Finding</th><th>What</th><th>What to do</th></tr></thead><tbody>${findings}</tbody></table></div>` : ""}<div class="scroll"><table><thead><tr><th>Server</th><th>OpenSSH</th><th>Passwords</th><th>Keyboard-interactive</th><th>Root login</th><th>Who can reach it</th><th>Read with</th></tr></thead><tbody>${servers || `<tr><td colspan="7" class="muted">no SSH server found</td></tr>`}</tbody></table></div>${logins}${passwordsOn ? `<p><button type="button" data-ssh-keys-only="${esc(d.device)}" ${can}>Keys only…</button> <span class="muted">turns password logins off on ${esc(d.device)}'s own sshd once every address that used them has logged in with a key</span></p>` : ""}<details><summary>Keys that may log in as ${esc(d.user || "its account")} and the others lmice can read (${(d.keys || []).length})</summary><div class="scroll"><table><thead><tr><th>Fingerprint</th><th>Its comment</th><th>Whose</th><th>Logins</th><th></th></tr></thead><tbody>${keys}</tbody></table></div>${allow}</details><p id="sshMessage-${esc(d.device)}" class="muted" role="status"></p>${(d.unread || []).length ? `<p class="muted">Not read: ${(d.unread || []).map(esc).join("; ")}</p>` : ""}`);
        }
        state.sshHtml = `<h3>SSH</h3><div class="panel"><p class="muted">Each Linux device's and server's SSH server, its own and each running container's, and a Windows PC's own OpenSSH server (read only; <code>lmice windows ssh</code> sets it): the version, C library and PAM, whether it takes passwords and which file sets that (with the tweak that records it), who can reach it (lmice ports), the keys that may log in and whose they are (keys.toml), and the logins by password per address. Its findings are also Attention items (through lmice intrusion). <i>Allow</i> adds a key keys.toml knows, <i>Revoke</i> moves a key out (the old file kept; never the key lmice reaches the device with), <i>Keys only</i> turns passwords off in the safe order; each asks first and is recorded as a tweak. <code>lmice ssh --fleet</code></p>${blocks.join("")}${away.length ? `<p class="muted">Not read: ${away.map(esc).join(", ")}</p>` : ""}</div>`;
        if ($("sshResult")) $("sshResult").innerHTML = state.sshHtml;
        setTimeout(() => { state.sshHtml = null; }, 5 * 60 * 1000);
      } catch (error) {
        if ($("sshResult")) $("sshResult").innerHTML = `${failBox("SSH", error)}`;
      }
    }

    // lmice deps: third-party packages on every device and server
    // against the advisory lists (matched on this machine), the versions
    // younger than 14 days and the release-age settings.
    async function loadDeps() {
      const box = $("depsResult");
      if (!box) return;
      if (state.depsHtml) { box.innerHTML = state.depsHtml; return; }
      box.innerHTML = `<div class="panel muted">Matching every device's packages against the advisory lists…</div>`;
      try {
        const view = await api("/v1/linuxmice/deps");
        if (view.error) throw viewError(view);
        const rows = [], verdicts = [], away = [], unread = [], settings = [], quiet = [], layers = [];
        const fixCan = state.caps?.actions_enabled ? "" : "disabled";
        for (const d of view.data.devices || []) {
          if (d.status !== "ok") { away.push(`${d.device} (${d.status})`); continue; }
          const acted = (d.findings || []).filter((f) => f.severity !== "info");
          const info = (d.findings || []).length - acted.length;
          verdicts.push(`${esc(d.device)}: ${acted.length ? pill(acted.some((f) => f.severity === "critical") ? "failed" : "warn") + ` ${acted.length} to act on` : pill("ok") + " nothing to act on"} <span class="muted">(${d.packages} package versions)</span>`);
          for (const f of acted) {
            // lmice deps fix moves it on itself: the button runs it with -y.
            const adv = ((f.fix_command || "").match(/--advisory (\S+)/) || [])[1];
            // A language runtime: its branch's newest patch (--runtime TOOL).
            const rtFix = ((f.fix_command || "").match(/--runtime (\S+)/) || [])[1];
            const fixButton = adv ? `<br><button type="button" data-deps-fix="${esc(adv)}" data-deps-fix-device="${esc(d.device)}" ${fixCan}>Fix…</button>` : rtFix ? `<br><button type="button" data-deps-fix="${esc(rtFix)}" data-deps-fix-device="${esc(d.device)}" data-deps-fix-runtime="1" ${fixCan}>Fix…</button>` : "";
            rows.push(`<tr><td><b>${esc(d.device)}</b></td><td>${pill(f.severity === "critical" ? "failed" : "warn")} ${esc(f.rule)}</td><td>${esc(f.title.replace(d.device + ": ", ""))}<br><span class="muted">${esc(personText(f.detail))}</span></td><td class="detail"><code>${esc(personText(f.fix))}</code>${fixButton}</td></tr>`);
          }
          // What of the machine was read: its system's packages and each
          // running container's.
          const sys = d.os ? `system ${esc(d.os.name)}: ${d.os.packages} package(s)${d.os.ecosystem ? ` against ${esc(d.os.ecosystem)}` : ` ${pill("warn")} not matched: ${esc(d.os.unread || "")}`}` : "";
          const ctrs = (d.containers || []).map((c) => `<li>container <b>${esc(c.name)}</b> <span class="mono">${esc(c.image)}</span>: ${c.packages} package(s)${(c.read || []).length ? `; read: ${esc(c.read.join("; "))}` : ""}${(c.unread || []).length ? ` ${pill("warn")} not read: ${esc(c.unread.join("; "))}` : ""}</li>`).join("");
          const rts = (d.container_runtimes || []).filter((r) => r.error).map((r) => `<li>${pill("warn")} ${esc(r.name)}: ${esc(r.error)}</li>`).join("");
          // Language runtimes (mise, nvm) and the trust stores compared
          // with the system's.
          const langs = (d.language_runtimes || []).map((l) => `${esc(l.tool)} ${esc(l.version)} <span class="muted">(${esc(l.manager)}, ${esc(l.status)}${l.status === "behind" ? ` of ${esc(l.latest)}` : ""}${(l.pinned_by || []).length ? ", pinned" : ""})</span>`).join(", ");
          const tr = d.trust || null;
          const stores = tr ? (tr.stores || []).map((s) => `<li>trust store <span class="mono">${esc(s.container ? `${s.container}: ${s.path}` : s.path)}</span> (${esc(s.kind)}): ${s.uses_system ? `uses the system's (${esc(s.uses_system)})` : `${s.roots} root(s), ${(s.not_in_system || []).length} not in the system's${(s.not_in_system || []).some((r) => r.distrusted && !r.expired) ? ` ${pill("warn")} ${(s.not_in_system || []).filter((r) => r.distrusted && !r.expired).map((r) => esc(r.name)).join(", ")}` : ""}`}</li>`).join("") : "";
          const trustLine = tr ? `<li>trust: ${tr.system ? `the system's store ${esc(tr.system)}, ${tr.system_roots} root(s), ${(tr.distrusted || []).length} distrusted` : "the system's store not read"}${(tr.unread || []).length ? ` <span class="muted">(not read: ${esc(tr.unread.join("; "))})</span>` : ""}</li>` : "";
          const more = `${langs ? `<li>language runtimes: ${langs}</li>` : ""}${trustLine}${stores}`;
          if (sys || ctrs || rts || more) layers.push(`<li><b>${esc(d.device)}</b>${sys ? `: ${sys}` : ""}${ctrs || rts || more ? `<ul>${rts}${ctrs}${more}</ul>` : ""}</li>`);
          const unusedCount = (d.findings || []).filter((f) => f.unused).length;
          if (info) quiet.push(`${esc(d.device)}: ${info}${unusedCount ? ` (${unusedCount} in what is marked unused)` : ""}`);
          if ((d.settings || []).length) settings.push(`${esc(d.device)}: ${(d.settings || []).map((s) => `${s.ok ? pill("ok") : pill("warn")} ${esc(s.tool)} ${esc(s.key)} ${esc(s.value || "not set")}`).join(" ")}`);
          for (const u of d.unread || []) unread.push(`${esc(d.device)}: ${esc(u)}`);
        }
        const lists = (view.data.advisories || []).map((a) => `${esc(a.ecosystem)} ${a.entries}${a.error ? ` (${pill("warn")} not refreshed: ${esc(a.error)})` : ""}`).join(", ");
        const table = rows.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Kind</th><th>What</th><th>What to do</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : `<div class="empty">Nothing to act on on the devices that answered.</div>`;
        // Projects and tools a person said are unused (deps/unused.toml in
        // the fleet folder): listed and not raised, a malicious package
        // excepted; marked and taken back here or with lmice deps unused/used.
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const marks = (view.data.unused || []).map((m) => `<tr><td>${esc(m.device || "every device")}</td><td class="mono">${esc(m.path)}</td><td>${esc(m.why)}</td><td><button type="button" data-deps-used="${esc(m.path)}" data-deps-device="${esc(m.device || "")}" ${can}>In use again…</button></td></tr>`).join("");
        const unusedPanel = `<h4>Unused projects and tools</h4><p class="muted">Their findings are listed as information with who said so and do not count in Attention; a malicious package in them is raised all the same. Kept in deps/unused.toml in the fleet folder.${view.data.unused_error ? ` ${pill("warn")} ${esc(view.data.unused_error)}` : ""}</p>${marks ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Path</th><th>Who said so</th><th></th></tr></thead><tbody>${marks}</tbody></table></div>` : ""}<div class="toolbar"><select id="depsUnusedDevice" aria-label="device"><option value="">every device</option>${fleetDevices().map((d) => `<option>${esc(d)}</option>`).join("")}</select><input id="depsUnusedPath" placeholder="~/Documents/github/PROJECT or ~/.local/bin/TOOL" maxlength="500"><input id="depsUnusedWhy" placeholder="who said so, when: NAME, DATE: &quot;...&quot;" maxlength="300"><button type="button" data-deps-unused ${can}>Mark unused…</button></div><p id="depsUnusedMessage" class="muted" role="status"></p>`;
        state.depsHtml =`<h3>Third-party packages</h3><div class="panel"><p class="muted">The lockfiles of the projects in ~/Documents/github, /srv and /opt and what is installed globally (npm, bun, pnpm, pipx, uv tool, pip --user, cargo install, Go programs) on Linux and macOS; on a Windows PC what is installed and its .NET runtimes; read as the account lmice logs in with, matched on this machine against OSV's advisory lists (${lists}; brought up to date once a day): a malicious package, a known vulnerability, a version published less than ${view.data.min_age_days} days ago, a missing release-age setting; the language runtimes mise or nvm installed against their branch's newest patch and end of life; and the trust stores programs use instead of the system's (a container's own, Node's built-in, certifi's) against what the system distrusts. A Rust crate only in a lockfile, not compiled into what is installed from it, and unmaintained crates are listed, not raised. Each device with something to act on is one Attention item. <code>lmice deps --fleet</code></p><p>${verdicts.join(" · ")}</p>${table}<p id="depsFixMessage" class="muted" role="status"></p>${layers.length ? `<details><summary>The system and containers read (${layers.length} device(s))</summary><ul>${layers.join("")}</ul></details>` : ""}${settings.length ? `<p class="muted">Settings: ${settings.join(" · ")}</p>` : ""}${quiet.length ? `<p class="muted">Information only (lockfile-only, unmaintained, or in what is marked unused; <code>lmice deps -d D -o json</code>): ${quiet.join(", ")}</p>` : ""}${unusedPanel}${unread.length ? `<details><summary>Not read (${unread.length})</summary><ul>${unread.map((u) => `<li>${u}</li>`).join("")}</ul></details>` : ""}${away.length ? `<p class="muted">Not read: ${away.map(esc).join(", ")}</p>` : ""}</div>`;
        if ($("depsResult")) $("depsResult").innerHTML = state.depsHtml;
        setTimeout(() => { state.depsHtml = null; }, 5 * 60 * 1000);
      } catch (error) {
        if ($("depsResult")) $("depsResult").innerHTML = `${failBox("Third-party packages", error)}`;
      }
    }

    // lmice intrusion: signs of a break-in on every device and server (Linux,
    // macOS, Windows), and the keys and administrators nobody confirmed,
    // each with a form to say whose it is.
    async function loadIntrusion() {
      const box = $("intrusionResult");
      if (!box) return;
      if (state.intrusionHtml) { box.innerHTML = state.intrusionHtml; return; }
      box.innerHTML = `<div class="panel muted">Looking for signs of a break-in on every device…</div>`;
      try {
        const view = await api("/v1/linuxmice/intrusion");
        if (view.error) throw viewError(view);
        const rows = [], verdicts = [], away = [], unread = [], keys = new Map(), admins = [], defenders = [], threats = [];
        for (const d of view.data.devices || []) {
          if (d.status !== "ok") { away.push(`${d.device} (${d.status})`); continue; }
          // The SSH servers' findings (ssh-*) are in the SSH panel below.
          const signs = (d.findings || []).filter((f) => !f.rule.startsWith("ssh-"));
          verdicts.push(`${esc(d.device)}: ${signs.length ? pill(signs.some((f) => f.severity === "critical") ? "failed" : "warn") + ` ${signs.length} sign(s)` : pill("ok") + " no sign"}`);
          for (const f of signs) {
            rows.push(`<tr><td><b>${esc(d.device)}</b></td><td>${pill(f.severity === "critical" ? "failed" : "warn")} ${esc(f.rule)}</td><td>${esc(f.title.replace(d.device + ": ", ""))}<br><span class="muted">${esc(personText(f.detail))}</span></td><td class="detail"><code>${esc(personText(f.fix))}</code></td></tr>`);
          }
          for (const u of d.unread || []) unread.push(`${esc(d.device)}: ${esc(u)}`);
          for (const k of d.keys || []) {
            if (k.holder || !((k.files || []).length || k.logins)) continue;
            const seen = keys.get(k.fingerprint) || { fingerprint: k.fingerprint, comment: k.comment || "", where: [], logins: 0 };
            seen.where.push(d.device); seen.logins += k.logins || 0;
            if (!seen.comment && k.comment) seen.comment = k.comment;
            keys.set(k.fingerprint, seen);
          }
          for (const a of d.admins || []) {
            if (!a.holder) admins.push({ device: d.device, account: a.account, groups: (a.groups || []).join(", "), since: a.new ? "new" : (a.first_seen || "") });
          }
          for (const t of d.threats || []) {
            if (t.handled && !t.executed && !t.known) threats.push({ device: d.device, name: t.name, detected: t.detected, path: t.path || "", status: t.status || "" });
          }
          const w = d.defender;
          if (w) defenders.push(`${esc(d.device)}: ${pill(w.real_time && w.antivirus ? "ok" : "warn")} ${esc(w.mode || "mode unknown")}, real-time protection ${w.real_time ? "on" : "off"}, definitions ${w.signature_days} day(s) old, ${(d.threats || []).length} detection(s) in the window`);
        }
        const table = rows.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Sign</th><th>What</th><th>What to do</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : `<div class="empty">No sign of a break-in on the devices that answered.</div>`;
        const can = state.caps?.actions_enabled ? "" : "disabled";
        let n = 0;
        const keyRows = [...keys.values()].map((k) => { n++; return `<tr><td class="mono">${esc(k.fingerprint)}</td><td>${esc(k.comment || "no comment")}</td><td>${esc(k.where.join(", "))}</td><td>${k.logins}</td><td><input id="keyHolder${n}" placeholder="whose? e.g. ${esc(k.comment || "a person or device")}" maxlength="200"></td><td><label><input type="checkbox" id="keyAnywhere${n}"> from anywhere</label></td><td><button type="button" data-key-confirm="${esc(k.fingerprint)}" data-key-n="${n}" ${can}>Confirm…</button></td></tr>`; }).join("");
        const keyPanel = keyRows ? `<h4>Keys nobody confirmed</h4><p class="muted">A key that may log in (or did) that no device of the fleet holds. Say whose it is once and it is known everywhere (keys.toml in the fleet folder, fingerprints only). Tick <i>from anywhere</i> only for a key meant to log in from outside the tailnet and the home network. A key that is not yours: move its line out of authorized_keys on that device.</p><div class="scroll"><table><thead><tr><th>Fingerprint</th><th>Its comment</th><th>May log in on</th><th>Logins</th><th>Whose</th><th></th><th></th></tr></thead><tbody>${keyRows}</tbody></table></div><p id="keyMessage" class="muted" role="status"></p>` : "";
        let m = 0;
        const adminRows = admins.map((a) => { m++; return `<tr><td><b>${esc(a.device)}</b></td><td class="mono">${esc(a.account)}</td><td>${esc(a.groups)}</td><td>${a.since === "new" ? pill("failed") + " new" : esc(a.since ? "first read " + a.since : "")}</td><td><input id="adminHolder${m}" placeholder="whose? a person or a service" maxlength="200"></td><td><button type="button" data-admin-known="${esc(a.account)}" data-admin-device="${esc(a.device)}" data-admin-n="${m}" ${can}>Record…</button></td></tr>`; }).join("");
        const adminPanel = adminRows ? `<h4>Administrators nobody recorded</h4><p class="muted">Accounts that may administer a machine (sudo, admin, wheel or docker on Linux, admin on macOS, Administrators on Windows). Those there when a machine was first read are listed, not raised; one that appeared since is a sign. Say whose each is once, per machine (intrusion/admins.toml in the fleet folder). One that is not yours: take it out of the group on that machine.</p><div class="scroll"><table><thead><tr><th>Machine</th><th>Account</th><th>Groups</th><th>Since</th><th>Whose</th><th></th></tr></thead><tbody>${adminRows}</tbody></table></div><p id="adminMessage" class="muted" role="status"></p>` : "";
        let q = 0;
        const threatRows = threats.map((t) => { q++; return `<tr><td><b>${esc(t.device)}</b></td><td class="mono">${esc(t.name)}</td><td>${esc(t.detected)}</td><td>${esc(t.path)}<br><span class="muted">${esc(t.status)}</span></td><td><input id="threatWhy${q}" placeholder="what was it? why is it no threat?" maxlength="300"></td><td><button type="button" data-threat-known="${esc(t.name)}" data-threat-device="${esc(t.device)}" data-threat-detected="${esc(t.detected)}" data-threat-n="${q}" ${can}>Explain…</button></td></tr>`; }).join("");
        const threatPanel = threatRows ? `<h4>Detections Defender stopped</h4><p class="muted">Defender keeps a detection in its history, so it is a sign every day of the window. Once you know what it was (your own script, a tool you meant to run), say so for that one detection (intrusion/threats.toml in the fleet folder) and it is no longer raised; the same threat detected again is, and so is one Defender did not stop.</p><div class="scroll"><table><thead><tr><th>Machine</th><th>Threat</th><th>Detected</th><th>Where</th><th>Why</th><th></th></tr></thead><tbody>${threatRows}</tbody></table></div><p id="threatMessage" class="muted" role="status"></p>` : "";
        const defenderPanel = defenders.length ? `<h4>Windows Defender</h4><p>${defenders.join("<br>")}</p>${threatPanel}` : "";
        state.intrusionHtml = `<h3>Signs of a break-in</h3><div class="panel"><p class="muted">Read on every device and server, Linux, macOS and Windows (a Windows PC over its own SSH, a WSL device's Windows as DEVICE/windows), as the account lmice logs in with: logins over the last ${view.data.days} days from the internet, by password or with a key nobody confirmed (on Windows also Remote Desktop, where the Security log may be read); a key added since the first read that no device holds; an administrator added since the first read that nobody recorded; Windows Defender's detections; a second root account; a preloaded library; system programs that differ from their package; coin miners; programs running from /tmp; start-up places (cron, units, launch agents, scheduled tasks, services, Run keys) with a reverse shell, a download run as a shell or a program in a temporary folder or Downloads; set-user-id programs no package installed. Only fingerprints, names, paths, addresses and counts leave a device. Every sign is an Attention item, and so are the SSH servers' findings, which the SSH panel below shows. <code>lmice intrusion --fleet</code></p><p>${verdicts.join(" · ")}</p>${table}${defenderPanel}${keyPanel}${adminPanel}${unread.length ? `<details><summary>Not read (${unread.length})</summary><ul>${unread.map((u) => `<li>${u}</li>`).join("")}</ul></details>` : ""}${away.length ? `<p class="muted">Not read: ${away.map(esc).join(", ")}</p>` : ""}</div>`;
        if ($("intrusionResult")) $("intrusionResult").innerHTML = state.intrusionHtml;
        setTimeout(() => { state.intrusionHtml = null; }, 5 * 60 * 1000);
      } catch (error) {
        if ($("intrusionResult")) $("intrusionResult").innerHTML = `${failBox("Signs of a break-in", error)}`;
      }
    }

    // lmice malware (a trial): the daily scan of the folders where files
    // arrive on this machine, read from its record; quiet where the module
    // is off (no folders set up).
    // lmice heat: how hot a device got and what used the CPU then, from its
    // own minute record (at=HH:MM: the minutes around a moment); what uses
    // the CPU now on one device (where nothing is recorded too) or on the
    // whole fleet, one line each. heat = {device, mode: "record"|"now"|"fleet", at}.
    async function loadHeat(heat = {}) {
      const box = $("heatResult");
      if (!box) return;
      const plain = !heat.device && !heat.at && (heat.mode || "record") === "record";
      if (plain && state.heatHtml) { box.innerHTML = state.heatHtml; return; }
      const q = new URLSearchParams();
      if (heat.mode === "fleet") q.set("fleet", "1");
      else {
        if (heat.device) q.set("device", heat.device);
        if (heat.mode === "now") q.set("now", "1");
        if (heat.at) q.set("at", heat.at);
      }
      if (!plain) box.innerHTML = `<div class="panel muted" role="status">Heat and noise: reading ${heat.mode === "fleet" ? "every device" : esc(heat.device || "this machine")} (a few seconds)…</div>`;
      try {
        const view = await api("/v1/linuxmice/heat" + (q.toString() ? `?${q}` : ""));
        if (view.error && /module .* is off/.test(view.error)) { state.heatHtml = ""; box.innerHTML = ""; return; }
        if (view.error) throw viewError(view);
        const r = view.data;
        const clock = (t) => esc(new Date(t).toLocaleString("sv-SE").slice(5, 16));
        const hm = (t) => esc(new Date(t).toLocaleTimeString("sv-SE").slice(0, 5));
        const pct = (n) => `${Math.round((n || 0) * 100)}%`;
        const units = (us) => (us || []).length ? us.map((u) => `${esc(u.name)}${(u.procs || []).length ? ` (${u.procs.map(esc).join(", ")})` : ""} ${pct(u.cpu)}`).join(", ") : "nothing above 1%";
        const temp = (n) => n.temp_c ? `${Math.round(n.temp_c)} °C <span class="muted">(${esc(n.temp || "")})</span>` : `<span class="muted">not readable: ${esc(n.temp || "")}</span>`;
        const by = { unit: "by service, app and container", app: "by app", program: "by program" };
        const nowRow = (n) => n.status === "ok"
          ? `<tr><td>${esc(n.device)}</td><td>${pct(n.busy)} over ${Math.round(n.seconds || 0)} s</td><td>${temp(n)}</td><td>${units(n.users)} <span class="muted">${esc(by[n.by] || "")}</span></td></tr>`
          : `<tr><td>${esc(n.device)}</td><td colspan="3">${pill(n.status === "error" ? "warn" : "off")} ${esc(n.status)}: ${esc(n.detail || "")}</td></tr>`;
        const nowTable = (list) => `<div class="scroll"><table><thead><tr><th>Device</th><th>Busy</th><th>CPU</th><th>What uses the CPU now</th></tr></thead><tbody>${list.map(nowRow).join("")}</tbody></table></div>`;
        const devices = fleetDevices();
        const pick = `<select id="heatDevice" aria-label="device"><option value="">this machine</option>${devices.map((d) => `<option ${d === heat.device ? "selected" : ""}>${esc(d)}</option>`).join("")}</select>`;
        const toolbar = `<div class="toolbar">${pick}<button data-heat-show type="button">Its record</button><button data-heat-now type="button">What uses the CPU now</button><button data-heat-fleet type="button">Every device now</button></div>`;
        const intro = `<p class="muted">How hot the CPU got and what used it then, one sample a minute, so a loud moment has a cause before anything is changed; or what uses the CPU right now, on any device (a Linux device by service, app and container, a Mac by app, a Windows PC by program). The share is of the whole machine. <code>lmice heat</code>, <code>lmice heat --now -d D</code>, <code>lmice heat --fleet</code></p>`;
        let html;
        if (heat.mode === "fleet") {
          html = `<h3>What uses the CPU now, every device</h3><div class="panel">${intro}${toolbar}${nowTable(r.devices || [])}</div>`;
        } else if (r.schema === "linuxmice.heat.now.v1") {
          html = `<h3>What uses the CPU now on ${esc(r.device)}</h3><div class="panel">${intro}${toolbar}${nowTable([r])}</div>`;
        } else {
          const here = !heat.device;
          const recording = r.recording === "on"
            ? `${pill("ok")} recording every minute`
            : r.recording === "none" ? `${pill("off")} keeps no record (the minute job runs on Linux)`
            : here ? `${pill("off")} not recording ${jobButton("Record every minute…", "schedule-on", "lmice schedules on heat", "Every minute, lmice heat sample notes the CPU's temperature and the share of the CPU each service, app and container used, into ~/.local/state/linuxmice/heat (14 days kept). As your account, at low priority, without the network; it reads only /proc and /sys.", { id: "heat" })}`
            : `${pill("off")} not recording: <code>lmice heat schedule on -d ${esc(r.device)} -y</code> in a terminal starts it there`;
          let body = r.live ? nowTable([r.live]) : "";
          if (r.at) {
            const rows = (r.around || []).map((s) => `<tr><td>${hm(s.t)}</td><td>${Math.round(s.temp_c)} °C</td><td>${pct(s.busy)}</td><td>${units(s.units)}</td></tr>`).join("");
            body += rows ? `<p>Around ${hm(r.at)}:</p><div class="scroll"><table><thead><tr><th>Minute</th><th>CPU</th><th>Busy</th><th>What used the CPU</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">Nothing recorded around ${hm(r.at)}.</p>`;
          } else if (r.minutes) {
            body += `<p>${r.minutes} minutes since ${clock(r.first)}: median ${Math.round(r.median_c)} °C, 90% of minutes at or under ${Math.round(r.p90_c)} °C, hottest ${Math.round(r.max_c)} °C at ${clock(r.max_at)}. ${r.fans ? "Fans recorded." : "No fan sensor: the firmware follows the CPU's temperature."}</p>`;
            const runs = (r.runs || []).slice(-12).reverse();
            if (runs.length) {
              body += `<div class="scroll"><table><thead><tr><th>Hot (${Math.round(r.hot_c)} °C or more)</th><th>Up to</th><th>Busy</th><th>What used the CPU</th></tr></thead><tbody>${runs.map((x) => `<tr><td>${clock(x.from)} to ${hm(x.to)} (${x.minutes} min)</td><td>${Math.round(x.max_c)} °C</td><td>${pct(x.busy)}</td><td>${units(x.units)}</td></tr>`).join("")}</tbody></table></div>`;
              body += `<p class="muted">In all hot minutes: ${units(r.hot_units)}</p>`;
            }
          }
          html = `<h3>Heat and noise on ${esc(r.device)}</h3><div class="panel">${intro}${toolbar}<p>${recording}</p><p>${esc(personText(r.detail))}</p>${body}${r.recording === "none" ? "" : `<div class="toolbar"><input id="heatAt" placeholder="HH:MM, a moment it was loud" size="28"><button data-heat-at type="button">Show those minutes</button>${r.at ? ` <button data-heat-at="" data-heat-clear type="button">Back to the summary</button>` : ""}</div>`}</div>`;
        }
        if ($("heatResult")) $("heatResult").innerHTML = html;
        if (plain) { state.heatHtml = html; setTimeout(() => { state.heatHtml = null; }, 60 * 1000); }
      } catch (error) {
        if ($("heatResult")) $("heatResult").innerHTML = `${failBox("Heat and noise", error)}`;
      }
    }

    async function loadMalware() {
      const box = $("malwareResult");
      if (!box) return;
      if (state.malwareHtml !== undefined && state.malwareHtml !== null) { box.innerHTML = state.malwareHtml; return; }
      try {
        const view = await api("/v1/linuxmice/malware");
        if (view.error && /module .* is off/.test(view.error)) { state.malwareHtml = ""; box.innerHTML = ""; return; }
        if (view.error) throw viewError(view);
        const d = view.data, last = d.last, t = d.totals || {};
        const mib = (n) => `${Math.round(n || 0).toLocaleString()} MiB`;
        const when = (s) => esc(String(s || "").replace("T", " ").slice(0, 16));
        let lastLine = `<p>${pill("off")} No run yet: <code>lmice malware run</code></p>`;
        const facts = [];
        if (last) {
          lastLine = last.ok
            ? `<p>${(last.found || []).length ? pill("failed") + ` ${last.found.length} found` : pill("ok") + " nothing found"} in the scan of ${when(last.at)}: ${last.files} files, ${mib(last.data_mib)}; ${last.seconds} s, CPU ${last.cpu_seconds} s, peak memory ${mib(last.peak_mib)}</p>`
            : `<p>${pill("warn")} the scan of ${when(last.at)} failed: ${esc(last.error)}</p>`;
          // Built times are UTC in the record; shown in this browser's time.
          const dbs = (last.databases || []).map((b) => `${esc(b.name)} ${b.version} (built ${esc(new Date(b.built_unix * 1000).toLocaleString("sv-SE").slice(0, 16))})`).join(", ");
          if (dbs) facts.push(`Signatures: ${(last.signatures || 0).toLocaleString()} loaded; ${dbs}; ${mib((last.databases || []).reduce((s, b) => s + b.bytes, 0) / 1048576)} on disk`);
          const u = last.updater;
          if (u) facts.push(`Updater ${esc(u.unit)}: ${u.active ? "running" : pill("warn") + " not running"}, at boot ${esc(u.at_boot)}; ${u.downloads_counted ? `downloaded ${bytes(u.rx_bytes_since_last)} since the run before` : "downloads not counted"}, CPU ${u.cpu_seconds_since_last} s; memory ${mib(u.memory_mib)} (peak ${mib(u.peak_mib)} since its start)`);
          if ((last.missing || []).length) facts.push(`Not there: ${last.missing.map(esc).join(", ")}`);
        }
        const rows = (d.findings || []).map((f) => `<tr><td>${pill(f.severity === "critical" ? "failed" : "warn")} ${esc(f.code)}</td><td>${esc(f.title.replace(d.device + ": ", ""))}<br><span class="muted">${esc(personText(f.detail))}</span></td><td class="detail"><code>${esc(personText(f.fix))}</code></td></tr>`).join("");
        const table = rows ? `<div class="scroll"><table><thead><tr><th>Kind</th><th>What</th><th>What to do</th></tr></thead><tbody>${rows}</tbody></table></div>` : "";
        const skipped = last && (last.skipped || []).length ? `<details><summary>Not scanned whole, larger than ClamAV's limits (${last.skipped.length})</summary><ul>${last.skipped.map((s) => `<li>${esc(s.path)} <span class="muted">${esc(s.why)}</span></li>`).join("")}</ul></details>` : "";
        const totals = d.runs ? `<p class="muted">${d.runs} run(s) since ${when(d.first)}: ${t.found} file(s) found, ${t.failed} failed; time median ${t.seconds_median} s (max ${t.seconds_max} s), peak memory up to ${mib(t.peak_mib_max)}, CPU ${t.cpu_seconds} s in all, the updater downloaded ${bytes(t.updater_rx_bytes)}</p>` : "";
        state.malwareHtml = `<h3>Known malware in arriving files (trial)</h3><div class="panel"><p class="muted">${esc(d.device)}: ${(d.folders || []).map(esc).join(", ")} scanned once a day by ClamAV's clamscan as your account, in a sandbox that sees only these folders, with no network; nothing is moved or deleted. Schedule ${esc(d.schedule)}. A match, a failed run and old signatures are Attention items. <code>lmice malware</code></p>${lastLine}<div class="toolbar">${jobButton("Scan now…", "malware-run", "lmice malware run -y", "Scans the folders now, as the daily timer does: a few minutes of CPU; nothing is moved or deleted.", {})}</div>${facts.map((f) => `<p class="muted">${f}</p>`).join("")}${table}${skipped}${totals}</div>`;
        if ($("malwareResult")) $("malwareResult").innerHTML = state.malwareHtml;
        setTimeout(() => { state.malwareHtml = null; }, 5 * 60 * 1000);
      } catch (error) {
        if ($("malwareResult")) $("malwareResult").innerHTML = `${failBox("Known malware in arriving files", error)}`;
      }
    }

    // lmice events: what happened in the last day on every Linux device,
    // counted from its journal (counts only). Drawn into the devices view.
    async function loadEvents() {
      const box = $("eventsResult");
      if (!box) return;
      if (state.eventsHtml) { box.innerHTML = state.eventsHtml; return; }
      box.innerHTML = `<div class="panel muted">Counting the last day's events on every device…</div>`;
      try {
        const view = await api("/v1/linuxmice/events");
        if (view.error) throw viewError(view);
        const rows = [], away = [], readOnly = [];
        for (const d of view.data.devices || []) {
          if (d.status === "limited" || d.read_only === true || /lmice-read/i.test(d.detail || "") || isDeviceReadOnly(d.device)) { readOnly.push(d.device); continue; }
          if (d.status === "no-access") { rows.push(`<tr><td><b>${esc(d.device)}</b></td><td>${pill("warn")} journal unreadable</td><td colspan="3" class="detail">${esc(personText(d.detail))}</td></tr>`); continue; }
          if (d.status !== "ok") { away.push(d.device); continue; }
          // Over their threshold first: those are the Attention items.
          const listed = (d.events || []).slice().sort((a, b) => (b.attention ? 1 : 0) - (a.attention ? 1 : 0));
          for (const e of listed) {
            const when = e.first !== e.last ? `${esc(e.first)} to ${esc(e.last)}` : esc(e.last);
            rows.push(`<tr><td><b>${esc(d.device)}</b></td><td>${e.attention ? pill(e.severity === "critical" ? "failed" : "warn") : pill("info")} ${esc(e.rule)}${e.key ? ` <span class="mono">${esc(e.key)}</span>` : ""}</td><td>${e.count}</td><td class="muted">${when}${e.parts ? `<br>${esc(e.parts)}` : ""}</td><td class="detail">${e.attention ? `${esc(personText(e.detail))}<br><code>${esc(personText(e.fix))}</code>` : ""}</td></tr>`);
          }
        }
        const table = rows.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Event</th><th>Count</th><th>When</th><th>What to do</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : `<div class="empty">Nothing happened in the last ${view.data.hours} hours that the rules count.</div>`;
        state.eventsHtml = `<h3>What happened in the last ${view.data.hours} hours</h3><div class="panel"><p class="muted">Health above is a snapshot; this is what came and went between snapshots, counted from each device's own journal (and RustDesk's log): a stop without a shutdown (a power cut, a reset, a kernel crash; from when it was last heard to when it was back), the default route moving, Tailscale relinks, UDP blocked, remote desktop drops, units restarting or failing again and again, crashes, out of memory, heat throttling, storage errors, cable drops, failed SSH logins. A service's restarts (restart-loop) are counted over the last ${view.data.restart_days || 7} days, each with the unit that did it when the journal shows one. Only counts leave a device, never log lines. Over a rule's threshold it is an Attention item. <code>lmice events --fleet</code></p>${table}${readOnly.length ? `<p class="muted">Read-only nodes (journal not queried): ${readOnly.map(esc).join(", ")}</p>` : ""}${away.length ? `<p class="muted">Not reached: ${away.map(esc).join(", ")}</p>` : ""}</div>`;
        if ($("eventsResult")) $("eventsResult").innerHTML = state.eventsHtml;
        setTimeout(() => { state.eventsHtml = null; }, 5 * 60 * 1000);
      } catch (error) {
        if ($("eventsResult")) $("eventsResult").innerHTML = `${failBox("Events", error)}`;
      }
    }
