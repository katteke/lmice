// Servers page: lmice servers -o json; the device panels (lmice describe, tweaks, added).

    function renderServers(data) {
      $("cards").innerHTML = "";
      $("view").innerHTML = data.servers.length ? data.servers.map((v) => `<div class="panel" data-section="server-${esc(v.name)}"><h3>${esc(v.name)} ${pill(v.status)}</h3><p>${esc(personText(v.detail))}</p>
        <table><tbody><tr><th>Updates</th><td>${v.updates} (${v.security_updates} security)</td></tr><tr><th>Reboot needed</th><td>${v.reboot_required ? "yes" : "no"}</td></tr><tr><th>Disk</th><td>${v.disk_percent}%</td></tr><tr><th>Up</th><td>${Math.floor((v.uptime_seconds || 0) / 86400)} days · kernel ${esc(v.kernel)}</td></tr>
        ${v.failed_units.length ? `<tr><th>Failed</th><td>${v.failed_units.map(esc).join(", ")}</td></tr>` : ""}${v.unhealthy.length ? `<tr><th>Unhealthy</th><td>${v.unhealthy.map(esc).join(", ")}</td></tr>` : ""}</tbody></table>
        <div class="toolbar"><button data-describe="${esc(v.name)}" type="button">Describe</button><button data-tweaks="${esc(v.name)}" type="button">Tweaks</button><button data-server-check="${esc(v.name)}" type="button">Setup check</button>${jobButton("Update…", "server-update", `lmice servers update ${v.name}`, "Installs the waiting updates on the server.", { id: v.name })}${jobButton("Reboot…", "server-reboot", `lmice servers reboot ${v.name}`, "Restarts the server and waits until it is back; its sites are down for a minute or two.", { id: v.name }, "danger")}</div></div>`).join("")
        : `<div class="empty">No servers listed yet. A server outside the fleet (a VPS) is a <code>[[server]]</code> table in <code>~/.config/linuxmice/attention.toml</code> on this machine, with its <code>name</code> and <code>ssh</code> alias; then Refresh. More: ${attCommandLine("lmice help servers")}</div>`;
      $("view").innerHTML += serverCheckPanel() + headBackupPanel() + `<div id="devicePanel">${devicePanelHtml()}</div>`;
    }

    // `lmice server backup`: a fleet head's nightly copy, encrypted to its
    // owner's age key (on the head), and the owner's pull of the newest one
    // (on the owner's machine); the head can delete nothing the owner holds.
    function headBackupPanel() {
      const c = state.headBackup;
      const pull = jobButton("Pull the head's backup…", "server-backup-pull", "lmice server backup pull -y", "Takes the fleet head's newest encrypted copy into Backups on this machine, checked by size, SHA-256 and as an age file; keeps 7 and one a month for a year.");
      const intro = `<h3>Fleet head backup</h3><p class="muted">On a fleet head: its fleet folder, CA, GUI settings and WireGuard hub, encrypted to the owner's age key every night (<code>lmice server backup</code>). On the owner's machine: the newest copy pulled and checked (<code>lmice server backup pull -y</code>).</p><div class="toolbar"><button data-head-backup type="button">This head's copies</button>${pull}</div>`;
      if (!c) return intro;
      const d = c.data;
      if (!d) return intro + `<p class="muted" role="status">${esc(c.message)}</p>`;
      const rows = (d.copies || []).map((x) => `<tr><td class="mono">${esc(x.name)}</td><td>${esc(String(x.size))} B</td><td>${esc(x.made)}</td></tr>`).join("");
      const todo = (d.findings || []).map((f) => `<li>${esc(f)}</li>`).join("");
      return intro + `<p>Encrypted to <code>${esc(d.recipient || "no recipient yet")}</code>, nightly: ${esc(d.schedule)}. Holds: ${esc((d.holds || []).join("; ") || "nothing yet")}.</p><p class="muted">Not in it: ${esc((d.not_in_it || []).join("; "))}</p>${todo ? `<ul>${todo}</ul>` : ""}<div class="scroll"><table><thead><tr><th>Copy</th><th>Size</th><th>Made</th></tr></thead><tbody>${rows || `<tr><td colspan="3" class="muted">none yet</td></tr>`}</tbody></table></div><p>${jobButton("Make a copy now…", "server-backup-make", "lmice server backup make -y", "Writes the head's backup now, encrypted to the owner's recipient; the newest 3 stay on the head.")}</p>`;
    }

    function loadHeadBackup() {
      const tab = state.tab;
      state.headBackup = { message: "reading this head's backup…" };
      render();
      api("/v1/linuxmice/server-backup?refresh=1")
        .then((view) => { if (!view.data) throw viewError(view); if (view.data.error) throw new Error(view.data.error.message || "failed"); if (state.headBackup) state.headBackup.data = view.data; })
        .catch((error) => { if (state.headBackup) state.headBackup.message = `not a fleet head here, or failed: ${error.message}`; })
        .finally(() => { if (state.tab === tab) render(); });
    }

    // `lmice server -d NAME`: each step of a safe setup (an account with
    // sudo, keys only, no root login, a firewall that lets SSH in over the
    // private network only, automatic security updates, Docker's defaults),
    // read-only; Set up does the steps marked to do (lmice server setup).
    function serverCheckPanel() {
      const c = state.serverCheck;
      if (!c) return "";
      const r = (c.data?.servers || [])[0];
      if (!r) return `<h3>${esc(c.device)}: setup check</h3><p class="muted" role="status">${esc(c.message)}</p>`;
      // Without root (the fleet's head reading its own server) the check
      // cannot run, but the members list can (head-members writes one root
      // need not read): Members stays reachable, so the head's own GUI shows
      // who is in its WireGuard and at which location (the button must not
      // go missing with the check).
      if (r.status !== "ok") return `<h3>${esc(c.device)}: setup check</h3><p>${pill("warn")} ${esc(r.status)}: ${esc(r.detail || "")}</p><p><button data-server-members="${esc(r.device)}" type="button">Members</button></p>${serverMembersPanel()}`;
      const words = { ok: "ok", todo: "to do", blocked: "blocked", warn: "warn" };
      const kinds = { ok: "ok", todo: "warn", blocked: "failed", warn: "warn" };
      const rows = r.steps.map((s) => `<tr><td>${pill(kinds[s.state] || "warn")} ${esc(words[s.state] || s.state)}</td><td><strong>${esc(s.name)}</strong></td><td>${esc(personText(s.detail))}${s.fix ? `<br><span class="muted">${esc(personText(s.fix))}</span>` : ""}</td></tr>`).join("");
      const todo = r.steps.filter((s) => s.state === "todo").length;
      const button = todo ? jobButton("Set up…", "server-setup", `lmice server setup -d ${r.device}`, "Does the steps marked to do, keeps every file it replaces as .bak-DATE, checks each and records it as a tweak, then reads the server again. The firewall is refused while lmice reaches the server another way than over the private network, so lmice is never closed out.", { device: r.device }) : "";
      // A server without Tailscale is the hub of its own WireGuard network
      // (the wireguard step): its members are a panel of their own.
      const wg = r.steps.find((s) => s.name === "wireguard");
      const members = wg && wg.state !== "todo" ? `<button data-server-members="${esc(r.device)}" type="button">Members${r.members ? ` (${r.members})` : ""}</button>` : "";
      const first = wg && wg.state === "todo" ? `<p class="muted">No Tailscale here: the server becomes the hub of its own WireGuard network (<code>lmice server setup -d ${esc(r.device)} --private lmice0 -y</code>); then a device of an admin joins under Members, and the firewall step waits until lmice comes in through it.</p>` : "";
      // The server as the fleet's head (lmice server setup --head): lmice in
      // its own account without sudo, every login's keys in root's files,
      // the owner's sudo by password; a person's step.
      const canChange = state.caps?.actions_enabled;
      const head = `<p class="muted">As the fleet's head: lmice runs here in its own account without sudo, every login's keys move into root's files and the owner's sudo asks for its password, so a head taken over cannot lock the owner out (<code>lmice server -d ${esc(r.device)} --head lmice</code> shows each step first). The owner's sudo changes last, once every other step is done and the owner's account has a password.</p><div class="toolbar"><input id="serverHeadName" value="lmice" size="10" aria-label="the head's account"><input id="serverHeadKey" placeholder="its reach key: ssh-ed25519 AAAA... (optional)" size="46"><button data-server-head="${esc(r.device)}" type="button" ${canChange ? "" : "disabled"}>Head step…</button></div>`;
      return `<h3>${esc(r.device)}: setup check</h3><p class="muted">${esc(r.os || "Linux")}, lmice logs in as ${esc(r.as || "?")}, private network ${esc(r.private)}. The same as <code>lmice server -d ${esc(r.device)}</code>; an account for a server only root logs in to: <code>lmice server setup -d ${esc(r.device)} --admin NAME -y</code>.</p>${first}<div class="scroll"><table><thead><tr><th>State</th><th>Step</th><th>What</th></tr></thead><tbody>${rows}</tbody></table></div>${button || members ? `<p>${button} ${members}</p>` : ""}${head}${serverMembersPanel()}`;
    }

    function loadServerMembers(device, paste = "") {
      const tab = state.tab;
      state.serverMembers = { device, paste, message: "reading the server's WireGuard network…" };
      render();
      api(`/v1/linuxmice/server-members?device=${encodeURIComponent(device)}&refresh=1`)
        .then((view) => { if (!view.data) throw viewError(view); if (view.data.error) throw new Error(view.data.error.message || "failed"); if (state.serverMembers?.device === device) state.serverMembers.data = view.data; })
        .catch((error) => { if (state.serverMembers?.device === device) state.serverMembers.message = `failed: ${error.message}`; })
        .finally(() => { if (state.tab === tab) render(); });
    }

    // `lmice server members -d NAME`: who is in a server's own WireGuard
    // network. Remove and Add (a device that made its own key) are jobs for
    // a signed-in session; a phone's key is made on the server and shown once
    // as a QR code, in a terminal only, so the page gives the command.
    function serverMembersPanel() {
      const c = state.serverMembers;
      if (!c) return "";
      const d = c.data;
      if (!d) return `<h3>${esc(c.device)}: WireGuard members</h3><p class="muted" role="status">${esc(c.message)}</p>`;
      const canChange = state.caps?.actions_enabled;
      const age = (s) => s == null ? (d.handshakes_unread ? "not read here (no root)" : "never connected") : s < 120 ? `${s} s ago` : `${attOpenFor(s)} ago`;
      const rows = d.members.map((m) => `<tr><td><b>${esc(m.name)}</b></td><td>${esc(m.address)}${m.lan ? `<br><span class="muted">+ ${esc(m.lan)}</span>` : ""}</td><td>${esc(m.role || (m.admin ? "admin" : "person"))}${m.location ? ` at <b>${esc(m.location)}</b>` : ""}<br><span class="muted">reaches ${esc((m.reaches || []).join("; "))}</span></td><td>${pill(m.seen_seconds_ago != null && m.seen_seconds_ago < 180 ? "ok" : "unknown")} ${esc(age(m.seen_seconds_ago))}${m.from ? ` <span class="muted">from ${esc(m.from)}</span>` : ""}</td><td class="detail">${(m.received_bytes || m.sent_bytes) ? `${esc(String(m.received_bytes))} B in, ${esc(String(m.sent_bytes))} B out` : ""}</td><td>${jobButton("Remove…", "server-member-remove", `lmice server members remove ${m.name} -d ${d.device}`, "Its key stops working at once; its lines stay in the server's WireGuard file, commented out; its firewall rules (an admin's SSH, a site's routes) leave. Refused for the member lmice comes in from, and for the last admin while only admins reach SSH.", { id: m.name, device: d.device }, "danger")}</td></tr>`).join("");
      return `<h3>${esc(d.device)}: WireGuard members</h3><p class="muted">The hub ${esc(d.hub)} on udp ${esc(String(d.port))}${d.endpoint ? `, reached at ${esc(d.endpoint)}` : ""}. People reach the server and the sites (devices at a company's location), never each other; only admins reach SSH; a site starts no connection. Once a site names a location, a person reaches only its own location's sites (none without a location) and admins every site; locations never reach each other. A person's tunnel carries only the hub and the sites it reaches. <code>lmice server members -d ${esc(d.device)}</code></p>
        <div class="scroll"><table><thead><tr><th>Member</th><th>Address</th><th>Role</th><th>Last handshake</th><th>Traffic</th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="6" class="muted">none yet</td></tr>`}</tbody></table></div>
        <div class="panel"><h3>Add a device that made its own key</h3><p class="muted">In the WireGuard app: Add empty tunnel; it makes the key and shows its public key. Paste that here; the lines to add to the tunnel come back below.</p>
        <div class="toolbar"><input id="serverMemberName" placeholder="name, e.g. work-laptop"><input id="serverMemberKey" placeholder="public key (44 characters)" size="46"><select id="serverMemberRole"><option value="">person</option><option value="admin">admin (SSH too)</option><option value="site">site (a device at a location)</option></select><input id="serverMemberLan" placeholder="site network, e.g. 192.168.10.0/24 (optional)"><input id="serverMemberLocation" placeholder="location, e.g. north (optional; not for an admin)"><button data-server-member-add="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Add…</button></div>
        ${c.paste ? `${c.paste.startsWith("lmice server site ") ? `<p><b>On the site device</b>, in a terminal as its admin (lmice installed there; first <code>lmice server site -y</code> made its key): this line writes its tunnel from that key, its firewall (from the tunnel only SSH and the network behind it; nothing new into the tunnel), forwarding with the tunnel's traffic masqueraded onto its network (add <code>--routed</code> when the office router routes the WireGuard network back through it instead), and the account lmice-reader through which the head only reads it. Nothing in it is secret.</p>` : ""}<pre class="mono">${esc(c.paste)}</pre>` : ""}
        <h3>Move a site or a person to another location</h3><p class="muted">Its route rules follow: what it reached at the old location it no longer reaches. Its key and address stay; a person's tunnel then carries the new location's sites (the lines come back below).</p>
        <div class="toolbar"><select id="serverMemberMoveName">${d.members.filter((m) => !m.admin).map((m) => `<option value="${esc(m.name)}">${esc(m.name)}${m.location ? ` (${esc(m.location)})` : ""}</option>`).join("")}</select><input id="serverMemberMoveLocation" placeholder="location, or none"><button data-server-member-move="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Move…</button></div>
        <p><b>A phone:</b> <code>lmice server members add NAME --phone [--location WORD] -d ${esc(d.device)}</code> in your own terminal. Its key is made on the server and shown once as a QR code for the WireGuard app, so never here.</p></div>`;
    }

    // `lmice describe --device D` (ADR 0105): everything about one machine,
    // read live from it; the text is lmice's own, shown as is.
    function describePanel() {
      const d = state.describe;
      if (!d) return "";
      return `<h3>${esc(d.device)}, described</h3>${d.text ? `<pre class="detail">${esc(d.text)}</pre><p class="muted">The same as <code>lmice describe --device ${esc(d.device)}</code>; <code>--part NAME</code> shows one part, <code>--format json</code> every field.</p>` : `<p class="muted" role="status">${esc(d.message)}</p>`}`;
    }

    // `lmice tweaks --device D` (ADR 0112): what was changed on the machine
    // beyond a stock install, why, and what nobody explained yet; Explain
    // records one (`lmice tweaks note`).
    function tweaksPanel() {
      const t = state.tweaks;
      if (!t) return "";
      const machines = t.data?.machines || [];
      if (!machines.length) return `<h3>${esc(t.device)}: tweaks</h3><p class="muted" role="status">${esc(t.message)}</p>`;
      // A WSL device answers twice: its Linux, then the Windows it runs on
      // (DEVICE/windows, ADR 0122); both are recorded in the device's file.
      let open = "";
      let n = 0;
      const sections = machines.map((m) => {
        const title = m.windows && m.machine.endsWith("/windows") ? `${m.machine.slice(0, -8)}: its Windows` : m.machine;
        if (m.state !== "ok") return `<h4>${esc(title)}</h4><p class="muted">${esc(m.state)}: ${esc(m.error || "")}</p>`;
        const unreasoned = m.tweaks.filter((x) => !x.why).length;
        const rows = m.tweaks.map((x) => {
          // Gone is what was looked at and is not there; an item lmice could
          // not look at is not gone (it said "gone" for those before).
          const gone = (x.items || []).filter((i) => i.checked && !i.present).map((i) => `${i.kind} ${i.item}`);
          const lost = x.not_kept_on_rebuild || [];
          return `<tr><td><strong>${esc(x.name)}</strong>${x.since ? `<br><span class="muted">since ${esc(x.since)}</span>` : ""}</td><td>${esc(x.what)}<br><span class="${x.why ? "" : "muted"}">why: ${esc(x.why || "not recorded")}</span>${x.source ? `<br><span class="muted">source: ${esc(x.source)}</span>` : ""}</td><td>${gone.length ? `${pill("warn")} gone: ${gone.map(esc).join(", ")}` : `${pill("ok")} ${(x.items || []).length} item(s) there`}${lost.length ? `<br><span class="muted">a rebuild would come back without: ${lost.map(esc).join(", ")}</span>` : ""}${(x.acts_on || []).length ? `<br>acts on: ${x.acts_on.map(esc).join(", ")}` : ""}</td></tr>`;
        }).join("");
        // lmice tweaks groups them by the name they share, else by folder; a
        // group's box ticks all of it (what belongs together, never why).
        const sizes = {};
        m.unexplained.forEach((c) => { sizes[c.group || ""] = (sizes[c.group || ""] || 0) + 1; });
        const list = m.unexplained.map((c, i) => {
          // A Windows change is recorded as a windows item, KIND:ITEM as it
          // reads (spaces and \ kept: it never goes through a shell); a
          // Linux one as one word, a space becoming * ("/opt/Grok*Bot").
          const value = m.windows ? `windows:${c.kind}:${c.item}` : `${c.kind === "file" ? "path" : c.kind}:${c.item.replace(/ /g, "*")}`;
          const group = `${m.machine} ${c.group || ""}`;
          const head = c.group && (i === 0 || m.unexplained[i - 1].group !== c.group) ? `<li><label><input type="checkbox" data-tweak-group="${esc(group)}"> <strong>${esc(c.group)}</strong> <span class="muted">(${sizes[c.group]})</span></label></li>` : "";
          n++;
          return `${head}<li><label><input type="checkbox" data-tweak-item="${esc(value)}" data-group="${esc(group)}" id="tweakItem${n}"> ${esc(c.kind)} <code>${esc(c.item)}</code>${c.detail ? ` <span class="muted">(${esc(personText(c.detail))})</span>` : ""}${(c.acts_on || []).length ? ` ${pill("warn")} acts on: ${c.acts_on.map(esc).join(", ")}` : ""}</label></li>`;
        }).join("");
        if (list) open += `<li><strong>${esc(title)}</strong><ul class="plain">${list}</ul></li>`;
        // Units a person added that act on others (restart units, take the
        // network down ...): the ones nobody explained are Attention warnings.
        const actors = (m.actors || []).map((a) => `<li>${pill(a.explained ? "ok" : "warn")} ${esc(personText(a.title))}<br><span class="muted">${esc(personText(a.detail))}</span>${a.explained ? "" : `<br><span class="muted">${esc(personText(a.fix))}</span>`}</li>`).join("");
        // Files an installer (an integration) put on the machine from a copy kept
        // there: one that differs, or whose copy is gone, is an Attention
        // warning with both ways back; lmice never picks one.
        const copies = m.installed_copies || [];
        const sameCopies = copies.filter((c) => c.state === "same").length;
        const copyRows = copies.filter((c) => c.state !== "same").map((c) => c.warn
          ? `<li>${pill("warn")} ${esc(personText(c.title))}<br><span class="muted">${esc(personText(c.detail))}</span><br><span class="muted">${esc(personText(c.fix))}</span></li>`
          : `<li>${esc(c.state)}: <code>${esc(c.installed)}</code> <span class="muted">(from <code>${esc(c.source)}</code>)</span></li>`).join("");
        const unchecked = (m.installed_copies_unchecked || []).map((u) => `<li>${pill("unknown")} could not check: ${esc(u)}</li>`).join("");
        const copiesHtml = copies.length || unchecked ? `<h4>Installed copies</h4>${copies.length ? `<p>${copies.length} file(s) installed from a copy on the machine, ${sameCopies} the same as that copy (by SHA-256).</p>` : ""}${copyRows || unchecked ? `<ul class="plain">${copyRows}${unchecked}</ul>` : ""}` : "";
        const software = m.windows ? `${m.packages_asked_for} programs installed (software, not tweaks)` : `${m.packages_asked_for} packages asked for by name (kept by setup)`;
        const intune = m.intune_enrolled ? `<p>${pill("ok")} Intune manages this Windows: ${(m.owned || {}).Intune || 0} setting(s) are Intune's${(m.intune_areas || []).length ? ` (${m.intune_areas.map(esc).join(", ")})` : ""}. Change them in Intune; lmice shows them.</p>` : "";
        return `<h4>${esc(title)}</h4><p>${m.tweaks.length} tweak(s), ${unreasoned} without a recorded reason; ${m.unexplained.length} change(s) from a stock install nobody explained; ${software}.</p>${intune}
          ${copiesHtml}
          ${actors ? `<h4>Units that act on others</h4><ul class="plain">${actors}</ul>` : ""}
          ${rows ? `<table><tr><th>Tweak</th><th>What and why</th><th>On the machine</th></tr>${rows}</table>` : ""}`;
      }).join("");
      const form = open ? `<div class="panel"><h4>Explain what you tick</h4><p class="muted">Group the changes that belong together under one name and say what they do and why. A reason nobody knows stays empty: never guess one.</p>
        <p><label>Name <input id="tweakName" placeholder="broadcom-wifi" pattern="[A-Za-z0-9_.][A-Za-z0-9_.\-]{0,63}" maxlength="64"></label> <span class="muted">a new name starts a tweak; an existing one gets the ticked items added</span></p>
        <p><label>What it does <input id="tweakWhat" size="80"></label></p>
        <p><label>Why <input id="tweakWhy" size="80" placeholder="leave empty when nobody knows (a reason already recorded stays)"></label></p>
        <ul class="plain">${open}</ul>
        <button data-tweak-note="${esc(t.device)}" type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Record…</button> <span id="tweakMessage" class="muted"></span></div>` : "";
      const file = machines.find((m) => m.file)?.file || "";
      return `<h3>${esc(t.device)}: tweaks</h3>${sections}${form}
        <p class="muted">The same as <code>lmice tweaks --device ${esc(t.device)}</code>; the file is <code>${esc(file)}</code>, in git.</p>`;
    }

    // `lmice uninstall -n --device D`: what lmice put on a machine (its
    // jobs, programs, links, the SSH keys it let in, its settings) and what
    // the removal would take off, keep or leave. Read-only: the removal is
    // a command run at the machine itself, never a button here.
    function addedPanel() {
      const a = state.added;
      if (!a) return "";
      const r = a.data;
      if (!r) return `<h3>${esc(a.device)}: what lmice added</h3><p class="muted" role="status">${esc(a.message)}</p>`;
      if (r.nothing) return `<h3>${esc(a.device)}: what lmice added</h3><p>${esc(personText(r.summary))}.</p>`;
      const rows = (r.items || []).map((i) => `<tr><td>${esc(i.kind)}</td><td><code>${esc(i.what)}</code>${i.detail ? `<br><span class="muted">${esc(personText(i.detail))}</span>` : ""}</td><td>${esc(i.state)}</td></tr>`).join("");
      return `<h3>${esc(a.device)}: what lmice added</h3><p>${esc(personText(r.summary))}.</p>
        <div class="scroll"><table><thead><tr><th>Kind</th><th>What</th><th>lmice uninstall would</th></tr></thead><tbody>${rows}</tbody></table></div>
        ${r.root_command ? `<p>lmice's root helper goes with one command, as root: <code>${esc(r.root_command)}</code></p>` : ""}
        ${r.kept ? `<p class="muted">What is kept goes into <code>${esc(r.kept)}</code>; it can be deleted later with <code>${esc(r.delete_kept)}</code>.</p>` : ""}
        <p class="muted">Nothing here changes the machine. To take lmice off it, at that machine: <code>${esc(r.removal)}</code> (<code>lmice uninstall -n</code> shows this same list there).</p>`;
    }

    function loadAdded(device) {
      if (isDeviceReadOnly(device)) {
        state.added = { device, message: `${device} is a read-only node (lmice-reader): checking what lmice added requires full SSH access and is not supported here.` };
        openDevicePanel("added");
        return;
      }
      state.added = { device, message: "reading the machine (a few seconds)…" };
      openDevicePanel("added");
      api(`/v1/linuxmice/uninstall-plan?device=${encodeURIComponent(device)}&refresh=1`)
        .then((view) => { if (!view.data || view.data.error) throw viewError(view); if (state.added?.device === device) state.added.data = view.data; })
        .catch((error) => { if (state.added?.device === device) state.added.message = `failed: ${error.message}`; })
        .finally(() => drawDevicePanel());
    }

    function loadTweaks(device, quiet = false) {
      state.tweaks = { device, message: "reading the machine (about 5 to 15 seconds)…" };
      openDevicePanel("tweaks", !quiet);
      api(`/v1/linuxmice/tweaks?device=${encodeURIComponent(device)}&refresh=1`)
        .then((view) => { if (!view.data || view.data.error) throw viewError(view); if (state.tweaks?.device === device) state.tweaks.data = view.data; })
        .catch((error) => { if (state.tweaks?.device === device) state.tweaks.message = `failed: ${error.message}`; })
        .finally(() => drawDevicePanel());
    }

    // device-panel:begin (read by pagescript_test.go through node)
    // A device's answer (Describe, Tweaks, What lmice added, What fills
    // it?, Lid and sleep, Comes back by itself?) opens in one slot under
    // the table, scrolled into view with the focus on it, the newest in
    // place of the one before. Only that slot is drawn again, as the answer
    // lands: the page around it, its open sections and their loaders stay
    // as they are (redrawing the page put the answer 59,000 px below the
    // button on a phone and restarted every section's loader).
    const DEVICE_PANELS = { describe: () => describePanel(), tweaks: () => tweaksPanel(), added: () => addedPanel(), disk: () => diskPanel(), power: () => powerPanel(), recover: () => recoverPanel() };
    function devicePanelHtml() {
      const html = DEVICE_PANELS[state.devicePanel]?.() || "";
      return html ? `<section class="dev-panel" tabindex="-1" aria-label="The answer">${html}<p><button type="button" data-panel-close>Close</button></p></section>` : "";
    }
    function drawDevicePanel() {
      const slot = $("devicePanel");
      if (!slot) return slot;
      // The answer that lands keeps the focus its slot had.
      const focused = slot.contains?.(document.activeElement);
      slot.innerHTML = devicePanelHtml();
      if (focused) slot.querySelector(".dev-panel")?.focus({ preventScroll: true });
      return slot;
    }
    function openDevicePanel(kind, look = true) {
      state.devicePanel = kind;
      const box = drawDevicePanel()?.querySelector(".dev-panel");
      if (!box || !look) return;
      box.scrollIntoView({ block: "start" });
      box.focus({ preventScroll: true });
    }
    // device-panel:end
