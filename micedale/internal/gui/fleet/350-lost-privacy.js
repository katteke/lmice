// Device sections: lmice lost, signins, egress, privacy, root and rootuse --fleet -o json.

    // lmice lost: devices out of our hands (lost, stolen, at a repair shop),
    // where their tailnet nodes stand, what marking one would do (a dry
    // run that reads every machine's keys), and the two changes, each
    // asked first: mark lost (keys out everywhere, the node removed through
    // the API when the vault has a token, a fleet device held, recorded),
    // and found (the record out; the keys stay out).
    async function loadLost(refresh) {
      const box = $("lostResult");
      if (!box) return;
      try {
        const view = await api(`/v1/linuxmice/lost${refresh ? "?refresh=1" : ""}`);
        if (view.error) throw viewError(view);
        const lost = view.data.lost || [];
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const where = (e) => ({
          online: `${pill("critical")} online now${e.node_now?.endpoint ? ` at ${esc(e.node_now.endpoint)}` : ""}`,
          offline: `${pill("warn")} still on the tailnet, offline <span class="muted">last seen ${esc(e.node_now?.last_seen || "?")}</span>`,
          gone: `${pill("ok")} off the tailnet`,
        })[e.tailnet] || pill("unknown");
        const rows = lost.map((e) => `<tr><td><b>${esc(e.name)}</b><br><span class="muted">since ${esc(e.since)}${e.by ? `, by ${esc(e.by)}` : ""}</span></td>
          <td>${esc(e.why || "")}</td><td>${where(e)}</td>
          <td><button data-lost-plan="${esc(e.name)}" type="button">What is left</button> <button data-lost-found="${esc(e.name)}" type="button" ${can}>Found…</button></td></tr>`).join("");
        box.innerHTML = `<h3>Lost devices</h3><div class="panel"><p class="muted">A device out of our hands (lost, stolen, at a repair shop) is cut off in one step: its SSH keys taken out of every machine lmice reaches (each file kept as .bak), its tailnet node removed (through Tailscale's API when the vault holds a token as <code>VAULT/tailscale-api</code>, else in the admin console, by you), a fleet device held, and Attention says at once when it is on the tailnet again. The accounts it was signed in to are yours to sign it out of. <code>lmice lost</code>, <code>lmice lost NAME -n</code>, <code>lmice lost NAME --why TEXT -y</code>, <code>lmice lost found NAME -y</code></p>
          ${lost.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Why</th><th>Tailnet</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">No device is recorded as lost.</p>`}
          <div class="toolbar"><input id="lostName" placeholder="device or tailnet node"><input id="lostWhy" placeholder="why (at a repair shop, stolen)"><button id="lostPlanButton" type="button">Show the plan</button><button id="lostMarkButton" type="button" ${can}>Mark lost…</button></div>
          <p class="muted" id="lostMessage" role="status"></p><pre class="detail" id="lostAnswer" hidden></pre></div>`;
        const message = (text) => { $("lostMessage").textContent = text; };
        const showPlan = async (name) => {
          const out = $("lostAnswer");
          out.hidden = false;
          out.textContent = `Reading every machine's keys for ${name}…`;
          try {
            const answer = await api(`/v1/linuxmice/lost-plan?device=${encodeURIComponent(name)}&refresh=1`);
            if (answer.error) throw new Error(answer.error);
            const p = answer.data;
            const keys = (p.keys || []).map((k) => `  ${k.device} (${k.user}): ${k.fingerprint} ${k.comment || ""}, ${k.why}`).join("\n") || "  none found on the machines read";
            const skipped = (p.skipped || []).map((s) => `  not read: ${s.device}: ${s.why}`).join("\n");
            const node = p.node ? `${p.node.name} (${p.node.os || "?"}, ${(p.node.addresses || []).join(", ")}), ${p.node.online ? "ONLINE now" : `offline, last seen ${p.node.last_seen || "?"}`}` : "none";
            out.textContent = `${p.name}: ${p.fleet_device ? "a fleet device" : "not a fleet device"}${p.recorded ? `, recorded as lost since ${p.recorded.since}` : ""}\n\nIts tailnet node: ${node}\n  ${p.tailnet.step}\n\nIts SSH keys:\n${keys}${skipped ? "\n" + skipped : ""}${p.hold ? "\n\nHeld from then on (lmice hold)." : ""}\n\nYours, by hand: sign it out of every account it was signed in to:\n${(p.sessions || []).map((s) => "  - " + s).join("\n")}`;
          } catch (error) { out.textContent = `${name}: ${error.message}`; }
        };
        $("lostPlanButton").addEventListener("click", () => {
          const name = $("lostName").value.trim();
          if (!name) { message("name the device or tailnet node first"); return; }
          showPlan(name);
        });
        $("lostMarkButton").addEventListener("click", () => {
          const name = $("lostName").value.trim(), why = $("lostWhy").value.trim();
          if (!name) { message("name the device or tailnet node first"); return; }
          askConfirm(`lmice lost ${name}${why ? ` --why "${why}"` : ""} -y`, "Takes its SSH keys out of every machine lmice reaches (each file kept as .bak), removes its tailnet node when the vault holds a Tailscale API token (else that step is yours, in the admin console), holds a fleet device and records it in lost.toml in the fleet folder. Show the plan first to see each key.", async () => {
            message("marking it lost…");
            try {
              const job = await checkedJob({ kind: "lost", id: name, a: why });
              message(`${name} is marked lost${job.view?.data?.tailnet?.how === "console" && job.view?.data?.node ? `; yours: ${job.view.data.tailnet.step}` : ""}`);
              loadLost(true);
            } catch (error) { message(`not all done: ${error.message}`); }
          });
        });
        box.querySelectorAll("[data-lost-plan]").forEach((b) => b.addEventListener("click", () => showPlan(b.dataset.lostPlan)));
        box.querySelectorAll("[data-lost-found]").forEach((b) => b.addEventListener("click", () => {
          const name = b.dataset.lostFound;
          askConfirm(`lmice lost found ${name} -y`, "Takes its record out of lost.toml and ends its hold. Its keys stay out of every device: it comes back in with lmice fleet join or lmice fleet reach.", async () => {
            message("taking the record out…");
            try {
              await checkedJob({ kind: "lost-found", id: name });
              loadLost(true);
            } catch (error) { message(`failed: ${error.message}`); }
          });
        }));
      } catch (error) {
        box.innerHTML = `${failBox("Lost devices", error)}`;
      }
    }

    // lmice egress: what leaves each device for an outside host, by
    // program, judged against the allow list in the fleet folder. Allow
    // adds a destination (a job, asked first, with the reason typed in the
    // panel); a block is a root step on that device, so the panel shows its
    // command to run there instead of a button.
    // The panel is drawn from lmice privacy's read (renderEgress below), so
    // the devices are sampled once for both panels.
    // lmice signins: the sign-in files of other tools that a third-party
    // program's built files may not name, and the programs allowed one by
    // name. The adapters' build and install checks scan with it.
    async function loadSignins() {
      const box = $("signinsResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/signins");
        if (view.error) throw viewError(view);
        const l = view.data || {};
        const files = (l.files || []).map((f) => `<tr><td class="mono name">${esc(f.path)}</td><td class="mono">${esc(f.id)}</td><td>${esc(f.why)}</td></tr>`).join("");
        const allowed = (l.allow || []).map((a) => `<tr><td><b>${esc(a.program)}</b></td><td class="mono">${esc(a.file)}</td><td>${esc(a.since)}</td><td>${esc(a.why || "no reason given")}</td></tr>`).join("");
        box.innerHTML = `<div class="panel"><h3>Sign-in files kept from third-party programs</h3><p class="muted">A third-party program whose built files name one of these files is refused at its build or install (exit 40), unless it is allowed that file by name below. The list is <code>${esc(l.source || "")}</code>, built into lmice; each adapter's check asks it. <code>lmice signins</code>, <code>lmice signins scan --program NAME PATH</code></p>
          <div class="scroll"><table><thead><tr><th>File</th><th>Id</th><th>What it holds</th></tr></thead><tbody>${files}</tbody></table></div>
          ${allowed ? `<div class="scroll"><table><thead><tr><th>Program</th><th>Allowed file</th><th>Since</th><th>Why</th></tr></thead><tbody>${allowed}</tbody></table></div>` : `<p class="muted">No program is allowed any of them.</p>`}</div>`;
      } catch (error) {
        box.innerHTML = `${failBox("Sign-in files", error)}`;
      }
    }

    function loadEgress(refresh) { return loadPrivacy(refresh); }
    // lmice privacy answers through its integration (components/, ADR
    // 0114): one entry per device, each with its own egress read; the panel
    // takes them together, the list as the device that holds it read it (the
    // others are given it on standard input).
    function egressOf(devices) {
      const read = devices.map((d) => d.egress).filter(Boolean);
      const list = read.find((e) => e.allow_file && e.allow_file !== "(standard input)") || read[0] || {};
      return {
        allow_file: list.allow_file, allowed: list.allowed, deny: list.deny || [], days: list.days,
        devices: devices.map((d) => d.egress ? { ...d.egress, device: d.device } : { device: d.device, status: d.status || "error", detail: d.detail || "" }),
      };
    }
    function renderEgress(r) {
      const box = $("egressResult");
      if (!box) return;
      try {
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const where = (d) => d.name ? `${esc(d.name)} <span class="muted">${esc(d.ip)}:${d.port}</span>` : `${esc(d.ip)}:${d.port}`;
        const program = (x) => (x.program ? esc(x.program) : `<span class="muted">another account's</span>`)
          + (x.path ? `<br><span class="muted">${esc(x.path)}</span>` : "")
          + (x.parent ? `<br><span class="muted">started by ${esc(x.parent)}</span>` : "");
        const rows = (r.devices || []).map((d) => {
          if (d.status !== "ok") return `<tr><td><b>${esc(d.device)}</b></td><td colspan="4" class="muted">not read: ${esc(d.detail || "")}</td></tr>`;
          const dests = (d.destinations || []).map((x) => `<tr><td>${esc(d.device)}</td><td>${program(x)}</td><td>${where(x)}</td>
            <td>${x.denied ? `${pill("critical")} denied: ${esc(x.why || "")}` : x.allowed ? `${pill("ok")} ${esc(x.why || "")}` : `${pill("warn")} not on the list${x.noted ? `<br><span class="muted">noted: ${esc(x.noted)}</span>` : ""}`}</td>
            <td>${x.denied ? `<code>lmice egress block -d ${esc(d.device)} -y</code>` : x.allowed ? "" : `<button type="button" data-egress-allow="${esc(x.name || x.ip)}" data-egress-program="${esc(x.program || "")}" ${can}>Allow…</button> <button type="button" data-egress-note="${esc(x.name || x.ip)}" data-egress-program="${esc(x.program || "")}" ${can}>Note…</button>${x.how === "forward" ? ` <code>lmice egress deny ${esc(x.name)} --why TEXT -y</code>` : ""}`}</td></tr>`).join("");
          const blocked = (d.blocked || []).length ? `<tr><td>${esc(d.device)}</td><td colspan="4" class="muted">blocked here: ${(d.blocked || []).map(esc).join(", ")}</td></tr>` : "";
          return (dests + blocked) || `<tr><td>${esc(d.device)}</td><td colspan="4" class="muted">nothing outside in the last ${r.days || 7} days</td></tr>`;
        }).join("");
        box.innerHTML = `<h3>What leaves the fleet</h3><div class="panel"><p class="muted">Each device samples its own connections to outside hosts (not the LAN or the tailnet) every time Attention runs, and keeps 30 days of them. Each destination is checked against the list (${esc(r.allow_file || "privacy/egress.toml in the fleet folder")}: ${r.allowed || 0} allowed destination(s), ${(r.deny || []).length} denied name(s)); a program talking to a host on neither, or to a denied one, is an Attention warning. Each program shows the executable it ran from and the programs that started it, when its account may read them. Allow it when it is wanted; once you have looked at one and leave it on neither list, Note says what it is, so its next warning carries that (a note allows nothing); a name an app reports to with no setting that stops it goes on the deny list, which <code>lmice egress block -d D -y</code> writes into that device's /etc/hosts (a root step there) and a DNS filter reads as a list (<code>lmice egress deny --hosts</code>). <code>lmice egress --fleet</code>, <code>lmice egress allow HOST --program P --why TEXT -y</code>, <code>lmice egress note HOST --program P --why TEXT -y</code>, <code>lmice egress deny HOST --why TEXT -y</code>, <code>lmice egress block -d D -y</code></p>
          <div class="scroll"><table><thead><tr><th>Device</th><th>Program</th><th>Host</th><th>On the list</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
          <div class="toolbar"><input id="egressWhy" placeholder="why it may leave (for Allow), or what it is (for Note)"></div>
          <p class="muted" id="egressMessage" role="status"></p></div>
          <h3>Watch a device</h3><div class="panel"><p class="muted">A watch samples one device's outside connections every 10 seconds for a while and writes one report on that device: per program the bytes sent and received (Linux counts them; Windows only when the watch runs as administrator), its connections and hosts; a host on no list or a denied one is a finding. One or two minutes run while you wait; an hour or longer is detached: the device's own scheduler (Task Scheduler on Windows) runs it after lmice's call has ended, and Newest report reads it any time. Stop a running watch to get its report early.</p>
          <div class="toolbar"><select id="egressWindowDevice" aria-label="device">${(r.devices || []).map((d) => `<option value="${esc(d.device)}">${esc(d.device)}</option>`).join("")}</select>
            <select id="egressWindowFor" aria-label="how long"><option value="1m">1 min</option><option value="2m">2 min</option><option value="1h">1 hour</option><option value="8h" selected>8 hours (overnight)</option><option value="20h">20 hours</option><option value="off">stop a running watch</option></select>
            <button type="button" id="egressWindowStart" ${can}>Watch…</button> <button type="button" id="egressReportRead">Newest report</button></div>
          <p class="muted" id="egressWindowMessage" role="status"></p><div id="egressReportResult"></div></div>`;
        const watchMessage = (text) => { $("egressWindowMessage").textContent = text; };
        $("egressReportRead").addEventListener("click", () => loadEgressReport($("egressWindowDevice").value));
        $("egressWindowStart").addEventListener("click", () => {
          const device = $("egressWindowDevice").value, span = $("egressWindowFor").value;
          if (!device) { watchMessage("pick a device first"); return; }
          const long = !["1m", "2m"].includes(span);
          if (span === "off") { askConfirm(`lmice egress watch --off -d ${device} -y`, `Stops the watch running on ${device}; it writes its report first.`, async () => {
            watchMessage(`stopping the watch on ${device}…`);
            try { await checkedJob({ kind: "egress-watch", device, a: "off" }); watchMessage(`stopped on ${device}`); loadEgressReport(device); } catch (error) { watchMessage(`failed: ${error.message}`); }
          }); return; }
          askConfirm(`lmice egress watch --for ${span}${long ? " --detach" : ""} -d ${device} -y`, `Samples ${device}'s outside connections every 10 seconds for ${span} and writes the report there (no packet contents, URLs or command lines). Other changes from this page wait until it ends.`, async () => {
            watchMessage(`watching ${device} for ${span}…`);
            try {
              const job = await checkedJob({ kind: "egress-watch", device, a: span });
              watchMessage(long ? `the watch on ${device} runs for ${span} on the device itself; Newest report reads it, Stop ends it early` : `the watch on ${device} ended (${job.view?.data?.ending || "done"})`);
              if (long) return;
              loadEgressReport(device);
            } catch (error) { watchMessage(`failed: ${error.message}`); }
          });
        });
        const message = (text) => { $("egressMessage").textContent = text; };
        box.querySelectorAll("[data-egress-allow], [data-egress-note]").forEach((b) => b.addEventListener("click", () => {
          const verb = b.dataset.egressNote ? "note" : "allow";
          const host = b.dataset.egressNote || b.dataset.egressAllow, prog = b.dataset.egressProgram, why = $("egressWhy").value.trim();
          if (!why) { message(verb === "note" ? "say what it is first, in the box below the table" : "say why it may leave first, in the box below the table"); return; }
          const note = verb === "note"
            ? "Adds a note to the list in the fleet folder (a commit there, pushed by the nightly fleet capture): what this destination is. It allows nothing; Attention keeps warning about it, with the note."
            : "Adds this destination to the allow list in the fleet folder (a commit there, pushed by the nightly fleet capture); Attention stops warning about it.";
          askConfirm(`lmice egress ${verb} ${host}${prog ? ` --program "${prog}"` : ""} --why "${why}" -y`, note, async () => {
            message(verb === "note" ? "noting it…" : "adding it…");
            try {
              await checkedJob({ kind: `egress-${verb}`, id: host, a: why, b: prog });
              loadEgress(true);
            } catch (error) { message(`failed: ${error.message}`); }
          });
        }));
      } catch (error) {
        box.innerHTML = `${failBox("What leaves the fleet", error)}`;
      }
    }

    // lmice egress report: the newest watch's report on one device, per
    // program by bytes sent (sent, received, connections, hosts), and its
    // findings (a host on no list, or a denied one). The bridge answers
    // linuxmice.egress.v1 with that device's report as its one entry.
    async function loadEgressReport(device) {
      const box = $("egressReportResult");
      if (!box || !device) return;
      box.innerHTML = `<p class="muted">Reading ${esc(device)}'s newest watch report…</p>`;
      try {
        const view = await api(`/v1/linuxmice/egress-report?device=${encodeURIComponent(device)}&refresh=1`);
        if (view.error) throw viewError(view);
        const d = (view.data?.devices || [])[0] || view.data || {};
        if (!Array.isArray(d.programs)) throw new Error(d.detail || d.error?.message || "no report");
        const sizes = (n, counted) => counted ? bytes(n) : `<span class="muted">not counted</span>`;
        const programs = d.programs.map((p) => `<tr><td>${p.program ? esc(p.program) : `<span class="muted">another account's</span>`}${(p.paths || []).length ? `<br><span class="muted">${(p.paths || []).map(esc).join("<br>")}</span>` : ""}</td>
          <td>${sizes(p.bytes_sent, p.bytes_counted)}</td><td>${sizes(p.bytes_received, p.bytes_counted)}</td><td>${Number(p.connections || 0)}${p.udp_sockets ? `<br><span class="muted">${Number(p.udp_sockets)} UDP socket(s)</span>` : ""}</td><td>${Number(p.hosts || 0)}</td></tr>`).join("")
          || `<tr><td colspan="5" class="muted">nothing went outside during the watch</td></tr>`;
        const findings = (d.findings || []).map((f) => `<li>${pill(f.rule === "egress-watch-denied" ? "critical" : "warn")} ${esc(personText(f.title))}${f.detail ? `<br><span class="muted">${esc(personText(f.detail))}</span>` : ""}${f.fix ? `<br><code>${esc(personText(f.fix))}</code>` : ""}</li>`).join("");
        box.innerHTML = `<p><b>${esc(d.device || device)}</b>: ${esc(d.started)} to ${esc(d.ended)} (${Number(d.hours || 0).toFixed(1)} h, ${Number(d.samples || 0)} sample(s) every ${Number(d.every_s || 0)} s; ${esc(d.ending || "")}${d.complete ? "" : ", not finished"}). <span class="muted">Bytes: ${esc(d.bytes || "")}${d.note ? `. ${esc(d.note)}` : ""}</span></p>
          <div class="scroll"><table><thead><tr><th>Program</th><th>Sent</th><th>Received</th><th>Connections</th><th>Hosts</th></tr></thead><tbody>${programs}</tbody></table></div>
          ${findings ? `<h4>Findings</h4><ul>${findings}</ul>` : `<p class="muted">No findings: every host was on the list.</p>`}`;
      } catch (error) {
        box.innerHTML = `<p class="muted">${esc(device)}'s watch report: ${esc(error.message)}</p>`;
      }
    }

    // lmice privacy: how private each device is, each item with its state
    // and fix; a fix that needs no root (the coding agents' telemetry, a
    // Mac's Homebrew analytics, DO_NOT_TRACK and the tools' opt-outs in the
    // login environment) is a button, asked first; one that needs root
    // is shown as the person's command on that device.
    // privacy-messages:begin (read by pagefixes_test.go through node)
    function privacySummary(devices) {
      if (!devices.length) return "No devices were checked.";
      const warn = devices.reduce((n, d) => n + (d.warn || 0), 0);
      const unread = devices.filter((d) => d.status !== "ok").length;
      return `${warn ? `${warn} thing(s) to fix.` : unread ? "No warnings from the devices read." : "Nothing to fix."}${unread ? ` ${unread} device(s) could not be read. The check is incomplete.` : ""}`;
    }
    function privacyPlan(job) {
      const view = job?.view, d = view?.data;
      if (job?.state !== "done" || view?.available === false || view?.exit_code > 0 || view?.error || d?.error) return { error: d?.error?.message || view?.error || "The plan failed." };
      if (d?.dry_run === true && typeof d.question === "string" && d.question.trim()) return { question: d.question };
      if (Array.isArray(d?.changed) && d.changed.length === 0) return { unchanged: true, byHand: Array.isArray(d.by_hand) ? d.by_hand : [] };
      return { error: "The plan is unavailable; no change can be approved." };
    }
    // privacy-messages:end
    async function loadPrivacy(refresh) {
      const box = $("privacyResult");
      if (!box) return;
      try {
        const view = await api(`/v1/linuxmice/privacy${refresh ? "?refresh=1" : ""}`);
        if (view.error) throw viewError(view);
        const r = view.data || {};
        renderEgress(egressOf(r.devices || []));
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const rank = { warn: 0, info: 1, ok: 2 };
        const rows = (r.devices || []).map((d) => {
          if (d.status !== "ok") return `<tr><td><b>${esc(d.device)}</b></td><td colspan="3" class="muted">not read: ${esc(d.detail || "")}</td></tr>`;
          return (d.items || []).slice().sort((a, b) => (rank[a.state] ?? 3) - (rank[b.state] ?? 3)).map((it) => {
            const fixWhat = /^\S+ privacy fix (agents|brew|env) /.exec(it.fix || "");
            const fix = !it.fix ? "" : fixWhat && !it.root
              ? `<button type="button" data-privacy-fix="${esc(fixWhat[1])}" data-privacy-device="${esc(d.device)}" ${can}>Fix…</button>`
              : `<code>${esc(personText(it.fix))}</code>${it.root ? ` <span class="muted">(root: yours)</span>` : ""}`;
            return `<tr><td>${esc(d.device)}</td><td>${pill(it.state === "info" ? "unknown" : it.state)}</td><td>${esc(personText(it.title))}${it.detail && it.state !== "ok" ? `<br><span class="muted">${esc(personText(it.detail))}</span>` : ""}</td><td>${fix}</td></tr>`;
          }).join("");
        }).join("");
        box.innerHTML = `<h3>Privacy</h3><div class="panel"><p class="muted">How private each device is: what leaves it, whether an app reached a name on the deny list, the coding agents' telemetry, DO_NOT_TRACK and the tools' opt-outs in the login environment, Tailscale's client logs, whether DNS lookups go encrypted (and through the tailnet's DNS filter), the exit node, package downloads, and that a gaming device keeps its own DNS. ${privacySummary(r.devices || [])} A fix without root is a button; one that needs root is the command to run on that device. <code>lmice privacy --fleet</code>, <code>lmice privacy fix agents -d D -y</code>, <code>lmice privacy fix env -d D -y</code></p>
          <div class="scroll"><table><thead><tr><th>Device</th><th>State</th><th>What</th><th>Fix</th></tr></thead><tbody>${rows}</tbody></table></div>
          <p class="muted" id="privacyMessage" role="status"></p></div>`;
        const message = (text) => { $("privacyMessage").textContent = text; };
        box.querySelectorAll("[data-privacy-fix]").forEach((b) => b.addEventListener("click", async () => {
          const what = b.dataset.privacyFix, device = b.dataset.privacyDevice;
          b.disabled = true;
          message("Reading the plan…");
          try {
            const plan = privacyPlan(await startJob({ kind: "privacy-fix-plan", id: what, device }));
            if (plan.error) { message(`Plan failed: ${plan.error}`); return; }
            if (plan.unchanged) { message(`Nothing to change.${plan.byHand.length ? ` By hand: ${plan.byHand.join("; ")}` : ""}`); return; }
            message("");
            askConfirm(`lmice privacy fix ${what} -d ${device} -y`, plan.question, async () => {
              message("setting it…");
              try {
                await checkedJob({ kind: "privacy-fix", id: what, device });
                loadPrivacy(true);
              } catch (error) { message(`failed: ${error.message}`); }
            });
          } catch (error) { message(`Plan failed: ${error.message}`); }
          finally { b.disabled = false; }
        }));
      } catch (error) {
        box.innerHTML = `${failBox("Privacy", error)}`;
      }
    }

    // lmice rootuse (ADR 0123): which commands sudo ran as root in the last
    // 7 days on every Linux device and server, from a terminal or without
    // one, per program and per unit; program names only. The measurement
    // each phase of ADR 0123 is decided on.
    async function loadRootUse() {
      const box = $("rootUseResult");
      if (!box) return;
      box.innerHTML = `<div class="panel muted">Counting what sudo ran as root on every device…</div>`;
      try {
        const view = await api("/v1/linuxmice/rootuse");
        if (view.error) throw viewError(view);
        const num = (n) => Number(n || 0).toLocaleString("en");
        const counts = (c) => `<td>${num(c.commands)}</td><td>${num(c.no_terminal)}</td><td>${num(c.read)}</td><td>${num(c.change)}</td><td>${num(c.runs)}</td><td>${num(c.unknown)}</td>`;
        const head = `<th>Commands</th><th>No terminal</th><th>Read</th><th>Change</th><th>Runs a program</th><th>Not judged</th>`;
        const rows = [], blocks = [], away = [];
        for (const d of view.data.devices || []) {
          if (d.status !== "ok") { away.push(`${esc(d.device)} (${esc(d.status)}: ${esc(d.detail || "")}${d.fix ? ` <code>${esc(personText(d.fix))}</code>` : ""})`); continue; }
          rows.push(`<tr><td><b>${esc(d.device)}</b> <span class="muted">${d.per_day} a day</span></td>${counts(d)}</tr>`);
          if (!d.commands) continue;
          const programs = (d.programs || []).map((p) => `<tr><td class="mono">${esc(p.program)}${p.inner ? ` &gt; ${esc(p.inner)}` : ""}</td>${counts(p)}<td class="detail">${esc(p.last)}</td></tr>`).join("");
          const units = (d.units || []).map((u) => `<tr><td class="mono">${esc(u.unit)}${u.linuxmice ? ` <span class="pill">lmice</span>` : ""}</td>${counts(u)}</tr>`).join("");
          const refused = (d.refused || []).map((r) => `<li>${num(r.count)}: ${esc(r.program)} by ${esc(r.by)} ${r.terminal ? "from a terminal" : "without a terminal"}, from ${esc(r.unit)}: ${esc(r.reason)} (last ${esc(r.last)})</li>`).join("");
          blocks.push(`<details><summary>${esc(d.device)}: ${num(d.commands)} commands by program and by unit${(d.refused || []).length ? `, ${d.refused.length} refused` : ""}</summary>
            <div class="scroll"><table><thead><tr><th>Program</th>${head}<th>Last</th></tr></thead><tbody>${programs}</tbody></table></div>
            <div class="scroll"><table><thead><tr><th>Ran from (unit)</th>${head}</tr></thead><tbody>${units}</tbody></table></div>
            <p class="muted">By ${(d.by || []).map((c) => `${esc(c.name)} ${num(c.count)}`).join(", ")}; as ${(d.as || []).map((c) => `${esc(c.name)} ${num(c.count)}`).join(", ")}.</p>${refused ? `<p>Refused by sudo:</p><ul>${refused}</ul>` : ""}</details>`);
        }
        box.innerHTML = `<div class="panel"><h3>Root use</h3><p class="muted">Which commands sudo ran as root over the last ${view.data.days} days, counted from sudo's own lines in each machine's journal: from a terminal (a person typing) or without one (a service, a timer, an agent, a probe), whether each reads or changes, and the unit it ran from (lmice's own units marked). Only program names leave a machine, never a command line. This moves off sudo step by step: lmice's reads to a hardened system service, its changing jobs to named system units, agents to their own account without root; these counts decide each step. <code>lmice rootuse --fleet</code></p>
          <div class="scroll"><table><thead><tr><th>Device</th>${head}</tr></thead><tbody>${rows.join("")}</tbody></table></div>${blocks.join("")}${away.length ? `<p class="muted">Not counted: ${away.join("; ")}</p>` : ""}</div>`;
      } catch (error) {
        if ($("rootUseResult")) $("rootUseResult").innerHTML = `${failBox("Root use", error)}`;
      }
    }

    // lmice root (ADR 0108): lmice-root is kept and not installed since ADR
    // 0123, so this is one line: where it is installed, if anywhere.
    async function loadRoot() {
      const box = $("rootResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/root");
        if (view.error) throw viewError(view);
        const installed = (view.data.machines || []).filter((m) => !["not installed", "not Linux", "offline"].includes(m.state));
        box.innerHTML = `<p class="muted">lmice-root is kept and not installed: ${installed.length ? `installed on ${installed.map((m) => `${esc(m.device)} (${esc(m.state)})`).join(", ")}` : "installed on no machine that answered"}. <code>lmice root --fleet</code></p>`;
      } catch (error) {
        if ($("rootResult")) $("rootResult").innerHTML = `${failBox("lmice-root", error)}`;
      }
    }
