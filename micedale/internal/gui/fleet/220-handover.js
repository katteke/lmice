// Handover page: lmice handover -o json; ticks shows lmice's `backticks` as code.

    function renderHandover(data) {
      const list = data.handovers || [];
      if (!list.length) {
        $("view").innerHTML = `<div class="panel"><p>No handover declared. Name one in <code>${esc(data.settings)}</code>, for example:</p><pre class="mono panel">[[handover]]\nname = "work-laptop"\nto = "the employer's laptop (outside the fleet)"\ndevices = ["server1", "laptop"]\npaths = ["~/Documents/work"]\nafter = ["remove the work browser profile"]</pre></div>`;
        return;
      }
      const canChange = state.caps?.actions_enabled;
      $("view").innerHTML = list.map((h) => {
        const rows = h.devices.map((d) => {
          const actions = [];
          if (d.verdict === "not-received" && d.missing) actions.push(jobButton("Pack…", "handover-pack", `lmice handover pack ${h.name} --device ${d.device}`, "Writes what the receiver does not have yet to ~/handover on that device: files.tar, SHA256SUMS and a README.txt for the receiver. For a large first package, use the CLI with --to a USB stick.", { id: h.name, device: d.device }));
          if (d.verdict === "ready-to-clear") actions.push(jobButton("Clear…", "handover-clear", `lmice handover clear ${h.name} --device ${d.device}`, "The receiver has every file and commit. This moves the paths aside to ~/.local/share/linuxmice/retired on that device; nothing is deleted yet.", { id: h.name, device: d.device }, "danger"));
          const extras = (d.extras || []).filter((e) => ["present", "refused", "unknown"].includes(e.state));
          if (d.verdict === "cleared" || (["nothing-here", "found-elsewhere"].includes(d.verdict) && extras.some((e) => e.state === "present" && !e.result))) actions.push(jobButton("Delete for good…", "handover-purge", `lmice handover purge ${h.name} --device ${d.device}`, "Deletes the moved-aside copies, the packages, the handover's state and the extras listed for that device (folders, Docker containers and volumes, Forgejo repositories). One refused extra stops it before anything is deleted. This cannot be undone.", { id: h.name, device: d.device }, "danger"));
          const junk = d.junk_by ? `<br><span class="muted">Rebuildable junk left out by ${esc(d.junk_by)}${d.junk_left_out ? `: ${d.junk_left_out}, such as ${(d.junk_sample || []).slice(0, 3).map((p) => `<code>${esc(p)}</code>`).join(", ")}` : ""}</span>` : "";
          const most = (d.biggest || []).length ? `<br><span class="muted">Most files: ${d.biggest.map((f) => `<code>${esc(f.path)}</code> (${f.files})`).join(", ")}</span>` : "";
          const counts = d.files ? `${d.files} file(s), ${bytes(d.bytes)}<br><span class="muted">${d.received} received · ${d.sent} packed, not confirmed · ${d.missing} neither · ${d.repositories} repositories</span>${junk}${most}` : "";
          const sample = (d.missing_sample || []).slice(0, 5).map((p) => esc(p)).concat((d.commits_missing || []).slice(0, 3).map((c) => `commit ${esc(c)}`)).join("<br>");
          const extraLines = extras.map((e) => `${e.result ? esc(e.result) : ({ present: "purge deletes", refused: "purge refuses", unknown: "purge cannot check" })[e.state]} ${esc(e.kind)} <code>${esc(e.name)}</code>${e.detail ? ` <span class="muted">${esc(personText(e.detail))}</span>` : ""}`).join("<br>");
          const settingLines = (d.settings || []).map((m) => `${m.result ? esc(m.result) : (m.repository.startsWith("~/") ? "clear and purge remove" : "purge removes")} the settings line <code>${esc(m.text)}</code> <span class="muted">${esc(m.file)}:${m.line}</span>`).join("<br>");
          // lmice handover find: the markers outside the paths, status ran it too.
          const foundLines = (d.found || []).slice(0, 20).map((f) => `found ${esc(f.kind)} <code>${esc(f.path)}</code>${f.kind === "archive" ? ` <span class="muted">${f.count} entries, such as ${esc(f.sample)}</span>` : f.sample ? ` <span class="muted">${esc(f.sample)}</span>` : ""}`).concat((d.found || []).length > 20 ? [`<span class="muted">and ${d.found.length - 20} more: <code>lmice handover find ${esc(h.name)} -d ${esc(d.device)}</code></span>`] : []).join("<br>");
          return `<tr><td><b>${esc(d.device)}</b></td><td>${pill(d.verdict)}</td><td class="detail">${counts}</td><td class="detail">${esc(personText(d.detail))}${foundLines ? `<br>${foundLines}` : ""}${sample ? `<br><span class="mono muted">${sample}</span>` : ""}${d.packs?.length ? `<br><span class="muted">${d.packs.length} package(s), newest <code>${esc(d.packs[d.packs.length - 1].dir)}</code></span>` : ""}${extraLines ? `<br>${extraLines}` : ""}${settingLines ? `<br>${settingLines}` : ""}${d.result ? `<br><em>${esc(d.result)}</em>` : ""}</td><td>${actions.join(" ")}</td></tr>`;
        }).join("");
        const purge = h.purge || {};
        const declared = [["folders", purge.folders], ["containers", purge.containers], ["volumes", purge.volumes], ["Forgejo", purge.forgejo]].filter(([, list]) => list?.length).map(([what, list]) => `${what} ${list.map((x) => `<code>${esc(x)}</code>`).join(" ")}`).join(" · ");
        return `<div class="panel" style="margin-bottom:16px"><h3>${esc(h.name)} → ${esc(h.to || "a device outside the fleet")}</h3>${handoverPaths(h.paths)}${declared ? `<p class="muted">Purge also deletes, where it is: ${declared}</p>` : ""}<p class="muted">${h.markers?.length ? `Searched for outside the paths (names, archives, units, crontabs, Docker): ${h.markers.map((m) => `<code>${esc(m)}</code>`).join(" ")}${h.keep?.length ? `; left alone: ${h.keep.map((k) => `<code>${esc(k)}</code>`).join(" ")}` : ""}` : `No markers: nothing outside the paths is searched. Add <code>markers = ["WORD"]</code> to this handover in handover.toml.`}</p>
          <div class="scroll"><table><thead><tr><th>Device</th><th>Verdict</th><th>Files</th><th>Detail</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
          <div class="toolbar"><input id="receipt-${esc(h.name)}" aria-label="Receipt file from the receiver" placeholder="~/Downloads/receipt.txt" style="min-width:18em"><button data-handover-receipt="${esc(h.name)}" type="button" ${canChange ? "" : "disabled"}>Add the receiver's receipt…</button> <button data-handover-checklist="${esc(h.name)}" type="button" ${canChange ? "" : "disabled"}>Checklist for the receiver…</button> <span id="checklist-${esc(h.name)}" class="muted"></span></div>
          ${h.after?.length ? `<h3>By hand, once a device is cleared</h3><ul>${h.after.map((step) => `<li>${esc(step)}</li>`).join("")}</ul>` : ""}</div>`;
      }).join("") + `<p class="muted">A file counts as received when its content is in the receiver's receipt, wherever the receiver keeps it; a repository when every commit that is on no remote is in one. The package's README.txt tells the receiver (a person or its AI agent) how to unpack, check and make the receipt. Clear only moves aside; delete for good is a separate step. <code>lmice handover</code> · <code>lmice handover pack NAME --to DIR</code> · <code>lmice handover receipt NAME FILE</code> · <code>lmice handover checklist NAME</code></p>`;
    }

    // handover-paths:begin (read by pagescript_test.go through node)
    // A handover's paths as a list, one a line: a few open, many behind a
    // disclosure with their count (a long run of paths on one line widened
    // a phone's page to 1000 px).
    function handoverPaths(paths = []) {
      const items = `<ul class="paths">${paths.map((p) => `<li><code>${esc(p)}</code></li>`).join("")}</ul>`;
      return paths.length > 5 ? `<details class="paths"><summary>${paths.length} paths handed over</summary>${items}</details>` : items;
    }
    // handover-paths:end
    // lmice writes commands in `backticks`; show them as code.
    function ticks(text) { return esc(text).replace(/`([^`]+)`/g, "<code>$1</code>"); }
