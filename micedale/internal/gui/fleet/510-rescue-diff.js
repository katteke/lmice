// Recovery page (lmice rescue status -o json) and the diff dialog (lmice fleet diff).

    function renderRescue(data) {
      const host = data.host || state.caps?.device || "this node";
      $("cards").innerHTML = `<div class="card"><strong>${esc(host)} ${pill(data.summary.state)}</strong><span>${data.summary.ok} ok · ${data.summary.warnings} warnings · ${data.summary.critical} critical · ${data.summary.unknown} unknown</span></div>`;
      const group = (title, checks) => `<h3>${esc(title)}</h3><div class="scroll"><table><tbody>${checks.map((c) => `<tr><td>${pill(c.state)}</td><td>${esc(c.label)}</td><td class="detail">${esc(personText(c.detail))}</td></tr>`).join("")}</tbody></table></div>`;
      const s = data.source_survival;
      $("view").innerHTML = group("Access routes", data.access_routes) + group("Critical services", data.critical_services) + group("Backups", data.backups) +
        `<h3>Source survival</h3><p>${pill(s.state)} ${s.total_repositories} repos · ${s.cloud_remote_repositories} on a cloud remote · ${s.local_or_forge_repositories} local/forge only · ${s.repositories_without_remotes} without a remote</p>` +
        (data.recommendations.length ? `<h3>Recommendations</h3><ul>${data.recommendations.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : "") +
        `<p class="muted">Health covers ${esc(host)}. Its checks assume a Linux server with systemd; on Windows and macOS most of them read "unknown".</p>`;
    }

    function openDiff(location) {
      const devices = (state.views.map?.data?.devices || []).filter((d) => d.collected).map((d) => d.device);
      if (devices.length < 2) return;
      state.location = location;
      const local = state.views.map.data.local_device;
      const first = devices.includes(local) ? local : devices[0];
      const second = devices.find((d) => d !== first);
      $("diffA").innerHTML = devices.map((d) => `<option ${d === first ? "selected" : ""}>${esc(d)}</option>`).join("");
      $("diffB").innerHTML = devices.map((d) => `<option ${d === second ? "selected" : ""}>${esc(d)}</option>`).join("");
      $("diffPatch").checked = false;
      $("diffTitle").textContent = location;
      $("diffBody").innerHTML = "";
      $("diffDialog").showModal();
      runDiff();
    }
    async function runDiff() {
      const a = $("diffA").value, b = $("diffB").value;
      if (a === b) { $("diffBody").innerHTML = `<div class="empty">Pick two different devices.</div>`; return; }
      $("diffBody").innerHTML = `<div class="empty">comparing ${esc(a)} and ${esc(b)}…</div>`;
      try {
        const patch = $("diffPatch").checked ? "&patch=1" : "";
        const view = await api(`/v1/linuxmice/diff?location=${encodeURIComponent(state.location)}&a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}${patch}`);
        $("diffBody").innerHTML = `<div class="meta">${meta(view)}</div>` + (view.data ? renderDiff(view.data) : failBox("The comparison", viewError(view), "diff"));
      } catch (error) {
        $("diffBody").innerHTML = failBox("The comparison", error, "diff");
      }
    }
    function renderDiff(d) {
      let html = `<p>${pill(d.relation.code)} ${esc(d.relation.detail)}</p>`;
      if (d.repository) {
        html += d.repository.sides.map((s) => `<h3>${esc(s.device)}</h3>` + (!s.present ? `<p class="muted">not present</p>` :
          `<p class="mono">${esc(s.path || "")} · ${esc(s.branch || "detached")} ${esc((s.head || "").slice(0, 10))}${s.upstream ? ` · ${esc(s.upstream)} +${s.upstream_ahead}/-${s.upstream_behind}` : ""}</p>` +
          (s.commits_only_here?.length ? `<p><strong>${s.commits_only_here_count} commit${s.commits_only_here_count === 1 ? "" : "s"} only here</strong></p><pre class="mono">${s.commits_only_here.map((c) => `${esc(c.id.slice(0, 10))} ${esc(c.subject)}`).join("\n")}</pre>` : "") +
          (s.dirty_files?.length ? `<p><strong>Uncommitted (${s.dirty_entries})</strong></p><pre class="mono">${s.dirty_files.map((f) => `${esc(f.status)} ${esc(f.path)}`).join("\n")}</pre>` : "") +
          (s.stashes?.length ? `<p><strong>Stashes</strong></p><pre class="mono">${s.stashes.map(esc).join("\n")}</pre>` : "") +
          (s.patch ? `<p><strong>Changes${s.patch_truncated ? " (truncated)" : ""}</strong></p><pre class="mono panel">${esc(s.patch)}</pre>` : "") +
          (s.patch_withheld?.length ? `<p class="muted">withheld (secrets): ${esc(s.patch_withheld.join(", "))}</p>` : "") +
          (s.probe_error ? `<p class="muted">${esc(s.probe_error)}</p>` : ""))).join("");
      }
      if (d.folder) {
        html += `<p class="muted">${d.folder.identical_count} identical, ${d.folder.differing_count} differing</p>`;
        html += d.folder.sides.map((s) => `<h3>${esc(s.device)}: ${s.only_here_count} only here</h3>` + (s.only_here?.length ? `<pre class="mono">${s.only_here.map((f) => `${esc(f.path)}  ${bytes(f.size)}`).join("\n")}</pre>` : "")).join("");
        if (d.folder.differing?.length) html += `<h3>Differing</h3><pre class="mono">${d.folder.differing.map((f) => `${esc(f.path)}  newer on ${esc(f.newer_on || "?")}`).join("\n")}</pre>`;
      }
      return html;
    }
