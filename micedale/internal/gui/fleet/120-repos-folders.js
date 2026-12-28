// Repositories and Folders pages: lmice workspace map -o json.
    function deviceCards(data) {
      $("cards").innerHTML = offLast(data.devices, (d) => stateOff(d.status)).map((d) => `<div class="card"><strong>${esc(d.device)}${d.local ? " (this node)" : ""} ${pill(d.status)}</strong><span>${d.collected ? `${d.repositories} repos · ${d.files} files · ${bytes(d.bytes)}` : esc(personText(d.detail))}</span></div>`).join("");
    }
    function verdictOptions(codes) {
      const select = $("verdict");
      const current = select.value;
      select.innerHTML = `<option value="">All verdicts</option><option value="!same">Needs a look (not same)</option>` + Object.entries(codes).map(([code, n]) => `<option value="${esc(code)}">${esc(code)} (${n})</option>`).join("");
      select.value = [...select.options].some((o) => o.value === current) ? current : "!same";
    }

    function renderRepos(data) {
      deviceCards(data);
      verdictOptions(data.counts.repository_verdicts);
      const devices = data.devices.filter((d) => d.collected).map((d) => d.device);
      const text = filterText();
      const rows = data.repositories.filter((r) => verdictFilter(r.verdict.code) && (!text || `${r.name} ${r.checkouts.map((c) => c.path).join(" ")}`.toLowerCase().includes(text)));
      const cell = (repo, device) => {
        const c = repo.checkouts.find((x) => x.device === device);
        if (!c) return `<td class="muted">—</td>`;
        if (c.error) return `<td class="mono" title="${esc(c.error)}">error</td>`;
        const marks = [c.dirty_entries ? `*${c.dirty_entries}` : "", c.stash_entries ? `s${c.stash_entries}` : "", c.local_only_commits ? `+${c.local_only_commits}` : ""].filter(Boolean).join(" ");
        return `<td class="mono" title="${esc(c.path)}">${esc(c.branch || "detached")} ${esc(c.head_short || "")} <span style="color:var(--warn)">${esc(marks)}</span></td>`;
      };
      $("view").innerHTML = rows.length ? `<div class="scroll"><table><thead><tr><th>Repository</th><th>Verdict</th>${devices.map((d) => `<th>${esc(d)}</th>`).join("")}<th>Detail</th></tr></thead><tbody>${rows.map((r) => `<tr class="clickable" data-location="${esc(r.checkouts[0]?.path || "")}"><td class="name" title="${esc(r.name)}">${esc(r.name)}</td><td>${pill(r.verdict.code)}</td>${devices.map((d) => cell(r, d)).join("")}<td class="detail">${esc(r.verdict.detail)}</td></tr>`).join("")}</tbody></table></div><p class="muted">*N uncommitted · sN stashes · +N commits on no remote. Click a row to compare two devices.</p>` : `<div class="empty">Nothing matches.</div>`;
    }

    function renderFolders(data) {
      deviceCards(data);
      verdictOptions(data.counts.folder_verdicts);
      const devices = data.devices.filter((d) => d.collected).map((d) => d.device);
      const text = filterText();
      const rows = data.folders.filter((f) => verdictFilter(f.verdict.code) && (!text || f.path.toLowerCase().includes(text)));
      const cell = (folder, device) => {
        const d = folder.devices.find((x) => x.device === device);
        if (!d || !d.present) return `<td class="muted">—</td>`;
        if (folder.is_repository) return `<td class="muted">repo</td>`;
        return `<td>${d.files} files · ${bytes(d.bytes)}${d.repositories ? ` · ${d.repositories} repos` : ""}</td>`;
      };
      $("view").innerHTML = rows.length ? `<div class="scroll"><table><thead><tr><th>Folder</th><th>Verdict</th>${devices.map((d) => `<th>${esc(d)}</th>`).join("")}<th>Detail</th></tr></thead><tbody>${rows.map((f) => `<tr class="clickable" data-location="${esc(f.path)}"><td class="mono name" title="${esc(f.path)}">${esc(f.path)}</td><td>${pill(f.verdict.code)}</td>${devices.map((d) => cell(f, d)).join("")}<td class="detail">${esc(f.verdict.detail)}</td></tr>`).join("")}</tbody></table></div><p class="muted">Files inside Git checkouts are counted under Repositories. Click a row to compare two devices.</p>` : `<div class="empty">Nothing matches.</div>`;
    }

