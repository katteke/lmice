// Advisories page, its form and runner: lmice cve -o json.

    // Advisories: which device still runs a kernel below the version Ubuntu or Debian names as fixed for a CVE, and what Debian ships (lmice cve).
    function renderCveForm(force) {
      $("cards").innerHTML = "";
      $("meta").textContent = "";
      $("view").innerHTML = `<div class="panel"><div class="toolbar"><input id="cveId" placeholder="CVE-YYYY-NNNNN, GHSA-… or its GitHub page" value="${esc(state.cveId || "")}" style="min-width:22em"><button class="primary" id="cveGo" type="button">Check every device</button><span class="muted" id="cveMessage" role="status"></span></div>
        <p class="muted">Empty: the CVEs <code>attention.toml</code> watches (<code>cve = [...]</code>). Ubuntu's and Debian's trackers give the fixed version per release; each device answers with the kernel it runs, its release and the newest kernel on disk, and, when the advisory names other packages (a library such as brotli), which of them it has installed at which version: one line per package, the worst decides. What <code>lmice deps</code> finds in an app's own packages (npm, PyPI, Go, crates.io) for the same CVE is a line too. The Debian column is what Debian ships: a Debian device's own release, or for an Ubuntu device Debian's stable release, so "Debian has the fix and Ubuntu doesn't" shows here. <code>lmice cve CVE-ID</code></p>
        <p class="muted">Another id (GHSA, GO, PYSEC …) checks every device's own packages instead: <code>lmice deps --advisory ID</code>. A GitHub advisory's page (<code>https://github.com/OWNER/REPO/security/advisories/GHSA-…</code>) also works when GitHub has not yet reviewed it into its database, so it is in no list lmice reads: lmice reads it from the repository and keeps judging it on every run.</p></div><div id="cveResult"></div>`;
      $("view").insertAdjacentHTML("beforeend", `<div id="eolResult"></div><div id="hardenResult"></div><div id="rootUseResult"></div><div id="rootResult"></div>`);
      loadRootUse();
      loadEol();
      loadHarden();
      loadRoot();
      $("cveGo").addEventListener("click", () => runCve(true));
      $("cveId").addEventListener("keydown", (e) => { if (e.key === "Enter") runCve(true); });
      if (state.cveResult && !force) showCve(state.cveResult); else runCve(false);
    }

    async function runCve(explicit) {
      const typed = ($("cveId").value || "").trim();
      // Any other advisory (GHSA, GO, PYSEC ..., or a GitHub advisory's
      // page) is one for every device's own packages: lmice deps --advisory.
      if (typed && !/^CVE-/i.test(typed)) {
        state.cveId = typed;
        $("cveMessage").textContent = "reading every device's packages…";
        try {
          const view = await api(`/v1/linuxmice/advisory?id=${encodeURIComponent(typed)}&refresh=1`);
          if (view.error) throw viewError(view);
          $("cards").innerHTML = ""; showAdvisory(view.data, typed); $("cveMessage").textContent = "";
        } catch (error) { $("cveMessage").textContent = `failed: ${error.message}`; $("cveResult").innerHTML = ""; }
        return;
      }
      state.cveId = typed.toUpperCase();
      $("cveMessage").textContent = "reading the tracker and every device…";
      try {
        // Opening the page shows the last answer at once (it is made again
        // behind it); Check asks for a fresh one.
        const view = await api(`/v1/linuxmice/cve?${new URLSearchParams(Object.assign(state.cveId ? { id: state.cveId } : {}, explicit ? { refresh: "1" } : {}))}`);
        if (view.error) throw viewError(view);
        state.cveResult = view.data; showCve(view.data); $("cveMessage").textContent = "";
      } catch (error) { $("cveMessage").textContent = explicit ? `failed: ${error.message}` : error.message; $("cveResult").innerHTML = ""; }
    }

    function renderCve(data) { showCve(data); }

    // lmice deps --advisory: the versions one advisory names, per device and
    // place; a GitHub advisory OSV has not got yet is named with its page.
    function showAdvisory(d, asked) {
      const rows = [], away = [];
      for (const dev of d.devices || []) {
        if (dev.status !== "ok") { away.push(`${dev.device} (${dev.status})`); continue; }
        for (const f of dev.findings || []) {
          if (f.rule === "unread") { rows.push(`<tr><td><b>${esc(dev.device)}</b></td><td>${pill("unread")}</td><td colspan="3" class="detail">${esc(f.detail || f.title || "")}</td></tr>`); continue; }
          rows.push(`<tr><td><b>${esc(dev.device)}</b></td><td>${pill(f.severity)}</td><td class="mono name">${esc(f.ecosystem)} ${esc(f.package)} ${esc(f.version)}<br><span class="muted">${(f.where || []).map(esc).join("<br>")}</span></td><td>${esc(f.fixed || "no fix named yet")}</td><td class="mono detail">${esc(f.fix || "")}</td></tr>`);
        }
      }
      const kept = (d.kept_advisories || []).map((k) => `<p class="muted">${esc(k.id)} (${esc((k.packages || []).join(", "))}) read from <a href="${esc(httpURL(k.url))}" target="_blank" rel="noopener">${esc(k.url)}</a> on ${esc(k.read)}: ${k.in_osv ? "in OSV's lists now, judged from there" : "not in OSV's lists yet, judged from this copy on every run"}.</p>`).join("");
      const table = rows.length ? `<div class="scroll"><table><thead><tr><th>Device</th><th>State</th><th>Package and where</th><th>Fixed in</th><th>Fix</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : `<div class="empty">No device has a version this advisory names.</div>`;
      const id = (asked.match(/GHSA(-[0-9a-z]{4}){3}/i) || [asked])[0];
      $("cveResult").innerHTML = `<div class="panel"><h3>${esc(id)} in every device's own packages</h3>${kept}${table}${away.length ? `<p class="muted">Not read: ${esc(away.join(", "))}</p>` : ""}<p class="muted"><code>lmice deps --fleet --advisory ${esc(asked)}</code></p></div>`;
    }
