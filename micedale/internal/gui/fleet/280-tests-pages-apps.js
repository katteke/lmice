// Tests, Pages and Apps pages: lmice tests, lmice pages and lmice app list -o json.

    // tests-state:begin (read by pagescript_test.go through node)
    // A run's state: notice is lmice's exit 4 (something to read, such as
    // a docs page past its re-check), a warning and never a failure.
    function testsStateCell(state) {
      const level = state === "passed" ? "ok" : state === "flaky" || state === "notice" ? "warn" : "failed";
      return `${pill(level)} <span class="muted">${esc(state)}</span>`;
    }
    // tests-state:end
    function renderTests(data) {
      const when = data.ran_at ? new Date(data.ran_at * 1000).toLocaleString() : "never";
      $("cards").innerHTML = `<div class="card"><strong>Last run</strong><span>${esc(when)}</span></div>`;
      $("view").innerHTML = `<div class="scroll"><table><thead><tr><th>Repository</th><th>State</th><th>Commit</th><th>Took</th></tr></thead><tbody>${(data.results || []).map((r) => `<tr><td><b>${esc(r.name)}</b></td><td>${testsStateCell(r.state)}</td><td class="mono">${esc(r.commit || "")}</td><td>${r.seconds || 0} s</td></tr>${r.state !== "passed" && r.tail ? `<tr><td colspan="4"><pre class="detail">${esc(r.tail.slice(-3000))}</pre></td></tr>` : ""}`).join("")}</tbody></table></div>
        <div class="panel">${jobButton("Run the tests now…", "tests-run", "lmice tests run", "Fast-forwards clean checkouts and runs each repository's tests; this can take a few minutes.")}<p><code>lmice tests</code> · the nightly run is on the Schedules page</p></div>`;
    }

    // lmice pages (ADR 0129): each declared page with its copy's age, and
    // the copy itself in an <iframe sandbox> (no scripts, an opaque origin)
    // from /v1/pages/NAME, which serves a declared page's copy only.
    function renderPages(d) {
      const pages = d.pages || [];
      const age = (h) => h >= 48 ? `${Math.round(h / 24)} days` : `${Math.round(h)} h`;
      const size = bytes;
      const look = (s) => s === "ok" ? "ok" : (s === "failed" || s === "invalid") ? "failed" : "warn";
      $("cards").innerHTML = `<div class="card"><strong>Pages</strong><span>${pages.length} declared · the daily copy is ${pill(d.schedule === "on" ? "on" : "off")}</span></div>`;
      if (!pages.length) {
        $("view").innerHTML = `<div class="empty">No page is declared. Add a <code>[[page]]</code> to the fleet file with name, title, from = "DEVICE:/path.html", stale_days and fetch_at (UTC); <code>lmice help pages</code> shows them.</div>`;
        return;
      }
      const rows = pages.map((p) => `<tr><td><b>${esc(p.title || p.name)}</b><br><span class="muted mono">${esc(p.name)}</span></td><td>${esc(p.device)}<br><span class="muted mono">${esc(p.path)}</span></td><td>${p.copy ? `${age(p.age_hours)} old · ${size(p.bytes)}<br><span class="muted">copied ${esc(p.fetched_at)}</span>` : "no copy yet"}</td><td>${pill(look(p.state))} <span class="muted">${esc(p.state)}</span>${p.last_error ? `<br><span class="detail">${esc(p.last_error)}</span>` : ""}</td><td>${p.state === "invalid" ? "" : jobButton("Copy now…", "pages-fetch", `lmice pages fetch ${p.name}`, `Copies ${p.path} from ${p.device} here (at most 5 MiB); the copy before is kept.`, { id: p.name })}</td></tr>`).join("");
      const frames = pages.filter((p) => p.copy).map((p) => `<div class="panel"><h3>${esc(p.title || p.name)} <span class="muted">${esc(p.device)} · ${age(p.age_hours)} old</span></h3><iframe class="page-frame" sandbox="" src="/v1/pages/${encodeURIComponent(p.name)}" title="${esc(p.title || p.name)}" loading="lazy" referrerpolicy="no-referrer"></iframe></div>`).join("");
      $("view").innerHTML = `<div class="scroll"><table><thead><tr><th>Page</th><th>From</th><th>Copy</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>${frames}
        <div class="panel">${jobButton("Copy every page now…", "pages-fetch", "lmice pages fetch", "Copies every declared page here (at most 5 MiB each); the copy before is kept.")}<p><code>lmice pages</code> · the daily copy is on the Schedules page (<code>lmice pages schedule on</code>)</p></div>`;
    }

    function renderApps(data) {
      const apps = data.data?.applications || [];
      $("cards").innerHTML = "";
      $("view").innerHTML = (apps.length ? `<div class="scroll"><table><thead><tr><th>App</th><th>Version</th><th>What it is</th><th></th></tr></thead><tbody>${apps.map((a) => `<tr><td><b>${esc(a.display_name)}</b><br><span class="muted mono">${esc(a.id)}</span></td><td>${esc(a.version)}</td><td class="detail">${esc(personText(a.summary))}</td><td>${jobButton("Update…", "app-update", `lmice app update ${a.id}`, "Rebuilds it through its privacy overlay; if the health check fails, the running release stays.", { id: a.id })}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty">No apps in this machine's catalog.</div>`) +
        `<div class="panel"><p>Newer stable releases are built by Upkeep. <code>lmice app list</code> · <code>lmice app update ID</code></p></div>`;
    }
