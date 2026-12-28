// GitHub copies page: lmice github and github status -o json.
    // github-repos:begin (read by pagescript_test.go through node)
    // A copy's state as lmice github judges it: failed only when its fetch
    // from GitHub or its push to Forgejo failed. Fetched "unchanged" (no
    // push on GitHub since the last copy) is ok; pushed "elsewhere" (its
    // rules keep it out of the Forgejo organization) is neither.
    function githubRepoFailed(r) { return r.fetched === "failed" || r.pushed === "failed"; }
    function githubFetchedCell(v) { return v === "failed" ? pill("failed") : v === "unchanged" ? `${pill("ok")} <span class="muted">unchanged</span>` : v === "ok" ? pill("ok") : pill("unknown") + ` <span class="muted">${esc(v)}</span>`; }
    function githubPushedCell(v) { return !v || v === "-" ? `<span class="muted">-</span>` : v === "failed" ? pill("failed") : v === "ok" ? pill("ok") : v === "elsewhere" ? `<span class="muted" title="its rules keep it out of the Forgejo organization: the copy stays on this device">kept elsewhere</span>` : pill("unknown") + ` <span class="muted">${esc(v)}</span>`; }
    // github-repos:end
    function renderGithub(data) {
      const canChange = state.caps?.actions_enabled;
      const kb = (n) => bytes(n * 1024);
      const when = (t) => t ? new Date(t * 1000).toLocaleString() : "never";
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.device)} ${pill(data.status === "never" || data.status === "unset" ? "unknown" : data.status === "failing" || data.status === "stale" ? "warn" : data.status)}</strong><span>${esc(personText(data.detail))}</span></div>` +
        (data.status === "unset" ? "" : `<div class="card"><strong>${data.repos.length} repositories · ${kb(data.total_kib)}</strong><span>last copied ${esc(when(data.finished))}</span></div><div class="card"><strong>Forgejo</strong><span>${data.forgejo ? `${esc(data.forgejo)}${data.forgejo_ready ? " (private)" : " · waiting for its token"}` : "off: copies stay on this machine"}</span></div>`);
      const failed = (data.repos || []).filter(githubRepoFailed);
      const row = (r) => `<tr><td class="mono">${esc(r.name)}</td><td>${githubFetchedCell(r.fetched)}</td><td>${githubPushedCell(r.pushed)}</td><td>${kb(r.kib)}</td><td class="detail">${esc(personText(r.detail))}</td></tr>`;
      $("view").innerHTML = (data.status === "unset" ? `<div class="empty">${esc(personText(data.detail))}</div>` :
        `${failed.length ? `<h3>Failed</h3>` : ""}<div class="scroll"><table><thead><tr><th>Repository</th><th>From GitHub</th><th>To Forgejo</th><th>Size</th><th>Detail</th></tr></thead><tbody>${(failed.length ? failed : data.repos || []).map(row).join("")}</tbody></table></div>`) +
        `<div class="panel"><p>Every repository of ${esc((data.owners || []).join(", ") || "the owners in github.toml")} is fetched with your own GitHub sign-in into bare copies in <code>~/Mirrors/github</code> on ${esc(data.device)}. Branches deleted on GitHub stay, and every overwritten branch tip stays in the copy's history. ${data.scheduled ? "Copied nightly around 02:30." : "Not scheduled yet."} Code only: issues and pull requests stay on GitHub.</p>
        <button data-github="mirror" type="button" ${canChange && data.status !== "unset" ? "" : "disabled"}>Copy now…</button> ${data.scheduled ? "" : `<button data-github="schedule" type="button" ${canChange && data.status !== "unset" ? "" : "disabled"}>Copy nightly…</button>`}
        <p><code>lmice github</code> · <code>lmice github mirror</code> · <code>lmice github schedule on</code></p></div>` +
        `<div class="panel"><h4>To GitHub</h4><p>The working repositories live on Forgejo (github.toml's <code>[forgejo] work</code> organization): every device fetches and pushes there with its own SSH key. GitHub gets them only from here, when you push: fast-forward only, never forced, and the push check reads every commit first.</p>
        <button data-github-check type="button">Check what goes to GitHub</button><div id="githubPushResult">${state.githubPushHtml || ""}</div>
        <p>Where the fleet file names a GitHub releases repository (<code>github_releases</code>, for a fleet head that cannot reach this Forgejo), publishing never copies to it: the check says which signed release files it lacks, and Copy releases sends only those.</p>
        <p><code>lmice github status</code> · <code>lmice github push REPO -n</code> · <code>lmice github push REPO --branch B -y</code> · <code>lmice github push --all -y</code> · <code>lmice github push --releases -n</code></p></div>`;
    }
    // lmice github status (Go): asked on a click, as it lists Forgejo and
    // GitHub and fetches what differs.
    async function loadGithubPush() {
      const box = $("githubPushResult");
      if (!box) return;
      box.innerHTML = `<p class="muted">Comparing Forgejo's working repositories with GitHub…</p>`;
      try {
        const view = await api("/v1/linuxmice/githubpush?refresh=1");
        if (view.error || !view.data?.schema_version) throw viewError(view);
        const d = view.data;
        const can = state.caps?.actions_enabled ? "" : "disabled";
        const rows = (d.repos || []).filter((r) => r.state !== "same").map((r) => `<tr><td class="mono">${esc(r.name)}</td><td>${pill(r.state === "to-push" ? "warn" : r.state === "error" ? "failed" : r.state === "check" ? "unknown" : "ok")} ${esc(r.state)}</td><td class="detail">${esc(personText(r.detail))}${(r.branches || []).filter((b) => b.state === "ahead" || b.state === "diverged" || b.state === "behind").map((b) => `<div class="mono">${esc(b.name)}: ${b.ahead} on Forgejo only, ${b.behind} on GitHub only</div>`).join("")}</td><td>${r.to_push ? `<button data-github-push="${esc(r.name)}" type="button" ${can}>Push…</button>` : ""}</td></tr>`);
        state.githubPushHtml = `<p>${pill(d.to_push ? "warn" : "ok")} ${esc(personText(d.detail))}</p>` +
          (rows.length ? `<div class="scroll"><table><thead><tr><th>Repository</th><th>State</th><th>Detail</th><th></th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` : "") +
          (d.to_push > 1 ? `<button data-github-push="" type="button" ${can}>Push all…</button>` : "") +
          (d.releases ? `<h4>Releases on GitHub ${esc(d.releases.repo || "")}</h4><p>${pill(d.releases.error ? "failed" : d.releases.to_copy ? "warn" : "ok")} ${esc(d.releases.detail)}</p>` +
            ((d.releases.tools || []).filter((t) => t.state !== "same").map((t) => `<div class="mono">${esc(t.tool)} ${esc(t.version)}: ${(t.missing || []).length} file(s) to copy</div>`).join("")) +
            (d.releases.to_copy ? `<button data-github-releases type="button" ${can}>Copy releases…</button>` : "") : "") +
          ((d.forgejo_only || []).length ? `<p class="muted">Only on Forgejo (no GitHub repository of that name; <code>gh repo create OWNER/NAME --private</code> makes one): ${(d.forgejo_only || []).map(esc).join(", ")}</p>` : "") +
          ((d.kept_off || []).length ? `<p class="muted">Only on Forgejo, kept off GitHub by their rules: ${d.kept_off.map(esc).join(", ")}</p>` : "") +
          `<p id="githubPushMessage" class="muted" role="status"></p>`;
        box.innerHTML = state.githubPushHtml;
      } catch (error) {
        box.innerHTML = `<p>${pill("failed")} ${esc(error.message)}</p>`;
      }
    }
