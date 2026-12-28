// Browsers page: lmice browsers --fleet -o json.

    // ---- Browsers ------------------------------------------------------
    const BROWSER_STATE = { installed: "ok", outdated: "warn", elsewhere: "ok", disabled: "warn", missing: "", unsupported: "" };
    function renderBrowsers(data) {
      const q = filterText(), canChange = state.caps?.actions_enabled;
      const catalog = (data.catalog || []).filter((c) => c.status === "ok");
      const rows = [];
      for (const d of offLast(data.devices || [], (x) => stateOff(x.status))) {
        if (d.status !== "ok") {
          rows.push(`<tr${stateOff(d.status) ? ` class="dev-off"` : ""}><td><b>${esc(d.device)}</b></td><td colspan="${catalog.length + 2}" class="detail">${stateOff(d.status) ? pill("offline") : pill("warn")} ${esc(personText(d.detail))}</td></tr>`);
          continue;
        }
        if (!d.browsers.length) rows.push(`<tr><td><b>${esc(d.device)}</b></td><td colspan="${catalog.length + 2}" class="muted">no browser profiles found</td></tr>`);
        for (const b of d.browsers) for (const p of b.profiles) {
          const text = [d.device, b.name, p.name, p.id, ...p.extensions.map((e) => e.name)].join(" ").toLowerCase();
          if (q && !text.includes(q)) continue;
          const cells = catalog.map((c) => {
            const s = (p.catalog || []).find((x) => x.extension === c.name) || { state: "missing" };
            const add = s.state === "missing" || s.state === "outdated"
              ? `<button type="button" data-browser-add="${esc(c.name)}" data-device="${esc(d.device)}" data-browser="${esc(b.id)}" data-profile="${esc(p.id)}" data-profile-name="${esc(p.name)}" ${canChange ? "" : "disabled"}>${s.state === "outdated" ? "Update…" : "Add…"}</button>`
              : "";
            return `<td class="cell" title="${esc(s.detail || "")}">${s.state === "missing" ? `<span class="muted">not in it</span> ` : `${pill(BROWSER_STATE[s.state] ?? "")} <span class="muted">${esc(s.state)}${s.version ? ` ${esc(s.version)}` : ""}</span> `}${add}</td>`;
          }).join("");
          const others = p.extensions.filter((e) => !catalog.some((c) => c.title === e.name));
          rows.push(`<tr><td>${esc(d.device)}</td><td class="pname"><b>${esc(p.name)}</b><br><span class="muted">${esc(b.name)} · ${esc(p.id)}${b.engine === "chromium" && !p.developer_mode ? " · developer mode off" : ""}</span></td>${cells}<td class="detail">${others.length ? others.map((e) => `${esc(e.name)}${e.enabled ? "" : " (off)"}`).join(", ") : "none"}</td></tr>`);
        }
      }
      const staged = (data.devices || []).flatMap((d) => (d.staged || []).map((s) => `${esc(d.device)}: ${esc(s.extension)} ${esc(s.version)}`));
      $("cards").innerHTML = catalog.map((c) => `<div class="card"><strong>${esc(personText(c.title))}</strong><span>${esc(c.name)} ${esc(c.version)} · from ${esc(c.source)}${c.gecko_id ? " · Firefox too" : ""}</span></div>`).join("") +
        (data.catalog || []).filter((c) => c.status !== "ok").map((c) => `<div class="card"><strong>${esc(c.name)}</strong><span>${esc(c.status)}</span></div>`).join("");
      $("view").innerHTML = `<div id="browserResult"></div><div class="scroll"><table class="browser-grid"><thead><tr><th>Device</th><th>Profile</th>${catalog.map((c) => `<th>${esc(personText(c.title))}</th>`).join("")}<th>Other extensions</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>
        <div class="panel"><p><b>Adding</b> copies the extension to a fixed folder on that device and opens the profile's extensions page on its screen. Brave, Chrome and Edge only take an extension from outside their store from you: press <b>Load unpacked</b> and pick the folder shown, once per profile. After that lmice keeps the folder current and the browser loads it from there. LibreWolf needs no click: lmice packs the extension into the profile and it is there at the next start. Mozilla's own Firefox keeps only extensions Mozilla signed, and yours stay private.</p>
        <p>${staged.length ? `Staged copies: ${staged.join(" · ")}. ` : ""}${jobButton("Refresh changed copies…", "browsers-update", "lmice browsers update --fleet", "Copies newer versions of your extensions into the staged folders; browsers load them from there.")}</p>
        <p><b>LinuxMice Passwords</b>: after adding it, open it from the toolbar and connect to this GUI. It shows a code: allow it on the <b>Sign-in</b> page, signed in with your password and authenticator app (<code>lmice signin CODE</code> cannot allow it). To move from another password manager: <code>lmice vault import EXPORT.csv --from proton</code>.</p>
        <p><code>lmice browsers --fleet</code> · <code>lmice browsers add EXT --device D --profile NAME</code> · <code>lmice browsers update</code> · your extensions: <code>~/.config/linuxmice/browsers.toml</code></p></div>`;
    }
    function showBrowserAdd(job) {
      const r = job.view?.data;
      if (!r) { $("browserResult").innerHTML = `<div class="panel"><p>${pill("failed")} ${esc(job.view?.error || "no answer")}</p></div>`; return; }
      $("browserResult").innerHTML = `<div class="panel"><h3>${esc(r.extension)} on ${esc(r.device)}</h3><p>${esc(r.stage?.detail || "")}${r.stage?.path ? ` · folder <code>${esc(r.stage.path)}</code>` : ""}</p>` +
        r.profiles.map((s) => `<p>${pill(s.result === "opened" || s.result === "installed" || s.result === "already" ? "ok" : s.result === "failed" ? "failed" : "warn")} <b>${esc(s.profile_name)}</b> (${esc(s.browser)}): ${esc(personText(s.detail))}</p>${s.next?.length ? `<ol class="next-steps">${s.next.map((n) => `<li>${esc(n)}</li>`).join("")}</ol>` : ""}`).join("") + `</div>`;
    }
