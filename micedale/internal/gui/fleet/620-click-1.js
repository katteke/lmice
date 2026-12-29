// The page-wide click handler, part 1 (continues in 630): diff, move, upkeep, steps, fixes, sign-in, sso, flows, holds, drills.
    $("view").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-location]");
      if (row && row.dataset.location) { openDiff(row.dataset.location); return; }
      const plan = event.target.closest("button[data-plan]");
      if (plan) { runMoveJob(plan.dataset.plan); return; }
      const execute = event.target.closest("button[data-execute]");
      if (execute) {
        const m = state.move;
        const command = {
          "execute-sync": `lmice workspace sync ${m.a} ${m.b} --format json -y`,
          "execute-switch": `lmice workspace switch ${m.b} --from ${m.a} --format json -y`,
          "execute-carry": `lmice workspace carry -d ${m.a} --to ${m.b} --format json -y`,
        }[execute.dataset.execute];
        const note = execute.dataset.execute === "execute-switch"
          ? `Nothing is deleted. Uncommitted work moves to ${m.b}; ${m.a}'s copy of each moved checkout is saved under refs/lmice/switched/ (git stash apply restores it).`
          : "Nothing is deleted; replaced files are archived first, and the result is checked again afterwards.";
        askConfirm(command, note, () => runMoveJob(execute.dataset.execute));
        return;
      }
      if (event.target.closest("button[data-upkeep]")) {
        askConfirm("lmice upkeep --yes --format json", "Updates outdated tools from clean checkouts, rebuilds apps with a newer upstream release, and removes build output unused for 14 days on every device. Builds can take several minutes (an app rebuild about ten).", async () => {
          $("meta").textContent = "running upkeep on every device (builds can take several minutes)…";
          try {
            const job = await startJob({ kind: "execute-upkeep" });
            state.views.upkeep = job.view;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          render();
        });
        return;
      }
      // A reminder's button goes to the page that does it, at its section.
      const openPage = event.target.closest("button[data-open-page]");
      if (openPage) {
        const targetTab = openPage.dataset.openPage.split("/")[0];
        if (openPage.dataset.opsPick && targetTab) {
          state.opsDevice = opsChosen[targetTab] = openPage.dataset.opsPick;
        }
        if (PAGES[targetTab]) setTab(openPage.dataset.openPage);
        return;
      }
      // A step's button (lmice steps): its job, with what the person sees
      // meanwhile (a dialog or a window on that device's screen); then the
      // list is read again, and the step goes once its fact says done.
      const stepButton = event.target.closest("button[data-step-job]");
      if (stepButton) {
        const n = Number(stepButton.dataset.stepJob), a = state.stepJobs?.[n];
        if (!a) return;
        askConfirm(a.command, a.note, async () => {
          const message = $(`stepMessage-${n}`);
          stepButton.disabled = true;
          if (message) message.textContent = `running${a.device ? ` on ${a.device}` : ""}… ${a.note}`;
          let said = "";
          try {
            const job = await startJob({ kind: a.kind, id: a.id || "", device: a.device || "" });
            const d = job.view?.data;
            said = job.state === "done" ? "done" : `not done: ${d?.error?.message || job.view?.error || (job.view?.output || "").trim().split("\n").pop() || job.state}`;
          } catch (error) { said = `not done: ${error.message}`; }
          if (message) message.textContent = said;
          stepButton.disabled = false;
          state.views.attention = null;
          setTimeout(() => { if (state.tab === "attention") load(true); }, 1500);
        });
        return;
      }
      const fix = event.target.closest("button[data-fix]");
      if (fix) {
        const { fix: kind, id, device, label, title } = fix.dataset;
        const command = ATT_FIX_COMMANDS[kind]?.(id, device);
        if (!command) return;
        const note = {
          "server-update": "Installs the pending updates on the server, detached, and waits for them (a few minutes). Services may restart briefly.",
          "server-reboot": "Restarts the server and waits until it answers again (about a minute of downtime).",
          "backups-pull": "Fetches missing backup copies and checks them.",
          "clean-emergency": "Clears rebuildable build output (Rust targets, the Go cache, node_modules, tool caches), oldest first, until the larger of 20 GB and 15% of the disk is free. What changed in the last 30 minutes and agent worktrees at work stay; builds recreate the rest. The 5-minute disk check (where it is on) and the 30-minute check do this on their own.",
          "agents-desktop-on": "Re-applies the agent desktops' firewall and checks it from inside.",
          "org-fix": id === "screen-lock" ? "Turns the screen lock on (the screen locks when idle and asks for the password)." : "Installs unattended-upgrades and turns automatic security updates on (the old setting is kept as a backup).",
          "service-restart": `Starts ${id} on ${device} again (a container is started, a unit restarted). If it stopped on purpose, leave it and say so instead, as the fix says. The restart is in lmice changes.`,
          "deps-fix": "The smallest move that brings the fixed version on that device, without the 14-day wait: a global tool installed again, a Python user package, a container's newer official image read inside before it runs. The old version is kept to go back to, each change is a tweak of the device and in the change log, and the device is read again afterwards. What needs root or belongs to a project is only named; a container's later major version only from the deps section's own button.",
          "vpn-off": `Stops the VPN on ${device} and keeps its files: the internet goes the direct way again, without the VPN; the tailnet and this page stay. lmice vpn on -d ${device} brings it back.`,
        }[kind];
        askConfirm(command, `${title}: ${note}`, async () => {
          $("meta").textContent = `${label.toLowerCase()}…`;
          let said = "";
          try {
            const job = await startJob({ kind, id, device });
            const d = job.view?.data;
            if (d && d.success === false) $("meta").textContent = `${label} did not finish cleanly: ${d.output || d.detail || ""}`;
            // deps fix says per finding whether it is fixed, and what a
            // person still does (a Windows PC's restart); that line stays
            // once the page is drawn again.
            if (kind === "deps-fix") said = d?.error ? `not fixed: ${d.error.message}` : [...(d?.devices || []).flatMap((x) => (x.results || []).map((r) => `${r.finding}: ${r.outcome}`)), ...(d?.devices || []).flatMap((x) => (x.steps || []).filter((st) => st.follow_up).map((st) => `${x.device}, still to do: ${st.follow_up}`))].join("; ") || job.view?.error || "nothing to fix";
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          state.views.changes = null;
          if (kind === "deps-fix") state.depsHtml = null;
          await load(true);
          if (said) $("meta").textContent = said;
        });
        return;
      }
      // The code is typed from the waiting browser or extension, never
      // taken from the row (a look-alike row would otherwise be one click).
      const typedButton = event.target.closest("button[data-signin-allow-typed]");
      if (typedButton) {
        const code = (typedButton.parentElement.querySelector("input[data-signin-typed-code]")?.value || "").trim();
        if (!code) { typedButton.textContent = "type the code first"; return; }
        typedButton.disabled = true;
        api("/v1/session/approve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) })
          .then(() => { typedButton.textContent = "Allowed"; setTimeout(loadBrowsers, 1500); })
          .catch((error) => { typedButton.disabled = false; typedButton.textContent = `not allowed: ${error.message}`; });
        return;
      }
      if (event.target.closest("button[data-signin-refresh]")) { loadBrowsers(); return; }
      if (event.target.closest("button[data-signin-out]")) {
        fetch("/auth/signout", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: "{}" })
          .then(() => window.location.assign("/signin"));
        return;
      }
      if (event.target.closest("button[data-signin-others]")) {
        askConfirm("lmice signin end-others", "Every browser but this one has to sign in again.", async () => {
          const r = await api("/v1/session/end-others", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
          loadBrowsers();
          return `${r.signed_out} browser(s) signed out`;
        });
        return;
      }
      const identityButton = event.target.closest("button[data-identity]");
      if (identityButton) {
        const { identity: action, email } = identityButton.dataset;
        const box = document.getElementById(`identitySecret-${email}`);
        const run = async () => {
          try {
            const r = await identityAction(action, email);
            if (action === "authenticator-on") {
              box.innerHTML = `<div class="panel"><p><b>Add this to your authenticator app now.</b> It is shown only this once, in this browser only.</p>
                ${(r.qr || []).length ? `<div class="qr-box">${qrSvg(r.qr, "QR code for your authenticator app")}</div><p>Scan it with the authenticator app.</p>` : ""}
                <p>On this phone: <a href="${esc(r.link)}">open in the authenticator app</a>. Or type this key (time-based, 6 digits): <code class="secret">${esc(r.values[0])}</code></p>
                <div class="toolbar"><input id="identityCode" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="code the app shows"><button class="primary" data-identity-confirm="${esc(email)}" type="button">Turn it on</button><span class="muted" id="identityMessage" role="status">Until you confirm, sign-in works as before.</span></div></div>`;
            } else if (action === "recovery-codes") {
              box.innerHTML = `<div class="panel"><p><b>Your new recovery codes.</b> Shown only this once: put them in your password manager. The old unused ones no longer work.</p><pre class="secret">${r.values.map(esc).join("\n")}</pre></div>`;
            } else { box.innerHTML = `<p>${esc(r.detail || "done")}</p>`; state.views.identity = null; load(true); }
          } catch (error) { box.innerHTML = `<p>failed: ${esc(error.message)}</p>`; }
        };
        if (action === "authenticator-on") run();
        else askConfirm(action === "recovery-codes" ? `lmice identity recovery-codes --user ${email}` : `lmice identity authenticator off --user ${email}`, action === "recovery-codes" ? "Makes new recovery codes; your unused old ones stop working." : "A password alone signs in again.", run);
        return;
      }
      const confirmButton = event.target.closest("button[data-identity-confirm]");
      if (confirmButton) {
        const email = confirmButton.dataset.identityConfirm;
        $("identityMessage").textContent = "checking…";
        identityAction("authenticator-confirm", email, $("identityCode").value.trim())
          .then(async (r) => {
            $("identityMessage").textContent = r.detail || "on";
            // The recovery codes follow at once, shown once, kept on the
            // page until "saved them" is ticked and Done pressed.
            const codes = await identityAction("recovery-codes", email);
            document.getElementById(`identitySecret-${email}`).innerHTML = `<div class="panel"><p>${pill("on")} <b>The authenticator app is on.</b> Now your recovery codes: each signs in once without the phone. Shown only this once: put them in your password manager.</p><pre class="secret">${codes.values.map(esc).join("\n")}</pre>
              <div class="toolbar"><label><input type="checkbox" data-codes-saved> I saved them</label><button class="primary" data-codes-done="${esc(email)}" type="button" disabled>Done</button></div></div>`;
            state.views.identity = null;
          })
          .catch((error) => { $("identityMessage").textContent = `not on: ${error.message}`; });
        return;
      }
      const codesDone = event.target.closest("button[data-codes-done]");
      if (codesDone) {
        document.getElementById(`identitySecret-${codesDone.dataset.codesDone}`).innerHTML = "";
        load(true);
        return;
      }
      const eye = event.target.closest(".pw-field button.eye");
      if (eye) {
        const input = eye.parentElement.querySelector("input");
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        eye.setAttribute("aria-pressed", String(show));
        eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
        input.focus();
        return;
      }
      if (event.target.closest("button[data-remember-save]")) {
        const hours = Number($("rememberHours").value);
        askConfirm(`lmice identity remember --hours ${hours}`, hours === 0 ? "New sign-ins last the default 8 hours." : `New sign-ins last ${hoursText(hours)}${hours > 8 ? " for an account with the authenticator app on (8 hours without it)" : ""}; sign-ins that run keep their end.`, async () => {
          $("rememberMessage").textContent = "saving…";
          try { const r = await identityAction("remember", "", "", { hours }); $("rememberMessage").textContent = r.detail || "saved"; state.views.identity = null; setTimeout(() => load(true), 1500); } catch (error) { $("rememberMessage").textContent = `not saved: ${error.message}`; }
        });
        return;
      }
      // lmice sso gui: micedale restarts under its own job, so the page
      // asks /v1/session until the password sign-in is on.
      if (event.target.closest("button[data-sso-gui]")) {
        askConfirm("lmice sso gui -y", "Registers this GUI (client micedale) at this device's sign-in service with the addresses it is reached at, writes its secret into micedale's settings without showing it (the file kept as .bak first), sets the other sign-in lines, records a tweak and restarts micedale. This page catches up when it is back.", async () => {
          const message = $("guiSigninMessage");
          message.textContent = "turning it on… micedale restarts";
          let failed = "";
          try {
            const job = await startJob({ kind: "sso-gui" });
            if (job.state !== "done") failed = (job.view?.data?.said || []).find((line) => line.startsWith("FAILED")) || job.view?.error || "failed";
          } catch (_) { /* micedale restarted under the job */ }
          if (failed) { message.textContent = failed; return; }
          for (let i = 0; i < 30; i++) {
            await new Promise((resolve) => setTimeout(resolve, 2000));
            try { if ((await api("/v1/session")).password) { loadBrowsers(); return; } } catch (_) { /* not back yet */ }
          }
          message.textContent = "micedale is not back with its password sign-in on: lmice services logs micedale";
        });
        return;
      }
      const ssoButton = event.target.closest("button[data-sso]");
      if (ssoButton) {
        const { sso: action, id, name, url } = ssoButton.dataset;
        const message = $(`ssoMessage-${id}`), result = $(`ssoResult-${id}`);
        askConfirm(`lmice sso ${action} ${id}`, action === "switch"
          ? `Builds and tests ${name}'s Go version, stops it, registers it with the sign-in service (its secret goes into its settings without being shown), comments out its password line, copies its data into the Go store, starts the Go build and gives it ${url}. A few minutes.`
          : `Stops ${name}, puts its Rust build and its own password back, comments out its sign-in settings and starts it again.`, async () => {
          message.textContent = action === "switch" ? "moving… (a few minutes: build, tests, import)" : "going back…";
          result.innerHTML = "";
          try {
            const job = await startJob({ kind: `sso-${action}`, id });
            message.textContent = job.state === "done" ? "done" : "failed: each step below";
            result.innerHTML = ssoSteps(job, id);
          } catch (error) { message.textContent = `failed: ${error.message}`; }
          state.views.identity = null;
          setTimeout(() => { if (state.tab === "identity") loadSSO().then(() => { const box = $(`ssoResult-${id}`); if (box && !box.innerHTML) box.innerHTML = result.innerHTML; }); }, 500);
        });
        return;
      }
      const flowFocus = event.target.closest("[data-flow-focus]");
      if (flowFocus) { state.flowFocus = state.flowFocus === flowFocus.dataset.flowFocus ? "" : flowFocus.dataset.flowFocus; render(); return; }
      if (event.target.closest("[data-changes-clear]")) { state.changesQuery = null; state.changesFound = null; render(); return; }
      const browserAdd = event.target.closest("button[data-browser-add]");
      if (browserAdd) {
        const d = browserAdd.dataset;
        askConfirm(`lmice browsers add ${d.browserAdd} --device ${d.device} --browser ${d.browser} --profile "${d.profile}"`, d.browser === "librewolf" ? `Packs ${d.browserAdd} into LibreWolf "${d.profileName}" on ${d.device} and lets that profile keep extensions Mozilla didn't sign; it is there at LibreWolf's next start.` : `Copies ${d.browserAdd} to a fixed folder on ${d.device} and opens the extensions page of "${d.profileName}" on its screen; you pick the folder there once.`, async () => {
          $("browserResult").innerHTML = `<div class="panel"><p class="muted">working on ${esc(d.device)}…</p></div>`;
          try { showBrowserAdd(await startJob({ kind: "browsers-add", id: d.browserAdd, device: d.device, a: d.browser, b: d.profile })); }
          catch (error) { $("browserResult").innerHTML = `<div class="panel"><p>${pill("failed")} ${esc(error.message)}</p></div>`; }
          state.views.browsers = null;
        });
        return;
      }
      const holdButton = event.target.closest("button[data-hold], button[data-hold-off]");
      if (holdButton) {
        const off = "holdOff" in holdButton.dataset, device = off ? holdButton.dataset.holdOff : holdButton.dataset.hold;
        const length = off ? "" : $(`holdFor-${device}`).value;
        askConfirm(off ? `lmice hold off -d ${device}` : `lmice hold -d ${device} --for ${length}`, off ? "lmice reaches it again; rolls and checks catch up on their next run." : "Until then lmice leaves it alone: no rolls, installs, Attention checks or fleet exec reach it.", async () => {
          try {
            const job = await startJob(off ? { kind: "hold-off", device } : { kind: "hold", device, a: length });
            if (job.state !== "done" || job.view?.data?.error) throw new Error(job.view?.data?.error?.message || job.view?.error || "not done");
            state.views.devices = null;
            await api("/v1/linuxmice/devices?refresh=1").catch(() => {});
            render();
          } catch (error) { holdButton.insertAdjacentText("afterend", ` failed: ${error.message}`); }
        });
        return;
      }
      const drillEnd = event.target.closest("button[data-drill-end]");
      if (drillEnd) {
        const device = drillEnd.dataset.drillEnd;
        askConfirm(`lmice drill end -d ${device}`, `Takes down what the rebuild drill started on ${device}: the services of each integration running there stop and every unit it put in place is disabled, the units, containers, HTTPS sites, firewall rules and serve ports added since the drill's record are taken away, and the restored copies are removed (anything written to them since is lost) with what was in their places before put back. Recorded as the tweak rebuild-drill. Needs passwordless sudo on ${device}.`, async () => {
          const message = $(`drillMessage-${device}`);
          if (message) message.textContent = "working…";
          try {
            const job = await startJob({ kind: "drill-end", device });
            if (job.state !== "done" || job.view?.data?.error) throw new Error(job.view?.data?.error?.message || (job.view?.data?.failed || []).join("; ") || job.view?.error || "not done");
            showDrills(true);
          } catch (error) { if ($(`drillMessage-${device}`)) $(`drillMessage-${device}`).textContent = `not done: ${error.message}`; }
        });
        return;
      }
      if (event.target.closest("button[data-runtimes]")) { loadRuntimes(); return; }
      // lmice router history --since 7d: what the watch kept, summed.
      if (event.target.closest("button[data-router-history]")) {
        const box = $("routerHistory");
        if (!box) return;
        box.innerHTML = `<p class="muted" role="status">reading a week of the watch's files…</p>`;
        api("/v1/linuxmice/routerhistory").then((view) => {
          const h = view.data;
          if (!h || h.error) throw new Error(h?.error?.message || view.error || "no answer");
          const range = (r, unit) => !r ? "-" : r.min === r.max ? `${r.min} ${unit}` : `${r.min}..${r.max} ${unit}`;
          const drops = (h.wan?.drops || []).length;
          const spikes = (h.latency || []).reduce((n, x) => n + (x.spikes_past_router || 0), 0);
          const busy = (h.stations || []).filter((s) => s.band_changes + s.ap_changes + s.joins + s.leaves > 0).sort((a, b) => (b.band_changes + b.ap_changes) - (a.band_changes + a.ap_changes));
          const findings = (h.findings || []).map((f) => `<p>${pill(f.severity)} <b>${esc(personText(f.title))}</b><br><span class="muted">${esc(personText(f.detail))}</span></p>`).join("");
          box.innerHTML = `<p>${esc(h.since)} to ${esc(h.until)}: ${h.samples} samples of ${h.expected_samples} expected${h.failed_samples ? `, ${h.failed_samples} without an answer` : ""}. Internet: ${drops ? `${pill("warn")} ${drops} drop(s)` : "no drops"}; anchor ${esc((h.wan?.bands || []).join("/") || "-")}, RSRP ${range(h.wan?.rsrp_dbm, "dBm")}, SINR ${range(h.wan?.sinr_db, "dB")}. Spikes past the router: ${spikes} in ${(h.latency || []).length} hour(s) measured.</p>${findings}
            ${busy.length ? `<div class="scroll"><table><thead><tr><th>Station</th><th>Band changes</th><th>Access point changes</th><th>Joined / left</th><th>Signal</th></tr></thead><tbody>${busy.map((s) => `<tr><td>${s.name ? `<b>${esc(s.name)}</b>` : `<span class="mono">${esc(s.mac)}</span>`}</td><td>${s.band_changes}</td><td>${s.ap_changes}</td><td>${s.joins} / ${s.leaves}</td><td>${range(s.signal_dbm, "dBm")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">No station changed band or access point, joined or left.</p>`}
            <p class="muted"><code>lmice router history --since 7d</code></p>`;
        }).catch((error) => { box.innerHTML = `${failBox("Router history", error)}`; });
        return;
      }
      const drillKeep = event.target.closest("button[data-drill-keep]");
      if (drillKeep) {
        const device = drillKeep.dataset.drillKeep, why = (document.querySelector(`input[data-drill-why="${CSS.escape(device)}"]`)?.value || "").trim();
        const message = $(`drillMessage-${device}`);
        if (!why) { if (message) message.textContent = "say in one line why it stays"; return; }
        askConfirm(`lmice drill keep -d ${device} --why "${why}" -y`, `The drill's copy on ${device} stays as a standby on purpose, with this reason, so lmice drill no longer counts it as a copy left behind.`, async () => {
          if (message) message.textContent = "working…";
          try {
            const job = await startJob({ kind: "drill-keep", device, a: why });
            if (job.state !== "done" || job.view?.data?.error) throw new Error(job.view?.data?.error?.message || job.view?.error || "not done");
            showDrills(true);
          } catch (error) { if ($(`drillMessage-${device}`)) $(`drillMessage-${device}`).textContent = `not done: ${error.message}`; }
        });
        return;
      }
