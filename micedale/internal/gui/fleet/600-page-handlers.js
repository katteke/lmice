// Event handlers: form submits and the click handlers of Display, Services, Modules, Fleet file, HTTPS and Vault.
    $("view").addEventListener("submit", async (event) => {
      const accountForm = event.target.closest("form[data-identity-account]");
      if (accountForm) {
        event.preventDefault();
        const d = accountForm.dataset, f = new FormData(accountForm), status = accountForm.querySelector("[role=status]");
        const username = String(f.get("username") || "").trim().toLowerCase(), email = String(f.get("email") || "").trim().toLowerCase(), name = String(f.get("name") || "").trim();
        const rename = username !== d.username, other = email !== d.email || name !== d.name;
        if (!rename && !other) { status.textContent = "nothing changed"; return; }
        const commands = [], effects = [];
        if (other) { commands.push(`lmice identity email --user ${d.identityAccount} --new-email ${email}${name ? ` --name "${name}"` : ""}`); effects.push(email !== d.email ? `the email for apps becomes ${email}; ${d.email} keeps signing in` : "the name changes"); }
        if (rename) { commands.push(`lmice identity username --user ${d.identityAccount} --new ${username}`); effects.push(`you sign in as ${username} from now on`); }
        askConfirm(commands.join(" && "), `${effects.join("; ")}. Apps keep knowing you.`, async () => {
          status.textContent = "saving…";
          const post = (action, body) => api(`/v1/linuxmice/identity/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
          try {
            let r = {};
            if (other) r = await post("email", { email: d.identityAccount, new_email: email, name });
            if (rename) r = await post("username", { email: d.identityAccount, new_username: username });
            status.textContent = r.detail || "saved"; state.views.identity = null; setTimeout(() => load(true), 1500);
          } catch (error) { status.textContent = `not saved: ${error.message}`; state.views.identity = null; }
        });
        return;
      }
      if ((state.tab === "org" || state.tab === "changes") && event.target.id === "changesSearch") {
        event.preventDefault();
        const tab = state.tab;
        const f = new FormData(event.target);
        state.changesQuery = { search: String(f.get("search") || "").trim(), since: String(f.get("since") || "") };
        state.changesFound = null;
        render();
        if (!state.changesQuery.search && !state.changesQuery.since) return;
        const params = new URLSearchParams();
        if (state.changesQuery.search) params.set("search", state.changesQuery.search);
        if (state.changesQuery.since) params.set("since", state.changesQuery.since);
        api(`/v1/linuxmice/changes?${params}`).then((v) => { state.changesFound = v; if (state.tab === tab) render(); })
          .catch((error) => { state.changesFound = { data: { changes: [], devices: [] }, error: error.message }; if (state.tab === tab) render(); });
        return;
      }
      if (state.tab === "vault" && event.target.id === "vaultFind") { event.preventDefault(); findForVault(false); return; }
      if (state.tab === "vault" && event.target.id === "vaultClient") { event.preventDefault(); rotateClient(event.target); return; }
      if (state.tab !== "vault" || event.target.id !== "vaultTarget") return;
      event.preventDefault();
      const v = state.vault, f = new FormData(event.target);
      vaultMessage("Adding the place…");
      try {
        await vaultAction("target", { vault: v.which, name: v.editing, device: f.get("device"), file: f.get("file").trim(), key: f.get("key").trim(), restart: f.get("restart").trim() });
        vaultMessage("Added. Press Write it there now to copy the value.");
      } catch (error) { vaultMessage(`Not added: ${error.message}`); return; }
      await loadVault(true); renderVault();
    });
    $("view").addEventListener("change", (event) => {
      const select = event.target.closest("select[data-power]");
      if (!select || state.tab !== "devices") return;
      const device = select.dataset.power, profile = select.value;
      const was = (state.views.health?.data?.devices || []).find((h) => h.device === device)?.power?.profile;
      askConfirm(`lmice power set ${profile} --device ${device}`, profile === "power-saver" ? "Cool and quiet: the processor stays at low clock speeds, so long jobs (builds) take longer. It stays after restarts." : profile === "performance" ? "Full speed whenever there is work: faster, warmer and louder. It stays after restarts." : "The usual middle setting. It stays after restarts.", async () => {
        $("meta").textContent = `setting ${device} to ${profile}…`;
        const job = await startJob({ kind: "power-set", device, id: profile });
        $("meta").textContent = job.state === "done" ? `${device}: power profile ${profile}` : `failed: ${job.view.error || ""}`;
        loadHealth(0);
      });
      // Until it is confirmed and done, the list shows what is set.
      if (was) select.value = was;
    });
    $("view").addEventListener("click", (event) => {
      if (state.tab !== "display") return;
      const b = event.target.closest("button[data-display]");
      if (!b) return;
      const action = b.dataset.display, device = state.opsDevice;
      askConfirm(`lmice display virtual ${action} --device ${device}`, action === "on" ? "The desktop gets a virtual screen (on Linux on a free connector, on Windows the Virtual Display Driver), also after restarts." : "The virtual screen goes away; the files and the driver are kept.", async () => {
        const job = await startJob({ kind: `display-${action}`, device });
        $("opsMessage").textContent = job.state === "done" ? `virtual screen ${action}` : `failed: ${job.view.error || ""}`;
        loadDeviceView("display", true);
      });
    });
    $("view").addEventListener("click", async (event) => {
      if (state.tab !== "services") return;
      const b = event.target.closest("button");
      if (!b) return;
      if (b.dataset.logs) {
        const box = b.closest("details").querySelector("pre");
        box.hidden = false;
        if (isDeviceReadOnly(state.opsDevice)) {
          box.textContent = `${state.opsDevice} is a read-only node (lmice-reader): reading service logs is not supported here.`;
          return;
        }
        box.textContent = "Reading logs…";
        b.disabled = true;
        try {
          const view = await api(`/v1/linuxmice/logs?device=${encodeURIComponent(state.opsDevice)}&name=${encodeURIComponent(b.dataset.logs)}&refresh=1`);
          box.textContent = view.error || view.data?.error?.message || [view.data?.history, view.data?.lines?.join("\n")].filter(Boolean).join("\n") || "No log lines.";
        } catch (error) {
          box.textContent = `Failed to read logs: ${error.message}`;
        } finally { b.disabled = false; }
        return;
      }
      if (b.dataset.restart) {
        const name = b.dataset.restart, device = state.opsDevice;
        askConfirm(`lmice services restart ${name} --device ${device}`, "Stops and starts it; it is unavailable for a moment.", async () => {
          try {
            await checkedJob({ kind: "service-restart", id: name, device });
            if (b.isConnected) loadDeviceView("services", true);
          } catch (error) {
            if (b.isConnected) $("opsMessage").textContent = "Restart failed: " + error.message;
          }
        });
      }
    });
    $("view").addEventListener("click", (event) => {
      if (state.tab !== "modules") return;
      const b = event.target.closest("button[data-module]");
      if (!b) return;
      const id = b.dataset.module, turnOn = b.dataset.moduleOn === "1";
      const run = async () => {
        const job = await startJob({ kind: turnOn ? "module-on" : "module-off", id });
        $("meta").textContent = job.state === "done" ? (turnOn ? `${id} is on` : `${id} is off`) : `failed: ${job.view.error || ""}`;
        state.views.modules = null; load(true); hideOffModules();
      };
      // Switching on asks too, with what it brings, as the command does.
      const m = (state.modulesList || []).find((x) => x.id === id);
      if (turnOn) askConfirm(`lmice modules on ${id}`, m ? `Switched on here, it brings: ${moduleBrings(m).join("; ")}.` : "Its commands, checks, timer and pages come back on this machine.", run);
      else askConfirm(`lmice modules off ${id}`, "Its commands, checks, timer and pages are hidden on this machine. Nothing is deleted; switch it on again any time.", run);
    });
    $("view").addEventListener("click", (event) => {
      if (state.tab !== "fleetfile") return;
      const b = event.target.closest("button");
      if (!b) return;
      if (b.hasAttribute("data-fleet-diff")) { showFleetDrift(); return; }
      const device = b.dataset.fleetApply;
      if (!device && !b.hasAttribute("data-fleet-capture")) return;
      const request = device ? { kind: "fleet-apply", device } : { kind: "fleet-capture" };
      askConfirm(device ? `lmice fleet apply --device ${device}` : "lmice fleet capture --commit",
        device ? "Puts the fleet file's settings back on the machine (the old ones are kept as .bak-fleet-*) and turns on its services, HTTPS sites and timers." : "Copies what every machine runs now into the fleet file, then commits and pushes it.",
        async () => {
          const job = await startJob(request);
          $("fleetMessage").textContent = job.state === "done" ? "done" : `failed: ${job.view.error || ""}`;
          if (device) showFleetDrift();
        });
    });
    $("view").addEventListener("click", (event) => {
      if (state.tab !== "https") return;
      const b = event.target.closest("button");
      if (!b) return;
      const remove = b.dataset.httpsRemove;
      if (b.hasAttribute("data-https-acme-off")) {
        askConfirm("lmice https acme --off", "The Let's Encrypt settings are moved aside; the next apply serves the fleet's own authority's certificate again.", async () => {
          const job = await startJob({ kind: "https-acme-off" });
          $("meta").textContent = job.state === "done" ? "done" : `failed: ${job.view.error || ""}`;
          state.views.https = null; load(true);
        });
        return;
      }
      if (b.hasAttribute("data-https-add")) {
        httpsAddSite($("httpsForm"), askConfirm, async (request) => {
          $("httpsMessage").textContent = "adding…";
          try { const job = await startJob(request); $("httpsMessage").textContent = job.state === "done" ? "added" : `failed: ${job.view.error || ""}`; } catch (error) { $("httpsMessage").textContent = `failed: ${error.message}`; }
          state.views.https = null; load(true);
        }, state.views.https?.data?.host);
        return;
      }
      if (!remove && !b.hasAttribute("data-https-apply")) return;
      const request = remove ? { kind: "https-remove", id: remove } : { kind: "https-apply" };
      askConfirm(remove ? `lmice https remove ${remove}` : "lmice https apply", remove ? "The site stops answering over HTTPS; the service itself is not touched." : "Renews the certificate when due and rewrites the nginx sites from https.toml.", async () => {
        const job = await startJob(request);
        $("meta").textContent = job.state === "done" ? "done" : `failed: ${job.view.error || ""}`;
        state.views.https = null; load(true);
      });
    });
    $("view").addEventListener("click", async (event) => {
      if (state.tab !== "vault") return;
      const v = state.vault, b = event.target.closest("button");
      if (!b) return;
      if (b.dataset.vaultWhich) { v.which = b.dataset.vaultWhich; v.editing = null; v.message = ""; renderVault(); return; }
      if (b.dataset.vaultShow) { showFromVault(b.dataset.vaultShow); return; }
      if (b.dataset.vaultMake !== undefined) {
        const made = makePassphrase(), form = $("vaultProtect");
        for (const name of ["passphrase", "again"]) { form.elements[name].value = made; form.elements[name].type = "text"; }
        vaultMessage("Copy it into your password manager now; it is kept nowhere here.");
        return;
      }
      if (b.dataset.vaultClose !== undefined) {
        try { const r = await vaultAction("close", { vault: v.which }); vaultMessage(r.detail || "Closed."); } catch (error) { vaultMessage(error.message); }
        await loadVault(true); renderVault();
        return;
      }
      if (b.dataset.vaultUse) {
        const e = vaultEntry(b.dataset.name) || {}, use = b.dataset.vaultUse;
        const now = new Set(e.agents_may || []);
        if (now.has(use)) now.delete(use); else now.add(use);
        const apply = async () => {
          vaultMessage("Saving…");
          try { const r = await vaultAction("uses", { vault: v.which, name: b.dataset.name, uses: [...now] }); vaultMessage(r.detail || "Saved."); }
          catch (error) { vaultMessage(`Not saved: ${error.message}`); return; }
          await loadVault(true); renderVault();
        };
        if (use === "run" && now.has("run")) askConfirm(`lmice vault uses ${v.which}/${b.dataset.name} ${[...now].join(",")}`, "Agents may then give this secret to a command, and that command can read it. Web, fill and code never show it.", apply);
        else if (use === "sudo" && now.has("sudo")) askConfirm(`lmice vault uses ${v.which}/${b.dataset.name} ${[...now].join(",")}`, "Agents may then run lmice commands as root on the device whose account this password is (lmice vault sudo). They never see the password, but root can change anything there; Ask me on this login makes each run wait for your Allow.", apply);
        else apply();
        return;
      }
      if (b.dataset.vaultAgents) {
        const policy = b.dataset.vaultAgents;
        askConfirm(`lmice vault agents ${v.which} ${policy}`, policy === "never" ? `Agents can no longer use anything in the ${v.which} vault.` : policy === "ask" ? `Every agent use of the ${v.which} vault waits for your Allow (phone or here).` : `Agents may use the ${v.which} vault as each secret allows.`, async () => {
          try { const r = await vaultAction("agents", { vault: v.which, policy }); vaultMessage(r.detail || "Saved."); } catch (error) { vaultMessage(`Not saved: ${error.message}`); return; }
          await loadVault(true); renderVault();
        });
        return;
      }
      if (b.dataset.vaultPolicy) {
        const [setting, value] = b.dataset.vaultPolicy.split(" ");
        const said = value === "allow"
          ? `When an agent asks to use a test key in the ${v.which} vault (no real money, such as a Stripe test key), it is allowed without asking you; it is still recorded. Live keys and keys lmice does not recognise still ask you.`
          : value === "allow-except-live"
          ? `When an agent asks to use any key in the ${v.which} vault, it is allowed without asking you, unless lmice recognises the key as one that can move real money (a live Stripe key). That includes passwords, tokens and keys lmice does not recognise, and Stripe organisation keys, which can be live. Every use is still recorded.`
          : `Every agent request to use a key in the ${v.which} vault asks you first again (both switches off).`;
        askConfirm(`lmice vault policy ${v.which} ${setting} ${value}`, said, async () => {
          try { const r = await vaultAction("policy", { vault: v.which, setting, value }); vaultMessage(r.detail || "Saved."); } catch (error) { vaultMessage(`Not saved: ${error.message}`); return; }
          await loadVault(true); renderVault();
        });
        return;
      }
      if (b.hasAttribute("data-vault-hide")) { const box = $("vaultShown"); box.hidden = true; box.innerHTML = ""; return; }
      if (b.hasAttribute("data-vault-find-add")) { askConfirm(`lmice vault find ${v.which}/${v.editing} --key ${$("vaultFind").elements.key.value} --add`, "Every settings file found becomes a place this secret is written to when you push or rotate it.", () => findForVault(true)); return; }
      if (b.hasAttribute("data-vault-new")) { v.editing = "new"; v.message = ""; renderVault(); $("vaultForm")?.elements.name.focus(); return; }
      if (b.dataset.vaultEdit) { v.editing = b.dataset.vaultEdit; v.message = ""; renderVault(); $("vaultEditor")?.scrollIntoView({ block: "nearest" }); return; }
      if (b.hasAttribute("data-vault-close")) { v.editing = null; renderVault(); return; }
      if (b.hasAttribute("data-vault-generate")) {
        const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!";
        const random = crypto.getRandomValues(new Uint32Array(22));
        $("vaultForm").elements.password.value = Array.from(random, (n) => alphabet[n % alphabet.length]).join("");
        vaultMessage("Generated a 22-character password. It stays hidden; saving stores it.");
        return;
      }
      if (b.dataset.vaultCopy) { copyFromVault("password", b.dataset.vaultCopy); return; }
      if (b.dataset.vaultCode) { copyFromVault("code", b.dataset.vaultCode); return; }
      if (b.dataset.vaultCopyUser) { copyFromVault("user", b.dataset.vaultCopyUser); return; }
      if (b.dataset.vaultDecide) {
        try { await vaultAction("decide", { id: b.dataset.id, answer: b.dataset.vaultDecide }); vaultMessage("Answered."); } catch (error) { vaultMessage(`Not answered: ${error.message}`); }
        loadVault(true);
        return;
      }
      if (b.dataset.vaultUntarget) {
        const [device, file] = b.dataset.vaultUntarget.split("|");
        try { await vaultAction("target", { vault: v.which, name: v.editing, device, file, remove: true }); vaultMessage(`Stopped copying to ${device}.`); } catch (error) { vaultMessage(`Not changed: ${error.message}`); return; }
        await loadVault(true); renderVault();
        return;
      }
      const name = b.dataset.vaultPush || b.dataset.vaultRotate || b.dataset.vaultRemove;
      if (!name) return;
      const kind = b.dataset.vaultPush ? "push" : b.dataset.vaultRotate ? "rotate" : "remove";
      const run = async () => {
        vaultMessage({ push: "Writing it to every place…", rotate: "Rotating…", remove: "Removing…" }[kind]);
        try {
          const result = await vaultAction(kind, { vault: v.which, name });
          const failed = (result.targets || []).filter((t) => !t.ok);
          if (failed.length) vaultMessage(`${kind === "rotate" ? "Rotated, but not" : "Not"} written to ${failed.map((t) => `${t.device} (${t.detail})`).join(", ")}. Fix that, then press Write it there now.`);
          else vaultMessage({ push: `Wrote ${name} to every place.`, rotate: `Rotated ${name} everywhere.`, remove: `Removed ${name}.` }[kind]);
          if (kind === "remove") v.editing = null;
        } catch (error) { vaultMessage(`Failed: ${error.message}`); return; }
        state.views.changes = null;
        await loadVault(true); renderVault();
      };
      if (kind === "push") { run(); return; }
      askConfirm(`lmice vault ${kind} ${v.which}/${name}`, kind === "rotate" ? "A new random value replaces the old one in the vault and in every place it is copied to. The old files are kept as .bak-rotate-*." : "The login moves to the vault's .removed/ folder. Nothing is deleted.", run);
    });
