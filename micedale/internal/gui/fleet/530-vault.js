// Vault page: lmice vault (through micedale's own /v1/vault).


    // Vault (LinuxMice ADR 0064). Values never go into the page: Copy puts one
    // on the clipboard for 30 s. One editor adds and edits logins, including
    // where a token is copied to (rotation).
    state.vault = { data: null, which: "personal", message: "", editing: null, filter: "", timer: null };
    async function loadVault(quiet) {
      if (!quiet) $("meta").innerHTML = "<code>$ lmice vault</code>";
      try { state.vault.data = await api("/v1/vault"); state.vault.closed = false; } catch (error) {
        state.vault.data = null;
        // Only a person opens the vault (ADR 0107's addendum).
        const session = await api("/v1/session").catch(() => null);
        state.vault.closed = session && !session.person;
        state.vault.password = !!session?.password;
        state.vault.passwordOnly = !!session?.password_only;
        state.vault.passwordPerson = !!session?.password_person;
        state.vault.passwordLabel = session?.password_label || "";
        state.vault.name = session?.name || "";
        state.vault.message = state.vault.closed ? "" : `Could not read the vault: ${error.message}`;
        // A device session can already read the Sign-in page. Suggest a
        // username only when exactly one enabled account is available.
        if (state.vault.closed && state.vault.passwordPerson && !quiet) {
          state.vault.loginHint = "";
          api("/v1/linuxmice/identity").then(view => {
            const users = view.data?.users;
            if (view.error || !Array.isArray(users)) return;
            const enabled = users.filter(u => u.enabled === true);
            if (enabled.length !== 1 || !VAULT_WORD.test(enabled[0].username || "")) return;
            state.vault.loginHint = enabled[0].username;
            if (state.tab === "vault" && state.vault.closed && !typing()) renderVault();
          }).catch(() => {}); // The sign-in still works without a hint.
        }
        // Whether any account has its authenticator app on decides whether a
        // sign-in can open the vault at all: read when the page is opened,
        // not at each 10-second refresh (it runs lmice identity).
        if (state.vault.closed && state.vault.password && !state.vault.passwordPerson && (!quiet || !state.vault.accounts)) {
          state.vault.accounts = "asking";
          // The step itself is the sign-in service's own reminder (lmice
          // sso's reminders, code setup), as Attention and the Sign-in page
          // show it.
          const reminders = api("/v1/linuxmice/sso").then((view) => { state.vault.reminders = Array.isArray(view.data?.reminders) ? view.data.reminders : "failed"; })
            .catch(() => { state.vault.reminders = "failed"; });
          const accounts = api("/v1/linuxmice/identity").then((view) => { state.vault.accounts = Array.isArray(view.data?.users) ? view.data.users : "failed"; })
            .catch(() => { state.vault.accounts = "failed"; });
          Promise.all([reminders, accounts]).then(() => { if (state.tab === "vault" && !state.vault.data && !typing()) renderVault(); });
        }
      }
      if (state.vault.data) {
        try { state.vault.privateAccess = await api("/v1/vault/private-access"); state.vault.privateError = ""; }
        catch (error) { state.vault.privateAccess = null; state.vault.privateError = error.message; }
      }
      if (state.vault.data && !state.views.changes) api("/v1/linuxmice/changes").then((v) => { state.views.changes = v; if (state.tab === "vault" && !state.vault.editing && !typing()) renderVault(); }).catch(() => {});
      if (!state.vault.data) {
        state.vault.editing = null;
        if (state.tab === "vault" && $("vaultShown")) state.vault.drawn = null;
      }
      if (state.tab === "vault" && ((!state.vault.editing && !typing()) || !state.vault.data && $("vaultShown"))) renderVault();
      clearTimeout(state.vault.timer);
      // Every 10 seconds while the page is in view and the vault open; a
      // closed vault (micedale answers 403 until a person opens it) is
      // asked half as often each time, up to every 5 minutes, so the
      // console is no column of refusals. A hidden tab asks nothing (each
      // ask runs lmice vault) and asks at once when shown.
      state.vault.wait = vaultNextWait(!state.vault.data, state.vault.wait);
      state.vault.timer = setTimeout(() => { if (state.tab === "vault" && !document.hidden) loadVault(true); }, state.vault.wait);
    }
    // vault-wait:begin (read by vault_page_test.go through node)
    function vaultNextWait(closed, last) { return closed ? Math.min(Math.max(last || 5000, 5000) * 2, 300000) : 10000; }
    // vault-wait:end
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.tab === "vault") loadVault(true);
    });
    // A password being typed into the root-steps form, or a field of the
    // closed page's command form in use, is never wiped by the 10-second
    // refresh.
    function typing() { return !!$("vaultProtect")?.elements.passphrase.value || !!$("vaultOpen")?.elements.passphrase.value || !!$("vaultSudo")?.elements.password.value || !!document.activeElement?.closest?.("#vaultAddCommand"); }
    // The Vault page is drawn again only when what it shows changed, so the
    // 10-second refresh keeps a selection, an open part and the focus.
    function drawVault(html) {
      const view = $("view");
      if (state.vault.drawn === html && state.vault.drawnNode?.parentNode === view) return false;
      view.innerHTML = html;
      state.vault.drawn = html;
      state.vault.drawnNode = view.firstElementChild;
      return true;
    }
    function vaultEntry(name) { return state.vault.data?.entries.find((e) => e.vault === state.vault.which && e.name === name); }
    const VAULT_USES = [
      ["http", "Web", "lmice makes web requests to its sites with it; the agent sees only the answer"],
      ["fill", "Fill", "Typed into the login form on its own sites (agent desktops)"],
      ["code", "Code", "The current one-time code"],
      ["run", "Command", "Given to one command, which can read it"],
      ["sudo", "Root", "The device account's sudo password: one command of that device's own lmice runs as root (lmice vault sudo); never shown"],
    ];
    // What a closed vault says: only a sign-in with the password and the
    // authenticator app opens it, so a password sign-in is offered only when
    // it can (else a password alone signs in and the vault stays closed). The sign-in returns to this page (?view=vault).
    // vault-closed:begin (run by vault_page_test.go through node)
    // First what opens it: the account's setup in a terminal while the
    // sign-in service reminds of it (lmice sso's reminder, code setup), then
    // the sign-in button; once set up, the button is the only step. Second,
    // adding a secret from a terminal, which needs neither.
    function vaultClosedText(v) {
      const device = state.caps?.device || "this device";
      const lead = `<p class="vault-lead">The vault opens only for you signed in with your password and authenticator app.</p>`;
      // Where the password alone opens the vault (MICEDALE_OIDC_PASSWORD_PERSON),
      // the sign-in is the only step. The button says what the Sign-in
      // page's does (/v1/session's password_label).
      const signin = esc(v.passwordLabel || "Sign in with your password");
      if (v.password && v.passwordPerson) {
        const user = VAULT_WORD.test(v.loginHint || "") ? v.loginHint : "";
        return `<section class="vault-access" aria-labelledby="accessTitle">
          <div class="vault-intro">
            <svg aria-hidden="true" viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="4" y="6" width="56" height="52" rx="5"/><path d="M11 14h42v36H11zM4 20h7M4 44h7"/>
              <circle cx="32" cy="32" r="13"/><circle cx="32" cy="32" r="3"/>
              <path d="M32 29V19m3 14 9 5m-15-5-9 5"/>
            </svg>
            <div><h3 id="accessTitle">Unlock the vault</h3>
            <p>You have device access to lmice. To view or change passwords, sign in with your account.</p></div>
          </div>
          <div class="vault-login">
            ${user ? `<div class="vault-user">Username <strong>${esc(user)}</strong></div>` : ""}
            <button class="primary" type="button" data-vault-signin>${signin}</button>
            <p>The sign-in page will ask for your account password and return you here. Your private files use a separate passphrase.</p>
          </div>
          <details id="vaultRecovery"${v.recoveryOpen ? " open" : ""}><summary>Forgot your ${user ? "password" : "username or password"}?</summary>
            ${user ? "" : `<p>Find your username in <a href="#identity">Sign-in</a> or run <code>lmice identity</code> on ${esc(device)}.</p>`}
            <p>To reset the password for all apps using this account, run this in your own terminal on <b>${esc(device)}</b>${user ? "" : ", replacing USERNAME with your username"}.</p>
            ${attCommandLine("lmice identity password --user " + (user || "USERNAME"))}
          </details>
        </section>` + vaultAddHelp(device);
      }
      if (!v.password) {
        if (String(state.caps?.os || "").toLowerCase().trim().startsWith("win")) {
          return `<p class="vault-lead">Browser sign-in is not configured on this Windows PC, so the web vault stays locked here.</p><p>Use the <b>Operator Local Vault</b> in <code>lmice-app</code>, or run <code>lmice vault</code> in PowerShell on this PC to read and manage your local vault.</p><p class="fail-next"><span class="muted">In PowerShell on this PC:</span> ${attCommandLine("lmice vault")}</p>` + vaultAddHelp(device);
        }
        return lead + `<p>This browser is signed in with the device token, <code>lmice signin</code> or a link: anything running on this machine can do that, so it opens the rest of lmice but never a password.</p><p class="muted">The password sign-in is not set up for this GUI yet (<code>MICEDALE_OIDC_*</code> in micedale's settings, a client at this device's sign-in service).</p><p class="fail-next"><span class="muted">To set it up, in a terminal on the device that runs the sign-in service (it shows its plan first with -n):</span> ${attCommandLine("lmice sso gui -y")}</p><p class="fail-next"><span class="muted">Until then, the vault in a terminal here:</span> ${attCommandLine("lmice vault")}</p>` + vaultAddHelp(device);
      }
      if (v.accounts === "asking" || !v.accounts) return lead + `<p class="muted">Reading the sign-in accounts…</p>`;
      const accounts = Array.isArray(v.accounts) ? v.accounts : [];
      const nameOf = (u) => u.username || u.email;
      const appOn = (name) => accounts.find((u) => nameOf(u) === name)?.authenticator === "on";
      // The sign-in service's setup steps: the signed-in account's, or every
      // account's when none is signed in. Without its reminders (an older
      // lmice, or lmice sso failed): the accounts without the app.
      let steps = Array.isArray(v.reminders)
        ? v.reminders.filter((r) => r.code === "setup" && String(r.subject).startsWith("account/")).map((r) => ({ name: r.subject.slice("account/".length), title: r.title, detail: r.detail, fix: r.fix }))
        : accounts.filter((u) => u.authenticator !== "on").map((u) => ({ name: nameOf(u), title: "", detail: "", fix: "" }));
      if (v.name) steps = steps.filter((s) => s.name === v.name);
      let html = lead;
      if (v.passwordOnly) html += `<p>${pill("warn")} This browser is signed in with your password only. The vault needs the authenticator app's code too.</p>`;
      for (const s of steps) {
        html += `<p><b>${appOn(s.name) ? esc(s.title || `Set up your sign-in (${s.name})`) : "Your authenticator is not set up yet."}</b>${s.detail ? ` <span class="muted">${esc(personText(s.detail))}.</span>` : ""}</p>` +
          `<p>Run it yourself in a terminal on ${esc(device)}, not inside an agent's session, about 2 minutes:</p><p>${attCommandLine(`lmice identity setup --user ${s.name}`)}</p>` +
          (s.fix ? `<details><summary>What it does</summary><p class="muted">${esc(personText(s.fix))}.</p></details>` : "");
      }
      if (Array.isArray(v.accounts) && !accounts.length) html += `<p>${pill("warn")} No account at the sign-in service yet. In a terminal on ${esc(device)}:</p><p>${attCommandLine("lmice identity setup --user NAME")}</p>`;
      html += `<p><button class="primary" type="button" data-vault-signin>${v.passwordOnly ? "Sign in again with password" : signin}</button>${steps.length ? ` <span class="muted">after the step above</span>` : ""}</p>`;
      return html + vaultAddHelp(device);
    }
    // Adding a secret without the vault page: lmice vault add in a terminal,
    // which asks its approval and then the secret at a hidden prompt; this
    // form only fills in the command's names, never a secret.
    const VAULT_WORD = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
    const VAULT_HOST = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})(:[0-9]{1,5})?$/;
    function vaultAddCommand() {
      const f = state.vault.addCommand || { vault: "personal", name: "", host: "" };
      const vault = VAULT_WORD.test(f.vault) ? f.vault : "VAULT", name = VAULT_WORD.test(f.name) ? f.name : "NAME";
      return `lmice vault add ${vault}/${name}` + (f.host === "" ? " --domain HOST" : VAULT_HOST.test(f.host) ? ` --domain ${f.host}` : " --domain HOST");
    }
    function vaultAddHelp(device) {
      const f = state.vault.addCommand || { vault: "personal", name: "", host: "" };
      return `<details class="panel" id="vaultAddHelp"${state.vault.addOpen ? " open" : ""}><summary>Add a secret from a terminal instead</summary>` +
        `<p><code>lmice vault add</code> in a terminal on ${esc(device)} works without the authenticator app: it asks you to approve, then reads the secret at a hidden prompt. The secret is never typed into this page.</p>` +
        `<form class="vault-form" id="vaultAddCommand"><label>Vault <input name="vault" value="${esc(f.vault)}" autocomplete="off" spellcheck="false"></label><label>Name <input name="name" value="${esc(f.name)}" placeholder="github" autocomplete="off" spellcheck="false"></label><label>Site <input name="host" value="${esc(f.host)}" placeholder="github.com" autocomplete="off" spellcheck="false"></label></form>` +
        `<p id="vaultAddLine">${attCommandLine(vaultAddCommand())}</p></details>`;
    }
    // vault-closed:end
    document.addEventListener("input", (event) => {
      const form = event.target.closest?.("#vaultAddCommand");
      if (!form) return;
      state.vault.addCommand = { vault: form.elements.vault.value.trim(), name: form.elements.name.value.trim(), host: form.elements.host.value.trim() };
      const line = $("vaultAddLine");
      if (line) line.innerHTML = attCommandLine(vaultAddCommand());
    });
    document.addEventListener("toggle", (event) => { if (event.target.id === "vaultRecovery") state.vault.recoveryOpen = event.target.open; if (event.target.id === "vaultAddHelp") state.vault.addOpen = event.target.open; if (event.target.id === "vaultPrivateMigration") state.vault.privateOpen = event.target.open; }, true);
    document.addEventListener("click", (event) => {
      const revoke = event.target.closest("button[data-private-revoke]");
      if (revoke) {
        revoke.disabled = true;
        vaultAction("private-revoke", { id: revoke.dataset.privateRevoke }).then(() => loadVault(true)).catch(error => { vaultMessage(`Not revoked: ${error.message}`); revoke.disabled = false; });
      }
      if (event.target.closest("button[data-vault-retry]")) loadVault(false);
      if (event.target.closest("button[data-vault-signin]")) location.href = "/auth/oidc/start?view=vault";
    });
    // vault-access:begin
    function vaultRows(entries, which, text) {
      return entries.filter(e => e.vault === which && (!text ||
        [e.name, e.user, ...(e.domains || []), e.kind].join(" ").toLowerCase().includes(text)));
    }
    function vaultAccess(which, policy, canChange) {
      const choices = [["never", "Never"], ["ask", "Ask each time"], ["use", "Allow"]];
      const explanation = {
        never: "lmice blocks agent requests to this vault.",
        ask: "You approve each request before an agent can use a login.",
        use: "Agents can use logins according to their individual permissions."
      };
      return `<section class="vault-access-row" aria-labelledby="accessLabel">
        <div><h3 id="accessLabel">Agent access</h3><p>${explanation[policy] || "No policy reported."}</p></div>
        <div role="group" aria-label="Agent access to ${esc(which)}">${choices.map(([value, label]) =>
          `<button data-vault-agents="${value}" aria-pressed="${value === policy}" type="button" ${canChange ? "" : "disabled"}>${value === policy ? '<span aria-hidden="true">✓ </span>' : ""}${label}</button>`).join("")}</div>
      </section>`;
    }
    // vault-access:end
    // private-migration:begin
    function vaultPrivateMigration(open) {
      return `<details class="panel" id="vaultPrivateMigration"${open ? " open" : ""}><summary>Protect private documents</summary>
        <p>Documents have their own encrypted store. Run these commands in your terminal on the device with the files. During migration, file names and contents stay out of this page. The access history shows shared item names.</p>
        <p>Check the store</p>${attCommandLine("lmice private status")}
        <p>Only if you need to create a store</p>${attCommandLine("lmice private init")}
        <p>Choose documents by number</p>${attCommandLine("lmice private migrate")}
        <p>Compare the encrypted copies with the originals</p>${attCommandLine("lmice private verify -n")}
        <p>Back up the store and test restoring it before you remove originals. Omitting <code>-n</code> from verification removes matching originals.</p>
      </details>`;
    }
    // private-migration:end
    function renderVault() {
      const v = state.vault, d = v.data;
      ["verdict", "hostDevice"].forEach((id) => { $(id).style.display = "none"; });
      $("search").style.display = "";
      $("cards").innerHTML = "";
      if (!d && v.closed) {
        drawVault((v.password && v.passwordPerson ? `<div class="vault-entry">${vaultClosedText(v)}</div>` : `<div class="panel"><h3>Unlock the vault</h3>${vaultClosedText(v)}</div>`) + vaultPrivateMigration(v.privateOpen));
        return;
      }
      if (!d) { drawVault(`<div class="empty" role="status">${esc(v.message || "Reading the vault…")} <button type="button" data-vault-retry>Try again</button></div>` + vaultPrivateMigration(v.privateOpen)); return; }
      if (!d.ready) { drawVault(privateAccessPanel(state.caps?.actions_enabled) + `<div class="empty">The vault isn't set up on this node yet. Run <code>lmice --yes vault init</code> on it.</div>` + vaultPrivateMigration(v.privateOpen)); return; }
      const canChange = state.caps?.actions_enabled;
      const when = (t) => new Date(t * 1000).toLocaleString();
      // A change of a secret's uses (kind "uses") is allowed or denied, never
      // for an hour; it stays open a day and the owner's Allow applies it.
      const requests = d.requests.map((r) => `<div class="panel">${pill("warn")} ${r.kind === "uses" ? `<b>${esc(r.via)}</b> asks to ${esc(r.purpose)}` : `<b>${esc(r.via)}</b> wants <b>${esc(r.secret)}</b> for <code>${esc(r.purpose)}</code>`} <span class="muted">(${esc(when(r.at))}${r.kind === "uses" && r.expires ? `; open until ${esc(when(r.expires))}, Allow applies it` : ""})</span><div class="toolbar">${(r.kind === "uses" ? [["allow", "Allow"], ["deny", "Deny"]] : [["allow", "Allow once"], ["hour", "Allow for an hour"], ["deny", "Deny"]]).map(([a, label]) => `<button data-vault-decide="${a}" data-id="${esc(r.id)}" type="button"${a === "deny" ? ' class="danger"' : ""}>${label}</button>`).join("")}</div></div>`).join("");
      const counts = Object.fromEntries(d.vaults.map((name) => [name, d.entries.filter((e) => e.vault === name).length]));
      // Row actions resolve a name inside the selected vault only.
      const text = filterText();
      const entries = vaultRows(d.entries, v.which, text);
      const rows = entries.map((e) => `<tr><td><b>${esc(e.name)}</b><br><span class="muted">${esc(e.kind)}${e.ask ? ", asks first" : ""}${e.changed ? `, changed ${esc(e.changed)}` : ""}</span></td>
        <td>${e.user ? `${esc(e.user)} <button data-vault-copy-user="${esc(e.name)}" type="button" title="Copy the user name">Copy</button>` : '<span class="muted">none</span>'}</td>
        <td class="detail">${(e.domains || []).length ? esc(e.domains.join(", ")) : '<span class="muted">no sites, so agents never fill it</span>'}</td>
        <td><details><summary>Permissions</summary><div class="toolbar">${VAULT_USES.map(([use, label, tip]) => `<button class="${(e.agents_may || []).includes(use) ? "active" : ""}" aria-pressed="${(e.agents_may || []).includes(use)}" data-vault-use="${use}" data-name="${esc(e.name)}" type="button" title="${esc(tip)}" ${canChange ? "" : "disabled"}>${label}</button>`).join("")}</div></details></td>
        <td class="actions"><div class="toolbar"><button class="primary" data-vault-copy="${esc(e.name)}" type="button">${e.kind === "token" ? "Copy token" : "Copy password"}</button><button data-vault-show="${esc(e.name)}" type="button" title="Show it here for 30 seconds">Show</button>${e.has_totp ? `<button data-vault-code="${esc(e.name)}" type="button">Copy code</button>` : ""}<button data-vault-edit="${esc(e.name)}" type="button">Edit</button></div></td></tr>`).join("");
      const changes = state.views.changes?.data?.changes || [];
      const uses = changes.filter((c) => /vault/.test(`${c.action} ${c.change || ""} ${c.command || ""}`)).slice(0, 12);
      const purpose = v.which && v.which !== "personal" ? v.which : "yourself";
      const html = requests +
        `<div class="toolbar vault-switch vault-tabs" role="group" aria-label="Choose a vault">${d.vaults.map((name) => `<button data-vault-which="${esc(name)}" aria-pressed="${name === v.which}" class="${name === v.which ? "active" : ""}" type="button">${esc(name)} (${counts[name]})</button>`).join("")}
          <button class="primary" data-vault-new type="button" ${canChange ? "" : "disabled"}>Add login</button>
          <span class="muted" id="vaultMessage" role="status">${esc(v.message)}</span></div>` +
        vaultAccess(v.which, d.agents?.[v.which], canChange) +
        vaultKeyPanel(d, canChange) +
        `<div class="panel" id="vaultShown" hidden></div>` +
        (v.editing ? vaultEditor() : "") +
        (rows ? `<div class="scroll"><table class="vault-table"><thead><tr><th>Login</th><th>User</th><th>Sites</th><th>Agents</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
              : `<div class="empty">${text ? `No matching login in ${esc(v.which)}. Select another vault to search there.` : `The ${esc(v.which)} vault is empty. Add the logins you and your agents use for ${purpose}.`}</div>`) +
        privateAccessPanel(canChange) +
        `<details class="panel"><summary>Advanced agent permissions</summary>` +
        (() => {
          // One policy per vault: ask, allow (test keys) or allow-except-live (which takes in test keys too).
          const policy = (d.test_keys || {})[v.which] || "ask", test = policy !== "ask", all = policy === "allow-except-live";
          const toggle = (on, set, value, title, label) => `<button type="button" class="switch" role="switch" aria-checked="${on}" data-vault-policy="${on ? `${set} ask` : `${set} ${value}`}" title="${title}" ${canChange ? "" : "disabled"}><span class="track" aria-hidden="true"></span>${label}</button>`;
          return `<div class="toolbar vault-switch">${toggle(test, "test-keys", "allow", "Only keys lmice recognises from their value as test keys, such as Stripe's sk_test_; every other key still asks you", "Test keys (no real money): agents may use them without asking me")}</div>` +
            `<div class="toolbar vault-switch">${toggle(all, "keys", "allow-except-live", "Every key except one lmice recognises from its value as live, such as Stripe's sk_live_ and rk_live_; those still ask you", "All keys except ones that can move real money: agents may use them without asking me")}</div>`;
        })() +
        `</details>` +
        vaultPrivateMigration(v.privateOpen) +
        `<details class="panel"><summary>Device passwords and sign-in clients</summary>` +
        vaultSudoPanel(d, canChange) +
        `<div class="panel"><h3>Sign-in client secrets</h3><p class="muted">The secret an app (like micedale) uses with this machine's identity server. Rotating writes a new one into the app's settings file and restarts the app; nobody sees it.</p>
          <form class="vault-form" id="vaultClient"><label>Client <input name="client" required placeholder="micedale"></label><label>Variable <input name="key" required placeholder="MICEDALE_OIDC_CLIENT_SECRET"></label><label>Service (optional) <input name="service" placeholder="micedale"></label><div class="toolbar"><button type="submit" ${canChange ? "" : "disabled"}>Rotate…</button><span class="muted" id="vaultClientMessage" role="status"></span></div></form></div>` +
        `</details>` +
        `<details class="panel"><summary>Recent use</summary>` + (uses.length ? `<div class="scroll"><table><tbody>${uses.map((c) => `<tr><td class="muted">${esc(new Date(c.at * 1000).toLocaleString())}</td><td>${esc((c.change || c.command || c.action).replace(/\?$/, ""))}</td><td class="muted">${esc(c.via || "")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">${state.views.changes ? "Nothing yet. Every add, change and use is recorded here." : "Reading the change log…"}</p>`) +
        `</details><details class="panel"><summary>What can agents access?</summary><p>Web requests use the saved login on approved sites. Fill enters it into a form. Code shares a one-time code. Command gives the selected process access to the secret. Review these permissions before enabling them.</p></details>`;
      if (!drawVault(html)) return;
      const form = $("vaultForm");
      if (form) form.addEventListener("submit", saveVaultForm);
      const sudoForm = $("vaultSudo");
      if (sudoForm) sudoForm.addEventListener("submit", saveVaultSudo);
      jumpToSection();
      const opening = $("vaultOpen");
      if (opening) opening.addEventListener("submit", openVault);
      const protecting = $("vaultProtect");
      if (protecting) protecting.addEventListener("submit", protectVault);
    }
    function privateAccessPanel(canChange) {
      const a = state.vault.privateAccess;
      if (!a) return `<div class="panel"><h3>Private session access</h3><p role="status">${esc(state.vault.privateError || "Reading access…")}</p></div>`;
      const pending = (a.pending || []).map(x => `<li><code>${esc(x.id)}</code> · session ${esc(x.thread)} · expires ${esc(x.expires)} <button type="button" data-private-revoke="${esc(x.id)}" ${canChange ? "" : "disabled"}>Revoke</button></li>`).join("");
      const history = (a.history || []).map(x => `<li>${esc(x.at)} · ${esc(x.event)} · <code>${esc(x.id)}</code> · session ${esc(x.thread)} · ${esc((x.items || []).join(", "))}</li>`).join("");
      return `<div class="panel"><h3>Private session access</h3><p>Match the code in the receiving chat. Run <code>lmice private share</code> in your terminal to pick items and share them once. Revoke stops pending transfers only.</p><h4>Pending</h4>${pending ? `<ul>${pending}</ul>` : "<p>None pending.</p>"}<details><summary>History (${(a.history || []).length})</summary>${history ? `<ul>${history}</ul>` : "<p>No history.</p>"}</details></div>`;
    }
    // A device's login password for root steps (lmice vault sudo): saved as
    // AGENTS-VAULT/DEVICE-login (the agents' vault, ADR 0107 phase 1) with the Root use, typed here by a person, sent
    // on lmice vault add's standard input, never shown; the devices that
    // wait for one (lmice steps) come first.
    function vaultSudoPanel(d, canChange) {
      const agents = d.agents_vault || "business";
      if (!d.vaults.includes(agents)) return "";
      const waiting = (state.views.attention?.data?.items || []).filter((i) => i.kind === "reminder" && i.id.endsWith(":sudo-password")).map((i) => i.subject);
      const devices = [...new Set([...waiting, ...fleetDevices()])];
      const have = new Set(d.entries.filter((e) => e.vault === agents).map((e) => e.name));
      return `<div class="panel" data-section="sudo"><h3>A device's login password for root steps</h3><p class="muted">Where sudo asks for the account's password (a Mac), a root step such as making its SSH take keys only needs it. It is kept as <code>${esc(agents)}/DEVICE-login</code>, in the vault agents use, usable only for root steps (Root), and given to sudo on that device without being shown (<code>lmice vault sudo</code>).</p>
        <form class="vault-form" id="vaultSudo" autocomplete="off"><label>Device <select name="device">${devices.map((name) => `<option value="${esc(name)}">${esc(name)}${waiting.includes(name) ? " (waits for it)" : have.has(`${name}-login`) ? " (has one)" : ""}</option>`).join("")}</select></label>
        <label>Its login password <input name="password" type="password" autocomplete="new-password" autocapitalize="none" spellcheck="false" maxlength="4096"></label>
        <div class="toolbar"><button class="primary" type="submit" ${canChange ? "" : "disabled"}>Save…</button><span class="muted" id="vaultSudoMessage" role="status"></span></div></form></div>`;
    }
    // A vault's key kept only encrypted with a passphrase (ADR 0107 phase
    // 1): open it here for a while, or protect it. The passphrase goes in a
    // request body to lmice's stdin, never in a job, a URL or a log.
    function vaultKeyPanel(d, canChange) {
      const v = state.vault, which = v.which, open = (d.opened || {})[which];
      const minutes = d.open_minutes || 15;
      if ((d.protected || []).includes(which)) {
        if (open) return `<div class="panel" id="vaultKey">${pill("ok")} <b>The ${esc(which)} vault is open</b> until ${esc(new Date(open.until * 1000).toLocaleTimeString())}${open.by ? ` (opened by ${esc(open.by)})` : ""}; then it closes by itself. Agents never open it. <button data-vault-close type="button">Close now</button></div>`;
        return `<div class="panel" id="vaultKey"><b>The ${esc(which)} vault is protected with a passphrase</b> and closed. Agents never open it; adding a login needs no passphrase. Open it to copy, show or edit its logins:
          <form class="vault-form" id="vaultOpen" autocomplete="off"><label>Passphrase <input name="passphrase" type="password" required autocomplete="current-password"></label><div class="toolbar"><button class="primary" type="submit">Open for ${minutes} minutes</button></div></form></div>`;
      }
      if (which !== "personal") return "";
      const agentsUse = d.entries.filter((e) => e.vault === which && e.agents_use).map((e) => e.name);
      return `<details class="vault-protection" id="vaultKey">
        <summary><strong>Set a vault passphrase</strong><span>Key file only</span></summary>
        <p>Programs running as you can read the current key. A passphrase encrypts it and lets you unlock this vault for ${minutes} minutes.</p>
        ${agentsUse.length ? `<p>These logins will move to the agent vault first: <b>${agentsUse.map(esc).join(", ")}</b>.</p>` : ""}
        <p>Save your new passphrase in your password manager. Recovery requires the fleet backup key.</p>
        <form class="vault-form" id="vaultProtect" autocomplete="off">
          <label>Passphrase (16+ characters) <input name="passphrase" type="password" required minlength="16" autocomplete="new-password"></label>
          <label>Repeat passphrase <input name="again" type="password" required minlength="16" autocomplete="new-password"></label>
          <div class="toolbar"><button data-vault-make type="button" title="Makes a random passphrase here in the browser and shows it, to copy into your password manager">Make one</button><button class="primary" type="submit" ${canChange ? "" : "disabled"}>Protect ${esc(which)}…</button></div>
        </form></details>`;
    }
    // A random passphrase made in this browser only: 6 groups of 5 letters
    // and digits without look-alikes (about 150 bits).
    function makePassphrase() {
      const alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
      const bytes = crypto.getRandomValues(new Uint8Array(30));
      const chars = [...bytes].map((b) => alphabet[b % alphabet.length]);
      return [0, 1, 2, 3, 4, 5].map((i) => chars.slice(i * 5, i * 5 + 5).join("")).join("-");
    }
    async function openVault(event) {
      event.preventDefault();
      const form = event.target, passphrase = new FormData(form).get("passphrase");
      form.reset();
      vaultMessage("Opening…");
      try { const r = await vaultAction("open", { vault: state.vault.which, passphrase }); vaultMessage(r.detail || "Open."); }
      catch (error) { vaultMessage(`Not opened: ${error.message}`); return; }
      await loadVault(true); renderVault();
    }
    function protectVault(event) {
      event.preventDefault();
      const form = event.target, f = new FormData(form), passphrase = f.get("passphrase"), which = state.vault.which;
      if (passphrase !== f.get("again")) { vaultMessage("The two passphrases differ."); return; }
      if (passphrase.length < 16) { vaultMessage("At least 16 characters (Make one makes a good one)."); return; }
      askConfirm(`lmice vault protect ${which}`, `The ${which} vault's key is then kept only encrypted with this passphrase. Did you save the passphrase in your password manager? Without it only the fleet backup key opens these logins.`, async () => {
        form.reset();
        vaultMessage("Protecting… (each step is checked; a run that stops is finished by doing this again)");
        try { const r = await vaultAction("protect", { vault: which, passphrase }); vaultMessage(r.detail || "Protected."); }
        catch (error) { vaultMessage(`Not finished: ${error.message}`); }
        await loadVault(true); renderVault();
      });
    }
    function vaultEditor() {
      const v = state.vault, isNew = v.editing === "new", e = isNew ? {} : vaultEntry(v.editing) || {};
      const devices = [...new Set([...fleetDevices(), state.caps?.device, ...(e.targets || []).map((t) => t.device)].filter(Boolean))];
      const targets = (e.targets || []).map((t) => `<tr><td>${esc(t.device)}</td><td class="detail">${esc(t.file)}</td><td>${t.key ? `<code>${esc(t.key)}</code>` : `<span class="muted">the whole file</span>`}</td><td class="detail">${esc(t.restart || "")}</td><td><button data-vault-untarget="${esc(t.device)}|${esc(t.file)}" type="button">Stop copying</button></td></tr>`).join("");
      return `<div class="panel" id="vaultEditor"><h3>${isNew ? `New login in ${esc(v.which)}` : `Edit ${esc(v.which)}/${esc(e.name)}`}</h3>
        <form class="vault-form" id="vaultForm" autocomplete="off">
          <label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}" placeholder="github" value="${esc(e.name || "")}" ${isNew ? "" : "readonly"}></label>
          <label>User or email <input name="user" autocomplete="off" value="${esc(e.user || "")}"></label>
          <label>Password <input name="password" type="password" autocomplete="new-password" placeholder="${isNew ? "" : "leave empty to keep"}"></label>
          <label>Or the password from a file on <select name="from_device"><option value="">no device</option>${devices.map((d) => `<option>${esc(d)}</option>`).join("")}</select></label>
          <label>File, read there as root and never shown <input name="from_path" placeholder="/etc/app/secrets/token" autocomplete="off" spellcheck="false"></label>
          <label>Sites <input name="domains" placeholder="github.com, gist.github.com" value="${esc((e.domains || []).join(", "))}"></label>
          <label>One-time code secret <input name="totp" type="password" autocomplete="off" placeholder="${isNew ? "optional" : e.has_totp ? "stored; leave empty to keep" : "optional"}"></label>
          <label class="check"><span><input name="ask" type="checkbox" ${e.ask ? "checked" : ""}> Ask me before agents use it</span></label>
          <textarea name="note" placeholder="${isNew ? "Note (optional, encrypted)" : "Note: leave empty to keep"}"></textarea>
          <div class="toolbar"><button class="primary" type="submit">${isNew ? "Save login" : "Save changes"}</button><button data-vault-generate type="button">Generate password</button><button data-vault-close type="button">Cancel</button></div>
        </form>
        ${isNew ? "" : `<h3>Copied to</h3><p class="muted">Places this value is written to when you push or rotate it: a variable's line in a service's settings file, or, with no variable, a whole file that is the secret (a systemd credential; written through sudo when the folder is root's).</p>
          ${targets ? `<div class="scroll"><table><thead><tr><th>Device</th><th>File</th><th>Variable</th><th>Then runs</th><th></th></tr></thead><tbody>${targets}</tbody></table></div>` : ""}
          <form class="vault-form" id="vaultTarget">
            <label>Device <select name="device">${devices.map((d) => `<option>${esc(d)}</option>`).join("")}</select></label>
            <label>File <input name="file" required placeholder="~/apps/example/.env"></label>
            <label>Variable (empty: the whole file) <input name="key" pattern="[A-Z][A-Z0-9_]{0,63}" placeholder="API_TOKEN"></label>
            <label>Then run (optional) <input name="restart" placeholder="systemctl --user restart example"></label>
            <div class="toolbar"><button type="submit">Add place</button>${(e.targets || []).length ? `<button data-vault-push="${esc(e.name)}" type="button">Write it there now</button><button data-vault-rotate="${esc(e.name)}" type="button">Rotate…</button>` : ""}</div>
          </form>
          <h3>Find where it is used</h3><p class="muted">Looks through every device's settings files for a variable (paths only, never values). Add them, and pushing or rotating writes the new value to all of them.</p>
          <form class="vault-form" id="vaultFind">
            <label>Variable <input name="key" required pattern="[A-Za-z_][A-Za-z0-9_]{0,127}" placeholder="MICEDALE_TOKEN" value="${esc((e.targets || [])[0]?.key || "")}"></label>
            <div class="toolbar"><button type="submit">Find</button><button data-vault-find-add type="button">Find and add them…</button></div>
          </form>
          <pre class="detail" id="vaultFindResult" hidden></pre>
          <div class="toolbar"><button class="danger" data-vault-remove="${esc(e.name)}" type="button">Remove login…</button></div>`}
      </div>`;
    }
    function vaultMessage(text) { state.vault.message = text; const span = $("vaultMessage"); if (span) span.textContent = text; }
    async function vaultAction(path, body) {
      return api(`/v1/vault/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    }
    async function saveVaultSudo(event) {
      event.preventDefault();
      const form = event.target, device = form.elements.device.value, password = form.elements.password.value, message = $("vaultSudoMessage");
      if (!device || !password) { message.textContent = "Pick the device and type its login password."; return; }
      const name = `${device}-login`;
      askConfirm(`lmice vault add personal/${name} --stdin json; lmice vault uses personal/${name} sudo`, `Keeps ${device}'s login password as personal/${name}, for root steps on ${device} only; it is given to sudo there without being shown.`, async () => {
        message.textContent = "saving…";
        try {
          const agents = state.vault.data?.agents_vault || "business";
          await vaultAction("add", { vault: agents, name, user: "", password, domains: [] });
          await vaultAction("uses", { vault: agents, name, uses: ["sudo"] });
          form.reset();
          message.textContent = `Saved. For you to do now offers Keys only on ${device}.`;
          state.views.attention = null;
          state.views.changes = null;
        } catch (error) { message.textContent = `not saved: ${error.message}`; }
      });
    }
    async function saveVaultForm(event) {
      event.preventDefault();
      const v = state.vault, form = event.target, f = new FormData(form), isNew = v.editing === "new";
      const name = f.get("name").trim();
      const body = { vault: v.which, name, user: f.get("user").trim(), password: f.get("password"), totp: f.get("totp"), note: f.get("note"), domains: f.get("domains").split(/[\s,]+/).filter(Boolean) };
      // A password that lives in a root-only file on a device: lmice reads
      // it there (lmice vault add --from); this page never has it.
      const fromDevice = f.get("from_device") || "", fromPath = (f.get("from_path") || "").trim();
      if (fromDevice || fromPath) {
        if (!fromDevice || !fromPath.startsWith("/")) { vaultMessage("Pick the device and give the file's full path (it starts with /)."); return; }
        if (body.password || body.totp || body.note) { vaultMessage("A password read from a file takes no typed password, code or note here: save it first, then edit it for those."); return; }
        delete body.password; delete body.totp; delete body.note;
        body.from_device = fromDevice; body.from_path = fromPath;
      } else if (isNew && !body.password && !body.note) { vaultMessage("Give a password, or press Generate password."); return; }
      vaultMessage("Saving…");
      try {
        const before = vaultEntry(name);
        const saved = await vaultAction("add", body);
        // lmice's refusal under -o json comes back as its answer.
        if (saved?.error) throw new Error(saved.error.message || "lmice refused it");
        const ask = f.get("ask") === "on";
        if (ask !== !!before?.ask) await vaultAction("ask", { vault: v.which, name, on: ask });
        v.editing = null;
        const read = body.from_path ? ` ${saved?.bytes ?? "?"} bytes read as root from ${fromDevice}:${fromPath} (sha256 ${saved?.sha256_prefix ?? "?"}…).` : "";
        vaultMessage((isNew ? `Saved ${name}.` : `Saved changes to ${name}.`) + read);
      } catch (error) { vaultMessage(`Not saved: ${error.message}`); return; }
      state.views.changes = null;
      loadVault(true);
    }
    async function showFromVault(name) {
      const v = state.vault;
      try {
        const value = (await vaultAction("reveal", { vault: v.which, name })).value;
        const box = $("vaultShown");
        box.hidden = false;
        box.innerHTML = `<b>${esc(v.which)}/${esc(name)}</b> <code class="secret">${esc(value)}</code> <button data-vault-hide type="button">Hide</button>`;
        clearTimeout(state.vaultShownTimer);
        state.vaultShownTimer = setTimeout(() => { box.hidden = true; box.innerHTML = ""; }, 30000);
      } catch (error) { vaultMessage(`Not shown: ${error.message}`); }
    }
    async function rotateClient(form) {
      const f = new FormData(form), client = f.get("client").trim(), key = f.get("key").trim(), service = f.get("service").trim();
      askConfirm(`lmice vault rotate-client ${client} --key ${key}${service ? ` --service ${service}` : ""}`, `Gives ${client} a new sign-in secret, written into its settings file${service ? `, then restarts ${service}` : ""}. Nobody sees it.`, async () => {
        $("vaultClientMessage").textContent = "rotating…";
        try { const r = await vaultAction("rotate-client", { client, key, service }); $("vaultClientMessage").textContent = r.detail || r.message || "done"; }
        catch (error) { $("vaultClientMessage").textContent = `failed: ${error.message}`; }
      });
    }
    async function findForVault(add) {
      const v = state.vault, form = $("vaultFind"), out = $("vaultFindResult");
      if (!form.reportValidity()) return;
      const key = new FormData(form).get("key").trim();
      out.hidden = false; out.textContent = add ? "finding and adding…" : "looking on every device…";
      try {
        const result = await vaultAction("find", { vault: v.which, name: v.editing, key, add });
        out.textContent = result.detail || "nothing found";
        if (add) loadVault(true);
      } catch (error) { out.textContent = `failed: ${error.message}`; }
    }
    async function copyFromVault(kind, name) {
      const v = state.vault;
      try {
        let value = "";
        if (kind === "user") value = vaultEntry(name)?.user || "";
        else if (kind === "code") value = (await vaultAction("code", { vault: v.which, name })).value;
        else value = (await vaultAction("reveal", { vault: v.which, name })).value;
        await navigator.clipboard.writeText(value);
        if (kind === "user") { vaultMessage(`Copied the user of ${name}.`); return; }
        vaultMessage(`Copied the ${kind === "code" ? "one-time code" : "password"} of ${name}. The clipboard is cleared after 30 s, or when you come back to this page.`);
        setTimeout(() => navigator.clipboard.writeText("").catch(() => window.addEventListener("focus", () => navigator.clipboard.writeText("").catch(() => {}), { once: true })), 30000);
      } catch (error) { vaultMessage(`Not copied: ${error.message}`); }
    }
