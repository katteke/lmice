// Sign-in page: lmice identity -o json, sso and the browsers that sign in.

    // A password field with dots and the eye button (the password can be
    // seen before Save, the standard dots until the eye is clicked).
    function passwordField(name, label) {
      return `<label>${esc(label)}<span class="pw-field"><input type="password" name="${name}" autocomplete="new-password" autocapitalize="none" spellcheck="false" maxlength="4096"><button type="button" class="eye" aria-label="Show password" aria-pressed="false"><svg class="open" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg><svg class="shut" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.6 5.1A10.9 10.9 0 0 1 12 5c7 0 11 7 11 7a18.5 18.5 0 0 1-3.2 4.1M6.6 6.6C3.4 8.6 1 12 1 12s4 7 11 7a10.8 10.8 0 0 0 5.4-1.4"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg></button></span></label>`;
    }
    const hoursText = (h) => h % 24 === 0 && h >= 24 ? (h === 24 ? "1 day" : `${h / 24} days`) : (h === 1 ? "1 hour" : `${h} hours`);

    function renderIdentity(data) {
      const canChange = state.caps?.actions_enabled;
      const dis = canChange ? "" : "disabled";
      const remember = data.remember || { hours: 8, set: false, default_hours: 8 };
      $("cards").innerHTML = `<div class="card"><strong>Accounts</strong><span>${esc(data.detail || "")}</span></div>`;
      // In a browser signed in as the device (the token, lmice signin, a
      // link) the password and the authenticator app are never set; these
      // say where they are, shown once loadBrowsers knows (ADR 0107).
      const keys = (data.users || []).map((u) => u.username || u.email);
      const terminal = `In a terminal on ${esc(state.caps?.device || "the device that runs the sign-in service")}`;
      const asDevice = `This browser is signed in as the device (the token, <code>lmice signin</code> or a link), which never sets`;
      $("view").innerHTML = `<div id="browsers" data-section="browsers"><div class="panel muted">loading browsers…</div></div>` +
        `<div class="panel" data-section="password"><h3>Your sign-in password</h3><p class="muted">One strong password, at the sign-in service only: the apps that sign in through it (below) never see it, they get a short-lived token. Type it twice; the eye shows what you typed. Saving ends your sign-ins at the sign-in service, so you sign in once more with the new one.</p>` +
        `<p data-person-only hidden>${pill("info")} ${asDevice} the password. The first setup is one command, ${terminal.charAt(0).toLowerCase() + terminal.slice(1)} (or on a PC that reaches the fleet, <code>lmice.exe</code>): ${keys.map((k) => `<code>lmice identity setup --user ${esc(k)}</code>`).join(" · ")}; it asks the password twice, shows the authenticator app's QR code and asks its code, shows recovery codes once and binds the vault. Here only once you are signed in with your password and authenticator app.</p>` +
        (data.users || []).map((u) => { const key = u.username || u.email; return `<form class="vault-form" data-identity-password="${esc(key)}" autocomplete="off"><input type="text" name="username" value="${esc(key)}" autocomplete="username" hidden>${passwordField("new", `New password for ${key}`)}${passwordField("again", "The same again")}<div class="toolbar"><button class="primary" type="submit" disabled>Save password…</button><span class="muted" role="status">At least 14 characters, the same twice.</span></div></form>`; }).join("") +
        `<p class="muted"><code>lmice identity password --user NAME</code> (asks twice in a terminal)</p></div>` +
        `<div class="panel" data-section="authenticator"><h3>Authenticator app</h3><p class="muted">A second factor for the password: your phone's authenticator app (time-based, 6 digits). The QR code and its key are shown in this browser only, once; then confirm with the code your app shows, and save the recovery codes that follow (each signs in once if the phone is lost).</p>` +
        `<p data-person-only hidden>${pill("info")} ${asDevice} up the authenticator app: ${keys.map((k) => `<code>lmice identity setup --user ${esc(k)}</code>`).join(" · ")} does it, ${terminal.charAt(0).toLowerCase() + terminal.slice(1)} (the password's part above).</p>` +
        (data.users || []).map((u) => { const key = u.username || u.email; return `<p><b>${esc(u.name || key)}</b> (<code>${esc(key)}</code>): ${u.authenticator === "on" ? pill("on") + " asks for the app's code" : u.authenticator === "pending" ? pill("warn") + " set up but not confirmed" : pill("off") + " password only"}</p>
        <div class="toolbar">${u.authenticator === "on"
          ? `<button class="danger" data-identity="authenticator-off" data-email="${esc(key)}" type="button" ${dis}>Turn the authenticator off…</button>`
          : `<button class="primary" data-identity="authenticator-on" data-email="${esc(key)}" type="button" ${dis}>Set up an authenticator app</button>`}
          <button data-identity="recovery-codes" data-email="${esc(key)}" type="button" ${dis}>New recovery codes…</button></div>
        <div id="identitySecret-${esc(key)}"></div>`; }).join("") +
        `<p class="muted"><code>lmice identity authenticator on --user NAME</code></p></div>` +
        // Filled by loadBrowsers, which reads /v1/session (lmice sso gui).
        `<div class="panel" data-section="gui-signin"><h3>This GUI's password sign-in</h3><div id="guiSignin"><p class="muted">reading…</p></div><p class="muted"><code>lmice sso gui</code></p></div>` +
        `<div class="panel"><h3>How long a sign-in is remembered</h3><p>${pill(remember.set ? "on" : "info")} A sign-in at the sign-in service lasts <b>${esc(hoursText(remember.hours))}</b>${remember.set ? "" : " (the default)"}${remember.hours > remember.default_hours ? `, for an account with the authenticator app on; ${esc(hoursText(remember.default_hours))} for one without` : ""}. Within it, every app that signs in through it lets you in without the password.</p>
        <div class="toolbar"><select id="rememberHours">${[[0, "8 hours (the default)"], [24, "1 day"], [168, "7 days"], [720, "30 days"]].map(([h, label]) => `<option value="${h}"${(remember.set ? remember.hours : 0) === h ? " selected" : ""}>${label}</option>`).join("")}</select><button data-remember-save type="button" ${dis}>Save…</button><span class="muted" id="rememberMessage" role="status">Longer than 8 hours holds only with the authenticator app on.</span></div>
        <p class="muted"><code>lmice identity remember --hours N</code></p></div>` +
        `<div class="panel" data-section="apps"><h3>Apps that sign in through it</h3>` +
        ((data.clients || []).length ? `<div class="scroll"><table><thead><tr><th>App</th><th>Sends you back to</th><th>Secret</th><th></th></tr></thead><tbody>${data.clients.map((c) => `<tr><td><b>${esc(c.name)}</b><br><span class="muted mono">${esc(c.id)}</span></td><td class="detail mono">${c.callbacks.map(esc).join("<br>")}</td><td>${c.confidential ? "kept by the app, never shown" : "none (public)"}</td><td>${pill(c.enabled ? "on" : "off")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">None yet.</p>`) +
        `<div id="ssoApps"><p class="muted">loading the apps that can move to it…</p></div></div>` +
        `<div class="panel"><h3>Account details</h3><p class="muted">The other way in, for a browser on a device that has no lmice: your username and password at “Sign in with a password”. The email is only for apps that insist on one (Forgejo); nothing is sent to it.</p>` +
        ((data.users || []).length ? "" : `<p class="muted">No account at the sign-in service yet.</p>`) + (data.users || []).map((u) => { const key = u.username || u.email; return `<p><b>${esc(u.name || key)}</b>: <code>${esc(key)}</code> <span class="muted">${esc(u.email)}${(u.aliases || []).length ? `, also ${u.aliases.map(esc).join(", ")}` : ""}</span>${u.admin ? " (admin)" : ""}${u.enabled ? "" : ", disabled"}; last password sign-in ${esc(u.last_sign_in ? new Date(u.last_sign_in).toLocaleString() : "never")}${u.authenticator === "on" ? "; asks for an authenticator code" : ""}</p>
        <form class="vault-form" data-identity-account="${esc(key)}" data-username="${esc(u.username || "")}" data-email="${esc(u.email)}" data-name="${esc(u.name || "")}"><label>Username <input name="username" required pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" autocapitalize="none" spellcheck="false" value="${esc(u.username || "")}"></label><label>Email for apps <input name="email" type="email" required value="${esc(u.email)}"></label><label>Name <input name="name" value="${esc(u.name || "")}"></label><div class="toolbar"><button type="submit" ${dis}>Save account…</button><span class="muted" role="status">Apps keep knowing you; an old email keeps signing in.</span></div></form>`; }).join("") +
        `<p class="muted"><code>lmice identity</code></p></div>` +
        `<div class="panel"><h3>The LinuxMice app</h3><p class="muted">A LinuxMice icon to click on a device: it opens this GUI there, already signed in. In the app menu and on the desktop on Linux, in Applications on a Mac, in the Start menu and on the desktop of a Windows laptop that still has a LinuxMice WSL device. On a plain Windows PC, open this address in its browser and allow the code it shows.</p>
        <div class="toolbar"><select id="appDevice">${fleetDevices().map((d) => `<option>${esc(d)}</option>`).join("")}</select><button data-signin-app="add" type="button" ${dis}>Add the app…</button><button class="danger" data-signin-app="remove" type="button" ${dis}>Remove it…</button><span class="muted" id="appMessage" role="status"></span></div>
        <p class="muted"><code>lmice signin app --on DEVICE</code></p></div>`;
      loadBrowsers();
      loadSSO();
    }

    // identity-independent:begin (read by pagefixes_test.go through node)
    // When /v1/linuxmice/identity fails (for example when the vault module is
    // off), browser sessions (/v1/session) and SSO apps (/v1/linuxmice/sso)
    // still load and render independently.
    function renderIdentityUnavailable(error) {
      $("cards").innerHTML = "";
      $("view").innerHTML = `<div id="browsers" data-section="browsers"><div class="panel muted">loading browsers…</div></div>` +
        `<div class="panel" data-section="gui-signin"><h3>This GUI's password sign-in</h3><div id="guiSignin"><p class="muted">reading…</p></div><p class="muted"><code>lmice sso gui</code></p></div>` +
        failBox("Sign-in accounts", error) +
        `<div class="panel" data-section="apps"><h3>Apps that sign in through it</h3><div id="ssoApps"><p class="muted">loading the apps that can move to it…</p></div></div>`;
      loadBrowsers();
      loadSSO();
    }
    // identity-independent:end

    // The apps the services integration runs that can move to signing in through the
    // sign-in service (lmice sso, ADR 0125): one button each, its steps
    // shown as they ran, and the way back.
    async function loadSSO() {
      let view;
      try { view = await api("/v1/linuxmice/sso"); } catch (error) { $("ssoApps").innerHTML = `${failBox("Sign-in apps", error)}`; return; }
      const d = view.data;
      if (!d || !Array.isArray(d.apps)) { $("ssoApps").innerHTML = failBox("Sign-in apps", viewError(view)); return; }
      state.sso = d;
      $("ssoApps").innerHTML = `<h3>Move an app to it</h3><p class="muted">Each switch moves the app to its Go build and to signing in here, without asking a password: its secret goes from the sign-in service into its settings without being shown, its own password line is kept as a comment, and it gets an HTTPS address on the tailnet. The way back is one button too.</p>` +
        (d.apps.length ? d.apps.map((a) => `<div class="panel"><p><b>${esc(a.name)}</b> ${pill(a.state === "switched" ? "on" : a.state === "local" ? "info" : "warn")} ${a.state === "partial" ? `a switch stopped half way on ${esc(new Date(a.switched_at).toLocaleString())}: go back, fix the cause, then move it again` : a.state === "switched" ? `signs in here at <a href="${esc(httpURL(a.url))}" target="_blank" rel="noopener">${esc(a.url)}</a>${a.identity_mode ? ` (${esc(a.identity_mode)})` : ""}, since ${esc(new Date(a.switched_at).toLocaleString())}` : a.state === "local" ? `uses its own password; after the move: ${esc(a.url)}` : esc(a.next)}</p>
          <div class="toolbar">${a.state === "local" ? `<button class="primary" data-sso="switch" data-id="${esc(a.id)}" data-name="${esc(a.name)}" data-url="${esc(a.url)}" type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Move ${esc(a.name)} to Go with lmice sign-in…</button>` : ""}${a.state === "switched" || a.state === "partial" ? `<button class="danger" data-sso="rollback" data-id="${esc(a.id)}" data-name="${esc(a.name)}" type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Back to ${esc(a.name)}'s own password…</button>` : ""}<span class="muted" id="ssoMessage-${esc(a.id)}" role="status"></span></div>
          <div id="ssoResult-${esc(a.id)}"></div><p class="muted"><code>${esc(a.next)}</code></p></div>`).join("") : `<p class="muted">No app here has an [sso] table in its component file.</p>`);
    }

    // The steps of a switch or rollback as lmice sso reported them.
    function ssoSteps(job, id) {
      const d = job.view?.data;
      if (!d || !Array.isArray(d.steps)) return `<p>${pill("failed")} ${esc(job.view?.error || job.view?.output || job.state)}</p>`;
      const said = (d.said || []).filter((line) => !line.startsWith("Dry run"));
      return `<div class="scroll"><table><tbody>${d.steps.map((s) => `<tr><td>${pill(s.ok ? "ok" : "failed")}</td><td><b>${esc(s.step)}</b></td><td class="muted">${s.commands.length} command(s)</td></tr>`).join("")}</tbody></table></div>` +
        (said.length ? `<pre class="mono panel">${said.map(esc).join("\n")}</pre>` : "") +
        (!d.ok && d.action === "switch" && said.some((line) => line.startsWith("To undo what was done: lmice sso rollback")) ? `<div class="toolbar"><button class="danger" data-sso="rollback" data-id="${esc(id)}" data-name="${esc(d.name)}" type="button">Undo what was done…</button></div>` : "");
    }

    async function loadBrowsers() {
      let data;
      try { data = await api("/v1/session"); } catch (error) { $("browsers").innerHTML = `<div class="panel">browsers: ${esc(error.message)}</div>`; return; }
      document.querySelectorAll("[data-person-only]").forEach((p) => { p.hidden = !!data.person; });
      const guiSignin = $("guiSignin");
      // How a person signs in: the password alone where password_person is on.
      const how = data.password_person ? "password" : "password and authenticator app";
      if (guiSignin) guiSignin.innerHTML = data.password
        ? `<p>${pill("on")} People sign in to this GUI with their ${how} through this device's sign-in service; only that opens the Vault page and connects LinuxMice Passwords. ${data.person ? "This browser is signed in that way." : `<a href="/auth/oidc/start?view=identity">Sign in with a password</a>`}</p>`
        : `<p>${pill("off")} Nobody signs in to this GUI as a person yet, so the Vault page and LinuxMice Passwords stay closed. Turning it on registers this GUI at the sign-in service, writes its secret into micedale's settings without showing it and restarts micedale; your password and authenticator app stay yours to set (above).</p><div class="toolbar"><button class="primary" data-sso-gui type="button" ${state.caps?.actions_enabled ? "" : "disabled"}>Turn it on…</button><span class="muted" id="guiSigninMessage" role="status"></span></div>`;
      const when = (t) => new Date(t).toLocaleString();
      $("browsers").innerHTML = `<div class="panel"><h3>Browsers waiting to sign in</h3>` +
        ((data.waiting || []).length ? `<div class="scroll"><table><thead><tr><th>Code</th><th>Browser</th><th>Since</th><th></th></tr></thead><tbody>${data.waiting.map((w) => `<tr><td class="mono"><span class="muted">type it</span></td><td>${esc(w.browser)}${w.address ? ` <span class="muted">${esc(w.address)}</span>` : ""}</td><td class="muted">${esc(when(w.since))}</td><td>${w.extension && !data.person ? `<span class="muted">only you, signed in with your ${how}${data.password ? ` (<a href="/auth/oidc/start?view=identity">sign in</a>)` : ""}, can allow it</span>` : `<input data-signin-typed-code placeholder="${w.extension ? "the code your extension shows" : "the code that browser shows"}" autocomplete="off" spellcheck="false" size="12" aria-label="${w.extension ? "The code LinuxMice Passwords shows" : "The code the waiting browser shows"}"> <button class="primary" data-signin-allow-typed type="button">Allow</button>`}</td></tr>`).join("")}</tbody></table></div>`
          : `<p class="muted">None. A browser that is not signed in shows a code; type it here or run <code>lmice signin CODE</code>. Only allow a code you see on your own screen.</p>`) +
        `<p class="muted">LinuxMice Passwords: click it in the browser's toolbar and press Connect; its code appears here, and only you, signed in with your ${how}${data.person ? " (as now)" : data.password ? ` (<a href="/auth/oidc/start?view=identity">sign in</a>)` : " (this GUI's password sign-in is not set up yet)"}, can allow it.</p>` +
        `<div class="toolbar"><button data-signin-refresh type="button">Check again</button></div></div>` +
        `<div class="panel"><h3>Signed-in browsers</h3>` +
        ((data.browsers || []).length ? `<div class="scroll"><table><thead><tr><th>Browser</th><th>How</th><th>Since</th><th>Until</th></tr></thead><tbody>${data.browsers.map((b) => `<tr><td>${esc(b.browser)}${b.this ? ` ${pill("ok")} this one` : ""}</td><td class="muted">${esc(b.how)}${b.person ? ", by you" : ""}</td><td class="muted">${esc(when(b.since))}</td><td class="muted">${esc(when(b.until))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">None (this page was opened from the device itself).</p>`) +
        `<div class="toolbar"><button data-signin-out type="button">Sign this browser out</button><button class="danger" data-signin-others type="button">Sign every other browser out…</button></div>
        <p class="muted">A browser stays signed in for 30 days. <code>lmice signin</code> opens lmice signed in on the device you type it on.</p></div>`;
      jumpToSection();
    }

    async function identityAction(action, email, code, extra = {}) {
      return api(`/v1/linuxmice/identity/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.assign({ email, code }, extra)) });
    }

    // The password form: Save only when both fields hold the same password
    // of at least 14 characters; the password goes in the request body to
    // this GUI and from there to lmice on standard input, nowhere else.
    function passwordState(form) {
      const a = form.elements.new.value, b = form.elements.again.value;
      const why = !a ? "At least 14 characters, the same twice." : a.length < 14 ? `${14 - a.length} more character(s): at least 14.` : !b ? "Type it once more." : a !== b ? "The two differ." : "The two match.";
      form.querySelector("button[type=submit]").disabled = !(a.length >= 14 && a === b) || !state.caps?.actions_enabled;
      form.querySelector("[role=status]").textContent = why;
    }
    $("view").addEventListener("input", (event) => {
      const form = event.target.closest("form[data-identity-password]");
      if (form) passwordState(form);
    });
    $("view").addEventListener("change", (event) => {
      if (event.target.matches("input[data-codes-saved]")) event.target.closest(".toolbar").querySelector("button[data-codes-done]").disabled = !event.target.checked;
    });
    $("view").addEventListener("submit", (event) => {
      const form = event.target.closest("form[data-identity-password]");
      if (!form) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      const user = form.dataset.identityPassword, status = form.querySelector("[role=status]");
      if (form.elements.new.value !== form.elements.again.value || form.elements.new.value.length < 14) { passwordState(form); return; }
      askConfirm(`lmice identity password --user ${user}`, `Gives ${user} the new password. Your sign-ins at the sign-in service end; you sign in once more with it.`, async () => {
        status.textContent = "saving…";
        try {
          const r = await identityAction("password", user, "", { password: form.elements.new.value });
          form.reset();
          form.querySelectorAll("input[name=new], input[name=again]").forEach((i) => { i.type = "password"; });
          form.querySelectorAll("button.eye").forEach((b) => { b.setAttribute("aria-pressed", "false"); b.setAttribute("aria-label", "Show password"); });
          form.querySelector("button[type=submit]").disabled = true;
          status.textContent = r.detail || "saved";
        } catch (error) { status.textContent = `not saved: ${error.message}`; }
      });
    }, true);
