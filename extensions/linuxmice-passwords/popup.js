// LinuxMice Passwords popup: connect (pair with an approval code), then
// fill, copy, search, save and generate. Every value comes from the GUI
// when you use it and is not kept here.

/* global ext, DEFAULT_ADDRESS, settings, saveSettings, api, siteOf, revealFor, fillFrames, readLogin, putPassword */

const $ = (id) => document.getElementById(id);
const state = { tab: null, site: "", all: [], pollTimer: 0 };

// ---- Display mode: auto (night 21:00-07:00), night, normal, as the GUI.
const MODE_LABEL = { auto: "◐ Auto", night: "☾ Night", normal: "☀ Normal" };
function applyMode(setting) {
  const hour = new Date().getHours();
  document.documentElement.dataset.mode = setting === "auto" ? (hour >= 21 || hour < 7 ? "night" : "normal") : setting;
  $("mode").textContent = MODE_LABEL[setting] || MODE_LABEL.auto;
}
$("mode").addEventListener("click", async () => {
  const next = { auto: "night", night: "normal", normal: "auto" }[(await settings()).mode] || "auto";
  await saveSettings({ mode: next });
  applyMode(next);
});

// ---- Small helpers.
let toastTimer = 0;
function toast(text, bad = false) {
  const el = $("toast");
  el.textContent = text;
  el.className = bad ? "toast bad" : "toast";
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, bad ? 6000 : 2500);
}

function show(screen) {
  for (const id of ["connect", "pairing", "main"]) $(id).hidden = id !== screen;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children) node.append(child);
  return node;
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text);
  ext.runtime.sendMessage({ type: "clear-clipboard-later" }).catch(() => {});
  toast(`${what} copied; the clipboard is emptied in 30 s`);
}

async function guard(work) {
  try {
    await work();
  } catch (error) {
    if (error.status === 401) {
      await start();
      $("connectNote").textContent = "This browser was signed out. Connect again.";
      return;
    }
    toast(error.message, true);
  }
}

// ---- Connecting.
async function start() {
  clearInterval(state.pollTimer);
  const s = await settings();
  applyMode(s.mode);
  if (s.token) return openMain(s);
  if (s.pairing && s.pairing.expires > Date.now()) return showPairing(s.pairing);
  $("address").value = s.address || DEFAULT_ADDRESS;
  show("connect");
}

$("connectForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const note = $("connectNote");
  note.className = "note";
  let origin;
  try {
    const address = new URL($("address").value.trim());
    if (address.protocol !== "https:") throw new Error("not https");
    origin = address.origin;
  } catch (_) {
    note.textContent = `The GUI's https address, ${DEFAULT_ADDRESS} (this extension reaches no other).`;
    return;
  }
  // The only site this extension talks to; asked for at this click.
  const granted = await ext.permissions.request({ origins: [`${origin}/*`] }).catch(() => false);
  if (!granted) {
    note.textContent = "The browser needs your permission to reach that address.";
    return;
  }
  await saveSettings({ address: origin });
  note.textContent = "Asking for a code…";
  try {
    const answer = await api("/v1/passwords/pair", { method: "POST", body: { browser: browserName() }, auth: false });
    const pairing = { id: answer.id, secret: answer.secret, code: answer.code, expires: Date.now() + answer.expires_in * 1000 };
    await saveSettings({ pairing });
    showPairing(pairing);
  } catch (error) {
    note.className = "note bad";
    note.textContent = error.message;
  }
});

function browserName() {
  const agent = navigator.userAgent;
  const name = navigator.brave ? "Brave" : /Firefox\//.test(agent) ? "Firefox" : /Edg\//.test(agent) ? "Edge" : "Chromium";
  const system = /Windows/.test(agent) ? "Windows" : /Mac OS X/.test(agent) ? "Mac" : /Linux/.test(agent) ? "Linux" : "";
  return system ? `${name} on ${system}` : name;
}

function showPairing(pairing) {
  show("pairing");
  $("code").textContent = pairing.code;
  $("pairingNote").className = "note";
  $("pairingNote").textContent = "Waiting for you to allow it…";
  const poll = async () => {
    try {
      const answer = await api(`/v1/passwords/pair?id=${encodeURIComponent(pairing.id)}&secret=${encodeURIComponent(pairing.secret)}`, { auth: false });
      if (answer.status === "approved") {
        clearInterval(state.pollTimer);
        await saveSettings({ token: answer.token });
        await ext.storage.local.remove("pairing");
        toast("Connected");
        start();
      } else if (answer.status === "gone") {
        clearInterval(state.pollTimer);
        await ext.storage.local.remove("pairing");
        $("pairingNote").className = "note bad";
        $("pairingNote").textContent = "The code ran out (codes last ten minutes). Connect again.";
      }
    } catch (error) {
      $("pairingNote").textContent = error.message;
    }
  };
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(poll, 2000);
  poll();
}

$("cancelPairing").addEventListener("click", async () => {
  await ext.storage.local.remove("pairing");
  start();
});

// ---- Connected.
async function openMain(s) {
  show("main");
  $("connectedTo").textContent = new URL(s.address).host;
  [state.tab] = await ext.tabs.query({ active: true, currentWindow: true });
  state.site = siteOf(state.tab?.url || "");
  setView("site");
}

function setView(view) {
  document.querySelectorAll(".tabs button").forEach((b) => {
    const on = b.dataset.view === view;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  for (const name of ["site", "all", "save", "generate"]) $(`view-${name}`).hidden = name !== view;
  if (view === "site") guard(loadSite);
  if (view === "all") guard(loadAll);
  if (view === "save") { prepareSave(); guard(loadVaults); }
  if (view === "generate") guard(generate);
}
document.querySelector(".tabs").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-view]");
  if (button) setView(button.dataset.view);
});

async function loadSite() {
  const list = $("siteLogins");
  list.replaceChildren();
  const site = $("site");
  if (!state.site) {
    site.textContent = "This page is not a website LinuxMice can fill.";
    return;
  }
  site.replaceChildren("Logins for ", el("strong", {}, state.site));
  const { logins } = await api(`/v1/passwords/logins?site=${encodeURIComponent(state.site)}`);
  if (!logins.length) {
    list.append(el("li", { class: "empty" }, "No login for this site yet. Sign in once, then use Save."));
    return;
  }
  for (const login of logins) list.append(loginRow(login, true));
  // Ctrl+Shift+L opens this popup: Enter then fills the first login, after
  // you saw which one and for which site.
  list.querySelector("button.primary")?.focus();
}

async function loadAll() {
  if (!state.all.length) state.all = (await api("/v1/passwords/logins?all=1")).logins;
  renderAll();
  $("search").focus();
}

function renderAll() {
  const words = $("search").value.toLowerCase().split(/\s+/).filter(Boolean);
  const found = state.all.filter((login) => {
    const text = `${login.vault} ${login.name} ${login.user} ${login.domains.join(" ")}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
  const list = $("allLogins");
  list.replaceChildren();
  if (!found.length) list.append(el("li", { class: "empty" }, words.length ? "Nothing matches." : "The vault has no logins yet."));
  for (const login of found.slice(0, 100)) list.append(loginRow(login, false));
}
$("search").addEventListener("input", renderAll);

function loginRow(login, here) {
  // Only for this tab's site, which must be one of the login's own.
  const reveal = (field) => revealFor(login, field, state.site);
  const actions = el("div", { class: "actions" });
  if (state.site && state.tab) {
    actions.append(el("button", {
      type: "button", class: "primary",
      onclick: () => guard(async () => {
        const filled = await fillFrames(state.tab.id, login.domains, login.user, await reveal("password"));
        if (filled) { toast("Filled"); window.close(); return; }
        toast(here ? "No login form on this page; use Copy instead." : `This login is for ${login.domains.join(", ") || "no site"}; it is only put into those sites. Copy it instead.`, true);
      }),
    }, "Fill"));
  }
  actions.append(el("button", { type: "button", onclick: () => guard(async () => copy(await reveal("password"), "Password")) }, "Copy password"));
  if (login.user) actions.append(el("button", { type: "button", onclick: () => guard(() => copy(login.user, "User name")) }, "Copy user"));
  if (login.has_totp) actions.append(el("button", { type: "button", onclick: () => guard(async () => copy(await reveal("code"), "Code")) }, "Copy code"));
  return el("li", { class: here ? "login here" : "login" },
    el("div", { class: "who" }, el("span", { class: "name" }, login.name), el("span", { class: "vault" }, login.vault)),
    el("div", { class: "user" }, login.user || "no user name"),
    here || !login.domains.length ? "" : el("div", { class: "user" }, login.domains.join(" ")),
    actions);
}

// ---- Save.
function slug(host) {
  return (host || "").replace(/^www\./, "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[^A-Za-z0-9]+/, "").slice(0, 64);
}

function prepareSave() {
  if (!$("saveSite").value) $("saveSite").value = (state.site || "").replace(/^www\./, "");
  if (!$("saveName").value) $("saveName").value = slug(state.site);
}

// loadVaults offers the vaults the GUI names (every one in vault.toml; a
// GUI before it named them: the vaults of the logins), keeping the one
// chosen. With none known the select keeps its own first vault.
async function loadVaults() {
  const answer = await api("/v1/passwords/logins?all=1");
  const vaults = answer.vaults?.length ? answer.vaults : [...new Set((answer.logins || []).map((login) => login.vault))];
  if (!vaults.length) return;
  const select = $("saveVault");
  const chosen = select.value;
  select.replaceChildren(...vaults.map((vault) => el("option", {}, vault)));
  if (vaults.includes(chosen)) select.value = chosen;
}

$("readForm").addEventListener("click", () => guard(async () => {
  if (!state.tab || !state.site) { toast("This page has no form LinuxMice can read.", true); return; }
  const found = await readLogin(state.tab.id);
  if (!found.password) { toast("Type the password into the page first, then read it.", true); return; }
  $("saveSite").value = found.host.replace(/^www\./, "");
  if (!$("saveName").value) $("saveName").value = slug(found.host);
  $("saveUser").value = found.user;
  $("savePassword").value = found.password;
  toast("Read the page's form");
}));

$("showPassword").addEventListener("click", (event) => {
  const field = $("savePassword");
  const showing = field.type === "text";
  field.type = showing ? "password" : "text";
  event.target.textContent = showing ? "Show" : "Hide";
  event.target.setAttribute("aria-pressed", String(!showing));
});

$("saveForm").addEventListener("submit", (event) => {
  event.preventDefault();
  guard(async () => {
    const body = {
      vault: $("saveVault").value,
      name: $("saveName").value.trim(),
      user: $("saveUser").value.trim(),
      domains: $("saveSite").value.split(/[\s,]+/).map((d) => d.trim().toLowerCase()).filter(Boolean),
      password: $("savePassword").value,
    };
    await api("/v1/passwords/save", { method: "POST", body });
    $("saveForm").reset();
    state.all = [];
    toast(`Saved ${body.vault}/${body.name}`);
  });
});

// ---- Generate.
async function generate() {
  const { value } = await api(`/v1/passwords/generate?length=${$("length").value}`);
  $("generated").textContent = value;
}
$("length").addEventListener("input", () => { $("lengthValue").textContent = $("length").value; });
$("length").addEventListener("change", () => guard(generate));
$("regenerate").addEventListener("click", () => guard(generate));
$("copyGenerated").addEventListener("click", () => guard(() => copy($("generated").textContent, "Password")));
$("useGenerated").addEventListener("click", () => guard(async () => {
  const value = $("generated").textContent;
  if (!state.tab || !state.site) { toast("This page has no password field LinuxMice can fill.", true); return; }
  const count = await putPassword(state.tab.id, value);
  if (!count) { toast("No password field on this page.", true); return; }
  $("savePassword").value = value;
  toast(`Put in ${count} password field${count === 1 ? "" : "s"}; save the login once the site accepts it`);
}));

// ---- Disconnect: ends this browser's session on the GUI too.
$("disconnect").addEventListener("click", async () => {
  await api("/v1/passwords/signout", { method: "POST", body: {} }).catch(() => {});
  await ext.storage.local.remove(["token", "pairing"]);
  state.all = [];
  start();
});

start();
