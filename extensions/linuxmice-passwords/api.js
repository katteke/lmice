// LinuxMice Passwords: the parts the popup and the background share.
//
// The extension talks to one LinuxMice GUI (micedale's /v1/passwords
// routes) with a bearer token it got by pairing: the popup shows an
// approval code, which you type on the GUI's Sign-in page, signed in with
// the password and the authenticator app, and Allow lets this browser in
// (`lmice signin CODE` cannot: any process on the GUI's device can run it;
// the row shows no code, so a look-alike row is never one click). Passwords
// are fetched one at a time when you fill or copy, for the site you are
// on, and never stored here.

/* exported ext, DEFAULT_ADDRESS, settings, saveSettings, api, ApiError,
   siteOf, revealFor, probeFrames, fillFrames, readLogin, putPassword */

const ext = globalThis.browser ?? globalThis.chrome;
// The GUI's address: the manifest's connect-src allows this one only, so a
// changed setting cannot send the token or a password anywhere else. The
// source carries a reserved name that never resolves; `lmice browsers stage`
// writes the GUI's address here and into the manifest.
const DEFAULT_ADDRESS = "https://lmice-gui.invalid:7346";

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

// { address, token, pairing: {id, secret, code, expires}, mode }
async function settings() {
  const stored = await ext.storage.local.get(["address", "token", "pairing", "mode"]);
  return { address: stored.address || DEFAULT_ADDRESS, token: stored.token || "", pairing: stored.pairing || null, mode: stored.mode || "auto" };
}

async function saveSettings(changes) {
  await ext.storage.local.set(changes);
}

// api calls the GUI. A 401 means this browser was signed out (or never
// paired): the token is dropped so the popup asks to connect again.
async function api(path, { method = "GET", body, auth = true } = {}) {
  const { address, token } = await settings();
  const headers = {};
  if (auth) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(`${address}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "omit", cache: "no-store" });
  } catch (_) {
    throw new ApiError(`Can't reach ${address}. Is this device on the tailnet?`, 0);
  }
  let data = {};
  try { data = await response.json(); } catch (_) { /* empty or not JSON */ }
  if (response.status === 401 && auth) {
    await ext.storage.local.remove("token");
  }
  if (!response.ok) throw new ApiError(data.error || `The GUI answered ${response.status}`, response.status);
  return data;
}

// siteOf is the host name of a page LinuxMice can fill, or "": https only,
// and plain http only on this machine itself (a page on http can be read
// and changed on the way, on any network).
function siteOf(url) {
  try {
    const parsed = new URL(url);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
    return parsed.protocol === "https:" || (parsed.protocol === "http:" && local) ? parsed.hostname.toLowerCase() : "";
  } catch (_) {
    return "";
  }
}

// matches mirrors the server: the host is one of the login's sites, www.
// aside. A subdomain only when the login lists it (github.com does not fill
// gist.github.com: a site's other hosts may serve other people's pages).
function matches(host, domains) {
  const plain = (name) => String(name || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  const h = plain(host);
  return Boolean(h) && (domains || []).some((d) => plain(d) === h);
}

// revealFor asks the GUI for one field of a login, for the site of this
// tab: the GUI gives a value only for one of the login's own sites (it
// checks the sites inside the login's encryption), so the popup asks only
// then and says why not otherwise.
async function revealFor(login, field, site) {
  if (!matches(site, login.domains)) {
    throw new ApiError(`This login is for ${(login.domains || []).join(", ") || "no site"}: open its site to use it here, or copy it on the GUI's Vault page.`, 0);
  }
  const answer = await api("/v1/passwords/reveal", { method: "POST", body: { vault: login.vault, name: login.name, field, site } });
  return answer.value;
}

// probeFrames lists the frames of a tab with a visible password field and
// their addresses, so a login is only ever put into a frame of its own site.
async function probeFrames(tabId) {
  const results = await ext.scripting.executeScript({
    target: { tabId, allFrames: true },
    func: () => {
      const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden"; };
      return { href: location.href, password: [...document.querySelectorAll("input[type=password]")].some(visible) };
    },
  }).catch(() => []);
  return results.filter((r) => r.result).map((r) => ({ frameId: r.frameId, host: siteOf(r.result.href), password: r.result.password }));
}

// fillFrames puts a user name and password into the login forms of the
// frames whose host is one of the login's sites. Each frame checks its own
// address again as the password goes in, since it may have moved on since
// the probe. Returns how many frames were filled.
async function fillFrames(tabId, domains, user, password) {
  const frames = (await probeFrames(tabId)).filter((f) => f.password && matches(f.host, domains));
  if (!frames.length) return 0;
  const results = await ext.scripting.executeScript({
    target: { tabId, frameIds: frames.map((f) => f.frameId) },
    args: [user, password, domains],
    func: (user, password, domains) => {
      // siteOf and matches again, inside the frame (an injected function
      // has only its own code).
      const plain = (name) => String(name || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
      const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
      const secure = location.protocol === "https:" || (location.protocol === "http:" && local);
      if (!secure || !domains.some((d) => plain(d) === plain(location.hostname))) return false;
      const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden" && !el.disabled && !el.readOnly; };
      const set = (el, value) => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        el.focus();
        setter.call(el, value);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
      };
      const pass = [...document.querySelectorAll("input[type=password]")].find(visible);
      if (!pass) return false;
      const scope = pass.form || document;
      const inputs = [...scope.querySelectorAll("input")].filter(visible);
      const before = inputs.slice(0, inputs.indexOf(pass)).reverse();
      const userField = before.find((el) => /^(text|email|tel)$/i.test(el.type) || el.autocomplete === "username");
      if (userField && user) set(userField, user);
      set(pass, password);
      return true;
    },
  });
  return results.filter((r) => r.result === true).length;
}

// readLogin reads the visible login form of the active tab's top frame
// after you ask to save it: the user name and the typed password.
async function readLogin(tabId) {
  const [result] = await ext.scripting.executeScript({
    target: { tabId },
    func: () => {
      const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
      const pass = [...document.querySelectorAll("input[type=password]")].filter(visible).find((el) => el.value) || null;
      let user = "";
      if (pass) {
        const scope = pass.form || document;
        const inputs = [...scope.querySelectorAll("input")].filter(visible);
        const before = inputs.slice(0, inputs.indexOf(pass)).reverse();
        user = (before.find((el) => /^(text|email|tel)$/i.test(el.type) && el.value) || {}).value || "";
      }
      return { host: location.hostname.toLowerCase(), user, password: pass ? pass.value : "" };
    },
  });
  return result?.result || { host: "", user: "", password: "" };
}

// putPassword puts a new password into every visible password field of the
// active tab's top frame (a sign-up or change-password form).
async function putPassword(tabId, password) {
  const [result] = await ext.scripting.executeScript({
    target: { tabId },
    args: [password],
    func: (password) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      let count = 0;
      for (const el of document.querySelectorAll("input[type=password]")) {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || el.disabled || el.readOnly) continue;
        setter.call(el, password);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        count++;
      }
      return count;
    },
  });
  return result?.result || 0;
}
