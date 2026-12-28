// LinuxMice Passwords' fill rules (from a security review): https only (this machine
// excepted), the login's own sites and not every subdomain, the frame's
// address checked again when the password goes in, a keyboard fill that
// asks first, and connections to the GUI's own address only.
//
// Node's own test runner, no packages: node --test extensions/
// It lives beside the extension, not in it, so `lmice browsers` does not
// ship it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const folder = new URL("./linuxmice-passwords/", import.meta.url);
const read = (name) => readFileSync(new URL(name, folder), "utf8");

// A page's frame, as the injected functions see it.
function frame(href, { password = true } = {}) {
  const field = (type) => ({
    type, value: "", disabled: false, readOnly: false, autocomplete: "",
    form: null, focus() {}, dispatchEvent() {},
    getBoundingClientRect: () => ({ width: 100, height: 20 }),
  });
  const user = field("text");
  const pass = field("password");
  const inputs = password ? [user, pass] : [user];
  const document = {
    querySelectorAll: (selector) => (selector === "input[type=password]" ? inputs.filter((i) => i.type === "password") : inputs),
  };
  return { href, user, pass, document };
}

// loadApi runs api.js with a browser whose tab has the given frames; a
// frame's address may change between the probe and the fill (navigates).
function loadApi(frames, navigates = {}) {
  let calls = 0;
  const context = {
    URL, Event: class { constructor(type) { this.type = type; } },
    HTMLInputElement: { prototype: {} },
    getComputedStyle: () => ({ visibility: "visible" }),
  };
  Object.defineProperty(context.HTMLInputElement.prototype, "value", {
    set(v) { this._value = v; this.value_ = v; }, get() { return this._value; }, configurable: true,
  });
  context.chrome = {
    storage: { local: { get: async () => ({}), set: async () => {}, remove: async () => {} } },
    scripting: {
      executeScript: async ({ target, func, args = [] }) => {
        calls++;
        const ids = target.frameIds ?? frames.map((_, i) => i);
        return ids.map((frameId) => {
          const f = frames[frameId];
          const href = calls > 1 && navigates[frameId] ? navigates[frameId] : f.href;
          const url = new URL(href);
          // The injected function runs in the frame: its location and document.
          context.location = { href, hostname: url.hostname, protocol: url.protocol };
          context.document = f.document;
          const run = vm.runInContext(`(${func.toString()})`, context);
          return { frameId, result: run(...args) };
        });
      },
    },
  };
  vm.createContext(context);
  vm.runInContext(read("api.js"), context);
  return context;
}

test("only https pages, or http on this machine, can be filled", () => {
  const api = loadApi([]);
  assert.equal(api.siteOf("https://github.com/login"), "github.com");
  assert.equal(api.siteOf("http://github.com/login"), "");
  assert.equal(api.siteOf("http://localhost:8080/"), "localhost");
  assert.equal(api.siteOf("http://127.0.0.1:3000/"), "127.0.0.1");
  assert.equal(api.siteOf("file:///etc/passwd"), "");
  assert.equal(api.siteOf("about:blank"), "");
});

test("a login fills its own sites, www. aside, not every subdomain", () => {
  const api = loadApi([]);
  assert.equal(api.matches("github.com", ["github.com"]), true);
  assert.equal(api.matches("www.github.com", ["github.com"]), true);
  assert.equal(api.matches("gist.github.com", ["github.com"]), false);
  assert.equal(api.matches("gist.github.com", ["github.com", "gist.github.com"]), true);
  assert.equal(api.matches("github.com.evil.example", ["github.com"]), false);
  assert.equal(api.matches("evilgithub.com", ["github.com"]), false);
});

test("the password goes only into frames of its site, checked again at fill time", async () => {
  const page = frame("https://github.com/login");
  const plain = frame("http://github.com/login");
  const sub = frame("https://gist.github.com/login");
  const api = loadApi([page, plain, sub]);
  assert.equal(await api.fillFrames(1, ["github.com"], "alex", "hunter2"), 1);
  assert.equal(page.pass._value, "hunter2");
  assert.equal(plain.pass._value, undefined, "an http page got the password");
  assert.equal(sub.pass._value, undefined, "a subdomain got the password");

  // The frame moves to another site between the probe and the fill.
  const moving = frame("https://github.com/login");
  const moved = loadApi([moving], { 0: "https://evil.example/login" });
  await moved.fillFrames(1, ["github.com"], "alex", "hunter2");
  assert.equal(moving.pass._value, undefined, "a frame that left the site got the password");
});

test("the shortcut opens the popup instead of filling, and only the GUI is reached", () => {
  const manifest = JSON.parse(read("manifest.json"));
  assert.deepEqual(Object.keys(manifest.commands), ["_execute_action"]);
  assert.equal(manifest.commands._execute_action.suggested_key.default, "Ctrl+Shift+L");
  const csp = manifest.content_security_policy.extension_pages;
  const connect = csp.split(";").map((part) => part.trim()).find((part) => part.startsWith("connect-src"));
  const address = vm.runInContext("DEFAULT_ADDRESS", loadApi([]));
  // The source names nobody's GUI: staging writes the address in.
  assert.equal(address, "https://lmice-gui.invalid:7346");
  assert.equal(connect, `connect-src ${address}`);
  assert.doesNotMatch(read("background.js"), /onCommand/);
});

test("a value is asked only for the tab's site, and the site goes with it", async () => {
  const api = loadApi([]);
  const sent = [];
  api.fetch = async (url, init) => {
    sent.push({ url, body: JSON.parse(init.body) });
    return { ok: true, status: 200, json: async () => ({ value: "v" }) };
  };
  const login = { vault: "personal", name: "github", domains: ["github.com"] };
  assert.equal(await api.revealFor(login, "password", "www.github.com"), "v");
  assert.deepEqual(sent[0].body, { vault: "personal", name: "github", field: "password", site: "www.github.com" });
  for (const site of ["", "gist.github.com", "example.com"]) {
    await assert.rejects(api.revealFor(login, "password", site), /This login is for github\.com/);
  }
  await assert.rejects(api.revealFor({ vault: "work", name: "note", domains: [] }, "password", "github.com"), /no site/);
  assert.equal(sent.length, 1, "a refused reveal reached the GUI");
});
