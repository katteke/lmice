// LinuxMice Passwords background: emptying the clipboard 30 seconds after a
// copy. Brave/Chromium run it as a service worker (api.js comes in through
// importScripts); Firefox loads api.js and this file as background scripts
// with a page of their own. Ctrl+Shift+L opens the popup (the manifest's
// _execute_action), where you see which login goes where before it fills.

/* global importScripts, ext */
if (typeof importScripts === "function") importScripts("api.js");

const CLEAR_ALARM = "clear-clipboard";

// Empties the clipboard from a page that has a document: Firefox's
// background page, or Chromium's offscreen document.
function emptyClipboard(doc) {
  const onCopy = (event) => { event.clipboardData.setData("text/plain", ""); event.preventDefault(); };
  doc.addEventListener("copy", onCopy, { once: true });
  doc.execCommand("copy");
}

async function clearClipboard() {
  if (typeof document !== "undefined") {
    emptyClipboard(document);
    return;
  }
  if (!ext.offscreen) return;
  if (!(await ext.offscreen.hasDocument())) {
    await ext.offscreen.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Empty the clipboard 30 seconds after a password was copied." });
  }
  await ext.runtime.sendMessage({ type: "empty-clipboard", target: "offscreen" });
  await ext.offscreen.closeDocument();
}

ext.runtime.onMessage.addListener((message) => {
  if (message?.type === "clear-clipboard-later") {
    ext.alarms.create(CLEAR_ALARM, { delayInMinutes: 0.5 });
  }
});

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === CLEAR_ALARM) clearClipboard().catch(() => {});
});
