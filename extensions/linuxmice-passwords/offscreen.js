// Chromium's offscreen document: the service worker has no clipboard, so
// it asks this page to empty it.
chrome.runtime.onMessage.addListener((message) => {
  if (message?.type !== "empty-clipboard" || message.target !== "offscreen") return;
  const onCopy = (event) => { event.clipboardData.setData("text/plain", ""); event.preventDefault(); };
  document.addEventListener("copy", onCopy, { once: true });
  document.execCommand("copy");
});
