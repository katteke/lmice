# LinuxMice Passwords

Your own vault in the browser. It fills, copies and saves logins
from the LinuxMice vault (`lmice vault`) on every desktop you own:
Linux, macOS and Windows, in Brave (or any Chromium) and Firefox 128+. Not
for phones.

## How it works

- The vault stays where it is (on the device that serves the LinuxMice GUI).
  The extension talks only to that GUI, over the tailnet, at the
  address you give it once.
- **Connecting**: the popup shows a code; on the GUI's Sign-in page, signed
  in there with your password and authenticator app, you type that code next
  to LinuxMice Passwords and press Allow (the row shows no code, so a row
  another program started is never allowed by one click; since 0.3.0). `lmice signin CODE`, a local request on the GUI's device and the
  device token cannot allow it, since any program on that device can make
  those (an extension paired before that
  connects once more). The extension then holds a token for 30 days, named
  after you; it is listed on the Sign-in page with the other browsers and is
  signed out there (or with Disconnect in the popup).
- That token only opens the passwords routes (`/v1/passwords/*` in
  micedale). It is not a browser session, and the shared device token that
  agents use does not open them.
- A password is fetched when you fill or copy it and is not kept, and only
  for the site of the tab you are on: the GUI gives a value only when that
  site is one of the login's own (the sites inside its encryption, since
  0.3.0), so a login for another site is copied on the GUI's Vault page. A
  login is only filled into frames of its own sites, over https (plain http only on
  `localhost`): a page `example.com` never gets the `github.com` password,
  and `gist.github.com` gets it only when the login lists that host too
  (www. aside). Each frame checks its own address again as the password goes
  in. Every reveal is recorded in `lmice changes`, named after you and this
  browser. Copies are emptied from the clipboard after 30 seconds.
- It reaches only the GUI's address in its manifest, which `lmice browsers
  stage` writes in (the GUI's tailnet name, port 7346); the source carries
  `https://lmice-gui.invalid:7346`, a name that never resolves. No remote
  code, no analytics, no other network traffic.

What it does: logins for this site (Fill, Copy password, Copy user, Copy code
when a one-time code is stored), search all logins, Save this login (reads the
page's form when you ask), and Generate (copy it or put it in the page).
`Ctrl+Shift+L` opens it on this site's logins; Enter then fills the first
one, once you have seen which.

Tests: `node --test extensions/linuxmice-passwords.test.mjs` (Node's own
runner, kept outside this folder so it is not shipped).

## Installing

`lmice browsers` puts the current copy of this folder on a device and adds it
to a browser profile.

- **Brave / Chromium:** `brave://extensions` → Developer mode → Load
  unpacked → the folder `lmice browsers` staged. It stays installed and
  updates when the staged folder does.
- **LibreWolf:** `lmice browsers add linuxmice-passwords --browser librewolf
  --all-profiles` packs it into the profiles, with no click, and it stays
  there (the extension is never sent to Mozilla).
- **Mozilla's Firefox** keeps only extensions Mozilla signed, and this one
  stays private: there it loads only for one session
  (`about:debugging#/runtime/this-firefox` → Load Temporary Add-on →
  `manifest.json`).

Then click the toolbar icon, check the GUI address and press Connect.

## Moving from Proton Pass

Export from Proton Pass as CSV, then on the vault's device:

```
lmice vault import ~/Downloads/Proton\ Pass_export.csv --from proton --dry-run
lmice vault import ~/Downloads/Proton\ Pass_export.csv --from proton
```

Existing secrets are never replaced. Delete the plaintext export yourself
afterwards.

## Icons

`python3 extensions/make-icons.py` redraws `icons/` (standard library only).
