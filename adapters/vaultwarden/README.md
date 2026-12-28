# Vaultwarden through lmice

A password server for Bitwarden's own apps (Vaultwarden, AGPL-3.0), set up the
same way on every Linux host with Docker. lmice knows it as the component
`components/vaultwarden.toml`; these files are all it takes.

- `compose.yaml`: the settings every host shares. It listens on 127.0.0.1 only,
  sign-ups are off, there is no admin page, organizations are off by default,
  and the image is pinned by digest. Why each setting: the last section.
- `vaultwardenctl`: writes a host's own values (`.env` beside its copy of
  `compose.yaml`), starts the service, invites people and reports health. Run
  `vaultwardenctl --help` for the details.
- `test.sh`: checks the script and the compose file without touching the host
  (`sh adapters/vaultwarden/test.sh`).

## A new host

From lmice's checkout on the host, with Docker, as an account that may use it:

```
adapters/vaultwarden/vaultwardenctl install /srv/vaultwarden --domain https://NAME:8449 -n
adapters/vaultwarden/vaultwardenctl install /srv/vaultwarden --domain https://NAME:8449 -y
```

`--domain` is the address people type in their apps. It must be HTTPS, because
Bitwarden's web vault requires it. The service listens on `127.0.0.1:8449`
(`--port` changes that). The host's HTTPS front points there: on a tailnet
host, the line install prints (`tailscale serve --bg --https=8449
http://127.0.0.1:8449`); elsewhere, a reverse proxy such as Caddy. The data
lives in `DIR/data` (`--data` changes that), readable only by the account that
runs it. Back that folder up with the service stopped.

## People

```
vaultwardenctl invite person@example.org -y
```

The service stops for about 15 seconds. The same image runs once on its data
with no network and its admin API open, records the invitation, and the
service starts again. The person then creates the account with exactly that
address in a Bitwarden app: "Logging in on" (desktop: "Accessing"),
"Self-hosted", Server URL = the domain.

## Updates

A new image is a reviewed change to the pin in `compose.yaml`, at least 14 days
after its release. On each host it then takes `vaultwardenctl install -y`
from the updated checkout. Install keeps the host's values, and keeps a
changed file as `.bak-DATE` first.

## Organizations (shared vaults)

They are off (`VAULTWARDEN_ORG_CREATION_USERS=none` in the host's `.env`).
What the licences say, as their projects write it (not legal advice):
Vaultwarden builds its web vault from Bitwarden's GPL-3.0 code only, and
organizations, collections and groups are in that GPL part; the enterprise
features (single sign-on, SCIM, some policies, Secrets Manager) are under the
Bitwarden License, and Vaultwarden offers few of them. Which variant of
Bitwarden's apps the app stores ship is not public. To turn organizations on:
`all`, or a comma-separated list of addresses, then `vaultwardenctl install -y`.

## Why each setting

The quotes are from Vaultwarden's `.env.template`.

- `SIGNUPS_ALLOWED=false`: nobody registers on their own; an account starts
  from an invitation (`vaultwardenctl invite`), which registration accepts
  with sign-ups off.
- No `ADMIN_TOKEN`: "If not set, the admin panel is disabled". The invite
  opens the admin API only in a one-off container with no network.
- `INVITATIONS_ALLOWED=false`: organization admins cannot invite; the admin
  invite above does not depend on it.
- `ORG_CREATION_USERS=none`, `EMERGENCY_ACCESS_ALLOWED=false`: the features
  with the most code that shares keys between accounts stay off until wanted.
- `SENDS_ALLOWED=false`: a Send's link would open only where the server is
  reachable.
- `PASSWORD_HINTS_ALLOWED=false`, `SHOW_PASSWORD_HINT=false`: no hint stored
  on the server.
- `DISABLE_ICON_DOWNLOAD=true` with `ICON_CACHE_TTL=0`: no request to a site
  to fetch its icon.
- `PUSH_ENABLED=false`: mobile push goes through Bitwarden's relay and needs
  an id from Bitwarden; the apps sync when opened instead.
  `ENABLE_WEBSOCKET=true` keeps live sync for the web vault and desktop apps.
- `IP_HEADER=X-Forwarded-For` with `IP_HEADER_TRUSTED_PROXIES=172.16.0.0/12`:
  "the client IP is used for the login and admin rate limits", so only
  Docker's gateway, where the HTTPS front's requests arrive, may set it.
- `ROCKET_PORT=8080`: the image's default port 80 needs root; it runs as the
  host's account.
- 127.0.0.1 only, with an HTTPS front: "The web-vault requires the use of
  HTTPS" (Vaultwarden's README).
