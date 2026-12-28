# Gatus through lmice

Always-on checks, alerts and a status page (Gatus, Apache-2.0), set up the
same way on every Linux host with Docker. lmice knows it as the component
`components/gatus.toml`; these files are all it takes. What is checked is the
owner's: a folder of YAML files in the owner's own repository, which install
copies in.

- `compose.yaml`: the settings every host shares. The image is pinned by
  digest; the container runs as the host's account with a read-only root, no
  capabilities and 128 MB at most, on the host's network so a check reaches
  what the host reaches.
- `gatusctl`: writes a host's own values (`.env` beside its copy of
  `compose.yaml`, 0600) and `config/lmice.yaml` (Gatus on 127.0.0.1 only,
  history in SQLite, the sign-in), copies the checks, starts the service,
  writes secrets and reports health. `gatusctl --help` has the details.
- `test.sh`: checks the script and the compose file without touching the host
  (`sh adapters/gatus/test.sh`).

## A new host

From lmice's checkout on the host, with Docker, as an account that may use it:

```
adapters/gatus/gatusctl install /srv/gatus --url https://NAME:8451 --checks /PATH/TO/CHECKS --issuer https://SIGN-IN --client-id gatus -n
adapters/gatus/gatusctl install /srv/gatus --url https://NAME:8451 --checks /PATH/TO/CHECKS --issuer https://SIGN-IN --client-id gatus -y
```

`--url` is the address people open; Gatus listens on `127.0.0.1:8451`
(`--port` changes that) and the host's HTTPS front points there: on a tailnet
host, `tailscale serve --bg --https=8451 http://127.0.0.1:8451`. The page and
its API need a sign-in through an OpenID Connect service (`--issuer`,
`--client-id`; `--subject` lets one account only). Register the client there
with the callback `URL/authorization-code/callback` and put its secret in
`.env` as `GATUS_OIDC_CLIENT_SECRET` (the sign-in service's own writer, or
`gatusctl set GATUS_OIDC_CLIENT_SECRET -y` from a pipe); Gatus refuses to
start without it, so install waits and says so. `--no-sign-in` exists for a
front that already signs people in; without either, install refuses.

## Checks

`--checks` may be given more than once: one folder per project whose checks
run here, side by side (a file name in two folders is refused). The folders
given replace the ones recorded; without `--checks`, install keeps them.

Each checks folder holds Gatus's own configuration minus `web`, `storage`,
`security` and `metrics` (install refuses a file that sets them): `ui`,
`alerting`, `endpoints`. A value the checks need from the host (a push
server's address, a topic, a token) is `${GATUS_NAME}` in the file and
`gatusctl set GATUS_NAME -y` (the value from standard input, never an
argument, never shown) on the host. After a change in the folder,
`gatusctl install -y` copies it in and restarts Gatus; when Gatus does not
answer within a minute, the previous checks go back and install fails with
the `docker logs` line to read.

## Updates

A new image is a reviewed change to the pin in `compose.yaml`, at least 14
days after its release, or at once when it fixes a known vulnerability (since
2026-11-17); that can be the publisher's
own `latest` build of its main branch, by digest, until a release is newer. On each host it then takes `gatusctl install -y` from
the updated checkout. Install keeps the host's values and secrets, and keeps a
changed file as `.bak-DATE` first.

## Why each setting

- 127.0.0.1 only, behind an HTTPS front: the page shows what is checked and
  how it answers; only the front decides who reaches it.
- A sign-in, always: Tailscale Serve offers the port to every device of the
  tailnet. Gatus's own OIDC sign-in sets its session cookie without the
  `HttpOnly` and `Secure` flags (its issue 1689, closed as not planned):
  behind an HTTPS-only front the second does not matter.
- No `metrics`: Gatus's `/metrics` answers without the sign-in (its issue
  1482), so it stays off.
- The host's network: a check reaches tailnet names and the host's own
  loopback services, as the host does; Gatus itself still listens on
  127.0.0.1 only.
- SQLite in the data folder: the history survives a restart. It is a record
  of checks, not data anyone needs back; a lost folder starts a new history.
