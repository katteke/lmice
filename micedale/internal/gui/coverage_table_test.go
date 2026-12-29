package gui

// guiCoverage is every lmice command path and its place in the GUI, one per
// line: PATH | KIND | WHAT [| runs=WORDS] [| page=attention]. The checks are
// in coverage_test.go.
//
//	view     a GET route: the test asks it and checks lmice runs PATH
//	job      a job request (KIND k=v ...): the test checks its words
//	handler  another page handler: FILE: a literal it holds
//	exempt   why the GUI has none (a terminal for a hidden password, the
//	         install line itself, plumbing, Windows only, CLI-only by
//	         decision); "not done yet" is never a reason
//	todo     not in the GUI yet: the gap, shown honestly
//
// runs= names the words lmice runs when they are not PATH's own (lmice
// leave is a workspace switch); page=attention marks a job whose kind comes
// from Attention's JSON, so the page does not name it itself.
const guiCoverage = `
agents                  | view    | /v1/linuxmice/agents
agents browser          | job     | agents-browser-on device=d1
agents desktop          | job     | agents-desktop-on device=d1
agents park             | job     | agents-park device=d1
agents box              | exempt  | runs a coding tool in a terminal, inside a box on the machine it is typed on; the GUI hosts no terminal
agents outsider         | exempt  | uses the local Codex login and selected files from the current directory, or a verified direct phone message through the assistant bridge
agents voice            | handler | voice.go: "agents", "voice"
agents chat             | exempt  | reads one JSON request from stdin for a local chat client. The management GUI does not broker model conversations.
agents account          | todo    | the agents' own account (lmagent): its state and setup on a page with the plan before the yes; today the command alone
agents setup            | exempt  | Windows only: run on the PC itself, which is never the GUI's machine
agents start            | job     | agents-start device=d1
agents stop             | job     | agents-stop device=d1
app                     | view    | /v1/linuxmice/apps | runs=app list
app list                | view    | /v1/linuxmice/apps
appdata                 | exempt  | Windows only: run on the PC itself, outside any packaged app, which the GUI's machine never is
appdata copy            | exempt  | Windows only: run on the PC itself, outside any packaged app, which the GUI's machine never is
apply                   | exempt  | applied on the machine it runs on, which is never the GUI's: its parts' commands (lmice setup apply, lmice agents setup) are lmice.exe's on the Windows PC itself; drift shows on that machine's Attention, its fix lmice apply -n
app open                | todo    | an application's handoff link (T3 Code's pairing buttons went with T3 Code, 2026-11-24)
app update              | job     | app-update id=sample
app status              | todo    | one application's health; the Apps page shows the list only
app inspect             | todo    | one application's source, policy and owner
app plan                | todo    | an application's install plan
app apply               | todo    | applying an approved plan
app remove              | todo    | removing an application, its data kept
attention               | exempt  | the live list asks every device for a minute or more: the Attention page shows the last regular run (attention last), and its Check now runs that run (attention notify)
attention failed        | exempt  | plumbing: systemd runs it when Attention's scheduled run fails
attention last          | view    | /v1/linuxmice/attention
attention log           | view    | /v1/linuxmice/attentionlog
attention notify        | job     | attention-notify
attention schedule      | job     | schedule-on id=attention | runs=schedules on attention
back                    | job     | execute-switch a=d1 b=d2 | runs=workspace switch
backups                 | view    | /v1/linuxmice/backups
backups pull            | job     | backups-pull
backups schedule        | job     | schedule-on id=backups | runs=schedules on backups
backups usb             | job     | backups-usb
backups verify          | job     | backups-verify
batch                   | exempt  | plumbing: Attention's own run reads each Windows PC once and its reads take their answers from it
browsers                | view    | /v1/linuxmice/browsers
browsers add            | job     | browsers-add id=ext device=d1 a=brave b=Default
browsers stage          | todo    | copying an extension to its fixed folder on a device
browsers update         | job     | browsers-update
changes                 | view    | /v1/linuxmice/changes
config                  | view    | /v1/linuxmice/config
config attention        | view    | /v1/linuxmice/config?name=attention
config get              | exempt  | plumbing: the Rust part reads one part of the settings through it until its readers move to lmice.toml; the GUI's settings view (config) shows the same parts
config import           | exempt  | a one-time move of the machine's own settings files into its lmice.toml, run once in a terminal on that machine; the GUI's settings view (config) shows the result
config move             | exempt  | a one-time move of the machine's own fleet folder into its lmice.toml, state and notes, run once in a terminal on that machine; the GUI's settings view (config) shows the result and what still points at the old folder
config notes            | todo    | copying the notes coding agents start from onto another device: Attention names the command, no page runs it yet
config write-fleet      | exempt  | plumbing: the Rust part writes lmice.toml's fleet through it once lmice.toml holds the fleet
checkouts               | view    | /v1/linuxmice/checkouts
checkouts update        | job     | checkouts-update
checkouts hygiene       | exempt  | plumbing: the git integration's scan of every checkout, which Attention reads; its items show on the Attention page
checkouts add           | todo    | a repository into a device's checkouts in the fleet file: the Checkouts page lists them but does not add one yet
checkouts remove        | todo    | a repository out of a device's checkouts in the fleet file: the Checkouts page does not remove one yet
checkouts origin        | todo    | where the checkouts push and pull (GitHub, the Forgejo copy while GitHub is down): the Checkouts page does not show origin or switch it yet
checkouts pull          | exempt  | plumbing: the hourly timer or the PC's sign-in task runs it; the Checkouts page's Update does the same by hand
checkouts schedule      | job     | schedule-on id=checkouts | runs=schedules on checkouts
clean                   | job     | clean device=d1
clean schedule          | job     | schedule-on id=clean | runs=schedules on clean
clean journal-cap       | todo    | capping the journal for good (a journald drop-in, a tweak): the GUI runs clean as a job, not the cap yet
conversations           | view    | /v1/linuxmice/conversations
conversations copy      | job     | conversations-copy
cve                     | view    | /v1/linuxmice/cve
debloat                 | view    | /v1/linuxmice/debloat?device=d1
debloat apply           | job     | debloat-apply id=telemetry device=d1
debloat undo            | job     | debloat-undo id=telemetry device=d1
deps                    | view    | /v1/linuxmice/deps
deps fix                | job     | deps-fix id=CVE-2026-1 device=d1
deps unused             | job     | deps-unused id=~/code/x a=why
deps globals            | todo    | the global tools a device installed (npm, bun, uv, pipx, cargo) and putting them back; the rebuild runs them
deps globals apply      | exempt  | a step of lmice fleet rebuild, which the Rebuild job runs; by hand on the terminal
deps used               | job     | deps-used id=~/code/x
describe                | view    | /v1/linuxmice/describe?device=d1
desktop                 | todo    | a device's desktop: its viewer listens on the machine lmice desktop runs on, so the GUI has to serve it
display                 | view    | /v1/linuxmice/display?device=d1
display virtual         | job     | display-on device=d1
drill                   | view    | /v1/linuxmice/drill
drill end               | job     | drill-end device=d1
drill keep              | job     | drill-keep device=d1 a=standby
egress                  | view    | /v1/linuxmice/privacy | runs=privacy
egress allow            | job     | egress-allow id=example.org a=why
egress note             | job     | egress-note id=example.org a=what
egress watch            | job     | egress-watch device=d1 a=2m
egress report           | view    | /v1/linuxmice/egress-report?device=d1
egress deny             | todo    | adding a host to the deny list
egress block            | todo    | writing the deny list into a device's hosts block
eol                     | view    | /v1/linuxmice/eol
events                  | view    | /v1/linuxmice/events
files                   | view    | /v1/linuxmice/files?device=d1&path=~
files copy              | job     | files-copy a=d1:~/x b=d2:~/
find                    | view    | /v1/linuxmice/find
fleet                   | view    | /v1/linuxmice/devices | runs=fleet status
fleet add               | todo    | adding one device to the fleet file without joining it
fleet apply             | job     | fleet-apply device=d1
fleet asked             | view    | /v1/linuxmice/asked
fleet capture           | job     | fleet-capture
fleet code              | handler | linuxmice.go: "fleet", "code", "--os"
fleet diff              | view    | /v1/linuxmice/fleetdiff
fleet exec              | exempt  | runs any command on a device: CLI-only by decision (a page that runs any command is too powerful; the handbook's deliberately not done)
fleet fetch             | job     | fleet-fetch device=d1 a=~/x b=~/y
fleet file              | view    | /v1/linuxmice/fleetfile
fleet forget            | job     | fleet-forget id=d1
fleet join              | job     | fleet-join id=newbox a=user@host
fleet list              | exempt  | the same devices as fleet status, which the Devices page shows
fleet move              | todo    | making a WSL-managed Windows PC a native device
fleet reach             | handler | reach.go: "fleet", "reach", name, "--auto"
fleet rename            | job     | fleet-rename id=d1 a=desk
fleet rebuild           | exempt  | CLI-only by decision: the GUI shows the rebuild command, it does not run it (the handbook)
fleet restore           | exempt  | the restore step of a rebuild, which stays CLI-only by decision
fleet schedule          | job     | schedule-on id=fleet | runs=schedules on fleet
fleet send              | job     | fleet-send device=d1 a=~/x b=~/y
fleet standalone        | view    | /v1/linuxmice/standalone
fleet status            | view    | /v1/linuxmice/devices
flows                   | view    | /v1/linuxmice/flows
forgejo                 | todo    | the fleet's Forgejo through its API: a form for repo create, its plan first, then the yes
forgejo access          | todo    | whether a device reads Forgejo's copies of GitHub, and the read-only deploy keys that let it, with the plan before the yes
forgejo repo            | todo    | a new empty repository in a Forgejo organization (private unless --public), with its plan before the yes
github                  | view    | /v1/linuxmice/github
github mirror           | job     | github-mirror
github schedule         | job     | github-schedule
github scan             | exempt  | runs after each github mirror (that job); its findings are the Attention page's github-scan items
github status           | view    | /v1/linuxmice/githubpush
github push             | job     | github-push id=linuxmice
github keys             | todo    | which devices reach GitHub over SSH with their own key, and adding the missing ones to the account with the vault's token: the GitHub page does not show or add them yet
guard                   | view    | /v1/linuxmice/guard?device=d1
guard install           | job     | guard-install
guard scan              | job     | guard-scan
guard actions           | job     | guard-actions
guard check             | todo    | what a push from a repository would be refused for
gui                     | handler | fleetband.go: "gui", "--format", "json"
gui color               | todo    | a fleet's colour and label in the GUI
gui open                | exempt  | opens the GUI itself in lmice-app or the browser with a one-time sign-in link; the sign-in page names it
guide                   | exempt  | the terminal's and agents' map of commands; the GUI's pages are its own map
handover                | view    | /v1/linuxmice/handover
handover status         | view    | /v1/linuxmice/handover | runs=handover
handover checklist      | job     | handover-checklist id=box
handover find           | view    | /v1/linuxmice/handover | runs=handover
handover clear          | job     | handover-clear id=box device=d1
handover pack           | job     | handover-pack id=box device=d1
handover purge          | job     | handover-purge id=box device=d1
handover receipt        | job     | handover-receipt id=box a=~/receipt.json
handover-system         | exempt  | plumbing: lmice handover status and purge ask it for the units, files and images of [handover.purge]; the Handover page shows them as extras
handover-system look    | exempt  | plumbing: lmice handover status and purge read the units, files and images through it; the Handover page shows them as extras
harden                  | view    | /v1/linuxmice/harden
harden apply            | job     | harden-apply device=d1
harden fix              | exempt  | Windows firewall changes require elevation on the local PC
harden off              | job     | harden-off device=d1
harden undo             | exempt  | restores the local Windows firewall record on the PC that made it
hardware                | view    | /v1/linuxmice/hardware
hardware compare        | view    | /v1/linuxmice/hardware
health                  | view    | /v1/linuxmice/health
heat                    | view    | /v1/linuxmice/heat?device=d1
heat --now              | view    | /v1/linuxmice/heat?now=1&device=d1
heat --fleet            | view    | /v1/linuxmice/heat?fleet=1
heat schedule           | job     | schedule-on id=heat | runs=schedules on heat
hold                    | job     | hold device=d1 a=4h
hold off                | job     | hold-off device=d1
https                   | view    | /v1/linuxmice/https
https acme              | job     | https-acme id=production a=it@example.com b=company/cloudflare-dns items=*.example.com,example.com
https add               | job     | https-add id=app a=8080 b=http://127.0.0.1:8080
https apply             | job     | https-apply
https names             | job     | https-names device=d1
https remove            | job     | https-remove id=app
https schedule          | job     | schedule-on id=https | runs=schedules on https
https trust             | job     | https-trust device=d1
identity                | view    | /v1/linuxmice/identity
identity authenticator  | handler | linuxmice.go: "identity", "authenticator", "on"
identity email          | handler | linuxmice.go: "identity", "email"
identity password       | handler | linuxmice.go: "identity", "password"
identity recovery-codes | handler | linuxmice.go: "identity", "recovery-codes"
identity remember       | handler | linuxmice.go: "identity", "remember"
identity setup          | exempt  | the first person's sign-in, made in a terminal on the device: before it nobody can sign in to the GUI
identity username       | handler | linuxmice.go: "identity", "username"
inbox                   | view    | /v1/linuxmice/inbox
inbox on                | job     | inbox-on
integrations            | view    | /v1/linuxmice/integrations
integrations disable    | job     | integration-disable id=gitdcy device=d1
integrations enable     | job     | integration-enable id=gitdcy device=d1
intrusion               | view    | /v1/linuxmice/intrusion
intrusion known         | job     | intrusion-known id=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA a=phone
inventory               | view    | /v1/linuxmice/inventory?device=d1
inventory carried       | todo    | which of a device's setup a move installs and which it leaves (the workbench): fleet rebuild's setup step names them, no page shows them yet
inventory compare       | view    | /v1/linuxmice/compare?a=d1&b=d2
inventory runtimes      | view    | /v1/linuxmice/runtimes
inventory unknown       | todo    | what a device's job needs that a move brings back by no group, and its workbench: fleet capture names the first, no page shows them yet
ios                     | view    | /v1/linuxmice/ios?device=d1
ios build               | job     | ios-build id=app device=d1
ios install             | job     | ios-install id=app device=d1
ios push                | todo    | pushing an app's code to the Mac (a folder on the GUI's machine)
keys                    | exempt  | lists the local Windows user's SSH keys and rejects remote targets
keys load               | exempt  | requires a local passphrase prompt and the user's SSH agent
keys protect            | exempt  | displays the generated passphrase once on the Windows desktop
lan                     | view    | /v1/linuxmice/lan
leave                   | job     | execute-switch a=d1 b=d2 | runs=workspace switch
link                    | view    | /v1/linuxmice/links
link on                 | exempt  | Windows only: run on the PC itself, which is never the GUI's machine
link off                | exempt  | Windows only: run on the PC itself, which is never the GUI's machine
lost                    | view    | /v1/linuxmice/lost
lost found              | job     | lost-found id=d1
malware                 | view    | /v1/linuxmice/malware
malware run             | job     | malware-run
malware schedule        | job     | schedule-on id=malware | runs=schedules on malware
mcp                     | exempt  | serves lmice to an AI agent over stdio; no page runs it
mcp check               | exempt  | starts each agent's lmice MCP entry on the machine it runs on, as the agent does; Attention reads it and shows an entry that does not start
modules                 | view    | /v1/linuxmice/modules
modules off             | job     | module-off id=ios
modules on              | job     | module-on id=ios
net                     | view    | /v1/linuxmice/net
net add                 | job     | net-add id=phone a=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
net join                | job     | net-join device=d1
net member              | exempt  | plumbing: the steps net join runs on a Mac member over SSH, never started by a person
net policy              | job     | net-policy
net remove              | job     | net-remove id=phone
net ssh-allow           | job     | net-ssh-allow device=d1
open                    | exempt  | opens a terminal (a TTY) on a device; a web page is not a terminal
org                     | view    | /v1/linuxmice/org
org fix                 | job     | org-fix id=screen-lock device=d1
pages                   | view    | /v1/linuxmice/pages
pages fetch             | job     | pages-fetch id=report
pages schedule          | job     | schedule-on id=pages | runs=schedules on pages
ports                  | view    | /v1/linuxmice/ports?device=d1
ports outside           | todo    | a server's closed ports tried from outside on their own: Attention shows a port that answers (services' finding), no page runs it
ports kex               | todo    | which key exchange each of the fleet's encrypted links uses: a read-only command, no page shows it yet
ports wall              | todo    | the provider's firewall against the web front's ranges: Attention shows a difference, no page shows the rules or runs wall apply
power                   | view    | /v1/linuxmice/power?device=d1
power set               | job     | power-set id=balanced device=d1
power lid               | job     | power-lid id=stay-on device=d1
power screen            | job     | power-screen id=5 device=d1
power lock              | job     | power-lock id=5 device=d1
power sleep             | job     | power-sleep id=never device=d1
power lowpower          | job     | power-lowpower id=on a=battery device=d1
power recover           | view    | /v1/linuxmice/power-recover?device=d1
power recover on        | job     | power-recover device=d1
power recover off       | todo    | a part turned off on a device (lmice power recover off PART -d D): the Power page has no switch per part yet, only Turn on for every part that is off
private                 | exempt  | the store is on the machine it is typed on and never leaves it; the GUI's machine shows no other machine's private items, not even their names
private list            | exempt  | the store is on the machine it is typed on and never leaves it; the GUI's machine shows no other machine's private items, not even their names
private add             | exempt  | encrypts a file of the machine it is typed on, which the GUI never names or moves
private init            | exempt  | a passphrase typed in the owner's own terminal
private verify          | exempt  | a passphrase typed in the owner's own terminal
private open            | exempt  | a passphrase typed in the owner's own terminal
private close           | exempt  | wipes the folder in memory on the machine it is typed on, after a passphrase typed in the owner's own terminal opened it
processes               | exempt  | Windows only: the PC's own processes, read on the PC itself, which is never the GUI's machine
privacy                 | view    | /v1/linuxmice/privacy
privacy fix             | job     | privacy-fix id=agents device=d1
privacy dns-filter      | todo    | the DNS filter's plan and switch
projects                | view    | /v1/linuxmice/projects
projects tidy           | job     | projects-tidy
quiz                    | todo    | asking each coding agent its fixed questions (it spends the agents' usage)
remove                  | job     | remove id=opencode device=d1
rescue                  | view    | /v1/linuxmice/rescue | runs=rescue status
rescue status           | view    | /v1/linuxmice/rescue
rescue atlas            | todo    | renders the local rescue atlas tree or HTML file; the Recovery page shows rescue status only
rescue action           | todo    | plans or runs a rescue action by id; the Recovery page shows rescue status only
root                    | view    | /v1/linuxmice/root
root install            | exempt  | needs sudo's password typed in a terminal (the owner's own step)
roll                    | exempt  | runs in the release host's checkout and pushes its commits as its git user after the repository's checks, the person's or agent's own step there; the Tools page's roll (tools roll) is its last step
rootuse                 | view    | /v1/linuxmice/rootuse
router                  | view    | /v1/linuxmice/router
router history          | view    | /v1/linuxmice/routerhistory
router leases           | exempt  | plumbing: the router's DHCP table as lmice lan reads it; the LAN page shows it
router watch            | job     | router-watch-on
sandbox                 | exempt  | Windows only: Windows Sandbox on the PC itself, which is never the GUI's machine
sandbox run             | exempt  | Windows only: Windows Sandbox on the PC itself, which is never the GUI's machine
sandbox stop            | exempt  | Windows only: Windows Sandbox on the PC itself, which is never the GUI's machine
schedules               | view    | /v1/linuxmice/schedules?device=d1
schedules off           | job     | schedule-off id=tests
schedules on            | job     | schedule-on id=tests
selfhost                | view    | /v1/linuxmice/selfhost
server                  | view    | /v1/linuxmice/server?device=d1
server setup            | job     | server-setup device=d1
server backup           | view    | /v1/linuxmice/server-backup
server members          | view    | /v1/linuxmice/server-members?device=d1
server members add      | job     | server-member-add id=laptop a=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= device=d1
server members remove   | job     | server-member-remove id=laptop device=d1
server members move     | job     | server-member-move id=laptop a=north device=d1
server site             | exempt  | runs on the site device itself as its admin (its key is made there and never leaves it, and the head may only read a site); the Servers page's Members shows the line to run there after a site's add
server join             | exempt  | runs on the Windows PC that joins, in a step Windows' own prompt (UAC) approves there; its key and the preshared key are made in that step and never leave the PC but to the server, so no page could run it for the PC
servers                 | view    | /v1/linuxmice/servers
servers reboot          | job     | server-reboot id=vps
servers update          | job     | server-update id=vps
services                | view    | /v1/linuxmice/services?device=d1
services logs           | view    | /v1/linuxmice/logs?device=d1&name=app.service
services restart        | job     | service-restart id=app.service device=d1
secrets                 | todo    | the whole list of secrets lying outside the vault; Attention shows its items, the page with every finding is not built
secrets forget          | exempt  | takes a typed password out of an agent's transcript on the machine itself, asked at its own terminal
secrets scan            | todo    | scanning a folder named by hand for secrets
setup                   | job     | setup-check device=d1 | runs=setup
setup apply             | job     | setup-apply device=d1
setup confirm           | todo    | confirming suggested package names for another system ([rename.SYSTEM]): a move and setup apply -n print the command
setup save              | job     | setup-save device=d1
setup install           | todo    | installing one winget program on a Windows PC, checked against its manifest hash and signature
setup schedule          | exempt  | Windows only: lmice.exe's daily save on the PC itself, which is never the GUI's machine
setup windows           | todo    | writing the WSL setup folder for a Windows laptop
setup copy              | todo    | the daily copy's age, the fleet notes it lacks and the vaults it holds
setup restore-vault     | exempt  | run on a new PC itself, at its terminal: each vault is opened once with its passphrase after
signin                  | handler | signin.go: func (s *Server) handleSession(
signin app              | job     | signin-app device=d1
signin end-others       | handler | signin.go: case "end-others":
signin list             | handler | fleet.html: api("/v1/session")
signins                 | view    | /v1/linuxmice/signins
signins decoys          | exempt  | plumbing: an adapter's container test fills a throwaway HOME with fake sign-in files before its traced run
signins scan            | exempt  | plumbing: the adapters' build and install checks run it on the folder they built or staged; the list it judges by is the GUI's view
signins trace           | exempt  | plumbing: an adapter's container test judges its traced run's strace log; the list it judges by is the GUI's view
skills                  | view    | /v1/linuxmice/skills?device=d1
skills install          | job     | skills-install id=all
space                   | view    | /v1/linuxmice/disk?device=d1
space data              | job     | space-data-restore device=d1 b=d2 a=d3
space check             | exempt  | plumbing: an agent's exit code before heavy work; the disk page shows the free space it reads
ssh                     | view    | /v1/linuxmice/ssh
ssh allow               | job     | ssh-allow id=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA device=d1
ssh keys-only           | job     | ssh-keys-only device=d1
ssh revoke              | job     | ssh-revoke id=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA device=d1
sso                     | view    | /v1/linuxmice/sso
sso gui                 | job     | sso-gui
sso rollback            | job     | sso-rollback id=motehold
sso switch              | job     | sso-switch id=motehold
standby                 | view    | /v1/linuxmice/standby
standby set             | todo    | naming the device that stands by for the controller
standby hand-back       | todo    | handing a takeover back
standby take-over       | todo    | taking over from the nightly backup
steps                   | view    | /v1/linuxmice/steps
steps run               | job     | steps-run id=app/step device=d1
sync                    | job     | sync
tailnet                 | view    | /v1/linuxmice/tailnet
tests                   | view    | /v1/linuxmice/tests
tests run               | job     | tests-run
tests schedule          | job     | schedule-on id=tests | runs=schedules on tests
tools                   | view    | /v1/linuxmice/tools
tools install           | job     | tool-install id=gitdcy device=d1
tools installer         | view    | /v1/linuxmice/installer
tools publish           | job     | tool-publish id=gitdcy
tools prune             | job     | tool-prune
tools roll              | job     | tools-roll id=gitdcy
tools schedule          | job     | schedule-on id=tools | runs=schedules on tools
tools signing           | job     | tools-signing device=d1 | page=attention
tools status            | exempt  | the same view as lmice tools, whose page is /v1/linuxmice/tools
tools update            | job     | tool-update id=gitdcy device=d1
tweaks                  | view    | /v1/linuxmice/tweaks?device=d1
tweaks note             | job     | tweaks-note id=name device=d1 a=what
uninstall               | view    | /v1/linuxmice/uninstall-plan?device=d1
upkeep                  | view    | /v1/linuxmice/upkeep
vault                   | handler | vault.go: []string{"vault", "--format", "json"}
vault list              | exempt  | the same view as lmice vault, whose page is /v1/linuxmice/vault
vault add               | handler | vault.go: "--yes", "vault", "add"
vault agents            | handler | vault.go: "--yes", "vault", "agents"
vault policy            | handler | vault.go: "--yes", "vault", "policy"
vault ask               | handler | vault.go: "--yes", "vault", "ask"
vault code              | handler | vault.go: "vault", "code", spec
vault find              | handler | vault.go: "vault", "find", spec
vault protect           | handler | vault_open.go: "--yes", "vault", "protect"
vault push              | handler | vault.go: case "remove", "rotate", "push":
vault remove            | handler | vault.go: case "remove", "rotate", "push":
vault requests          | handler | vault.go: []string{"vault", "--format", "json"}
vault rotate            | handler | vault.go: case "remove", "rotate", "push":
vault rotate-client     | handler | vault.go: "--yes", "vault", "rotate-client"
vault show              | handler | vault.go: "vault", "reveal", spec
vault target            | handler | vault.go: "--yes", "vault", "target"
vault uses              | handler | vault.go: "--yes", "vault", "uses"
vault sudo              | job     | ssh-keys-only-sudo id=agents device=d1 | page=attention
vault fill              | exempt  | plumbing: an agent desktop's integration types a login with it, unseen by the agent
vault http              | exempt  | a web request with a secret for an agent or a script that never sees it; a person copies the secret on the Vault page
vault run               | exempt  | a program run with a secret in its environment for an agent or a script; a person copies the secret on the Vault page
vault import            | todo    | logins from another password manager's export file
vault init              | todo    | making the vault's keys on a node without one
vpn use                 | todo    | a saved server by its name; the VPN page has no picker of the device's saved configs yet
vpn                     | view    | /v1/linuxmice/vpn
vpn on                  | todo    | setting a device's VPN up (-n, then -y) from the provider's config on the device: a terminal on the device, which the config never leaves; the VPN page says the command
vpn off                 | job     | vpn-off device=d1
vpn kill-switch         | job     | vpn-kill-switch id=on device=d1
watch                   | view    | /v1/linuxmice/watch
watch set               | job     | watch-set id=d2 device=d1
watch test              | job     | watch-test device=d1
watch schedule          | job     | watch-schedule-on device=d1
windows                 | view    | /v1/linuxmice/windows?device=d1
windows run             | exempt  | runs any command on a Windows PC: CLI-only by decision, like fleet exec
windows space           | view    | /v1/linuxmice/windows-space?device=d1
windows ssh             | job     | windows-ssh device=d1
workspace               | view    | /v1/linuxmice/map | runs=workspace map
workspace carry         | job     | plan-carry a=d1 b=d2
workspace diff          | view    | /v1/linuxmice/diff?location=~/code/x&a=d1&b=d2
workspace manifest      | exempt  | plumbing: workspace map collects it from each device
workspace map           | view    | /v1/linuxmice/map
workspace retire        | job     | plan-retire a=d1 b=d2
workspace switch        | job     | plan-switch a=d1 b=d2
workspace sync          | job     | plan-sync a=d1 b=d2
`
