package main

// A handover on a device whose lmice has no handover (lmice on macOS is its
// Go part alone): the controller does the work there over SSH, with the
// device's own tools (find, stat, git, tar, mv, rm, df; sha256sum on Linux,
// shasum on macOS) and the same rules: the same folders left out, the same
// hash cache, sent list, packages and receipts in the same state folder on
// the device, judged by the same `handoverJudge`. Clear moves only what a
// receipt covers, aside to ~/.local/share/linuxmice/retired there; purge
// comes after (ADR 0097's addendum).

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	handoverPlainRetiredRel = ".local/share/linuxmice/retired"
	handoverPlainStatKind   = "if stat -c %s . >/dev/null 2>&1; then so=-c; sf='F %s %Y %n'; sd='%d'; else so=-f; sf='F %z %m %N'; sd='%d'; fi\nexport so sf sd nl\n"
)

var handoverPlainScratchCount atomic.Uint64

func handoverPlainStateRel(name string) string {
	return ".local/state/linuxmice/handover/" + name
}

func handoverWithoutHandover(stdout, stderr string) bool {
	const said = "lmice handover is not in "
	return strings.Contains(stdout, said) || strings.Contains(stderr, said)
}

type handoverPlainOfflineError struct{ msg string }

func (e handoverPlainOfflineError) Error() string { return e.msg }

func handoverPlainAct(config, device, action string, def *HandoverDefinition, to string) HandoverDeviceState {
	t := handoverThere{config: config, device: device, definition: def}
	var (
		state HandoverDeviceState
		err   error
	)
	switch action {
	case "status":
		state, err = t.status()
	case "pack":
		state, err = t.pack(to)
	case "clear":
		state, err = t.clear()
	case "purge":
		state, err = t.purge()
	default:
		err = fmt.Errorf("unknown handover action %q", action)
	}
	if err != nil {
		return t.failed(err)
	}
	return state
}

func handoverPlainPart(config, device string, def *HandoverDefinition) (*HandoverPart, *HandoverDeviceState) {
	t := handoverThere{config: config, device: device, definition: def}
	part, err := t.checklist()
	if err != nil {
		st := t.failed(err)
		return nil, &st
	}
	return &part, nil
}

type handoverThere struct {
	config     string
	device     string
	definition *HandoverDefinition
}

type handoverPlainFile struct {
	index int
	rel   string
	size  uint64
	mtime int64
}

type handoverPlainLink struct {
	index  int
	rel    string
	target string
}

type handoverPlainUnreadable struct {
	index int
	rel   string
}

type handoverPlainTar struct {
	path    string
	entries []string
}

type handoverPlainService struct {
	index int
	file  string
	lines []string
}

type handoverPlainCacheEntry struct {
	size  uint64
	mtime int64
	sha   string
}

type handoverPlainRepo struct {
	rel       string
	branch    string
	head      string
	remote    bool
	localOnly []string
	err       string
}

type handoverPlainRaw struct {
	home         string
	darwin       bool
	docker       bool
	exists       []bool
	files        []handoverPlainFile
	links        []handoverPlainLink
	unreadable   []handoverPlainUnreadable
	ignored      map[string]bool
	repositories []handoverPlainRepo
	cache        map[string]handoverPlainCacheEntry
	cacheText    string
	sentLines    []string
	packLines    []string
	packsPresent map[string]bool
	tars         []handoverPlainTar
	receipts     handoverReceipts
	retired      []string
	services     []handoverPlainService
	folders      map[int][]string
	junkTool     string
	classified   []struct {
		index int
		json  string
	}
	unclassified []struct {
		index int
		code  string
	}
	ended bool
}

func (r *handoverPlainRaw) packageTar(p string) ([]string, bool) {
	dir, ok := strings.CutSuffix(p, ".tar")
	if !ok {
		return nil, false
	}
	folder := dir
	if i := strings.LastIndexByte(dir, '/'); i >= 0 {
		folder = dir[i+1:]
	}
	if folder == "" {
		return nil, false
	}
	for _, t := range r.tars {
		if t.path == p && handoverPackageTarLists(folder, t.entries) {
			return t.entries, true
		}
	}
	return nil, false
}

type handoverPlainGathered struct {
	raw          handoverPlainRaw
	paths        []HandoverPathState
	entries      []handoverEntry
	repositories []handoverPlainRepo
	sent         map[string]bool
	junk         handoverJunk
}

func handoverPlainFindName(name string) string {
	var b strings.Builder
	for _, c := range name {
		if strings.ContainsRune("*?[]\\", c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return shellQuote(b.String())
}

func handoverPlainPrunable(folder string) bool {
	if strings.ContainsRune(folder, '\n') {
		return false
	}
	for _, part := range strings.Split(folder, "/") {
		if part == ".git" {
			return false
		}
	}
	return true
}

func handoverPlainNamesExpression(names []string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = "-name " + handoverPlainFindName(n)
	}
	return strings.Join(parts, " -o ")
}

func (t handoverThere) name() string { return t.definition.Name }

func (t handoverThere) rels() ([]string, error) {
	out := make([]string, 0, len(t.definition.Paths))
	for _, p := range t.definition.Paths {
		rel, err := handoverRelative(p)
		if err != nil {
			return nil, err
		}
		out = append(out, rel)
	}
	return out, nil
}

func (t handoverThere) failed(err error) HandoverDeviceState {
	verdict := "error"
	var off handoverPlainOfflineError
	if errors.As(err, &off) {
		verdict = "offline"
	}
	return handoverFailed(t.device, t.name(), verdict, err.Error())
}

func (t handoverThere) run(script string, limit int, timeout time.Duration) (string, error) {
	r, err := handoverExecBounded(t.config, t.device, []string{"sh", "-c", script}, limit, timeout)
	if err != nil {
		return "", handoverPlainOfflineError{msg: err.Error()}
	}
	if r.Code == 255 {
		return "", handoverPlainOfflineError{msg: strings.TrimSpace(r.Stderr)}
	}
	if r.Code != 0 {
		code := "unknown"
		if r.Code >= 0 {
			code = strconv.Itoa(r.Code)
		}
		lastLine := "no answer"
		lines := strings.Split(r.Stderr, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			s := strings.TrimSpace(lines[i])
			if s != "" {
				lastLine = s
				break
			}
		}
		return "", fmt.Errorf("%s (exit %s): %s", t.device, code, lastLine)
	}
	return r.Stdout, nil
}

func (t handoverThere) put(files []struct {
	name  string
	bytes []byte
}) error {
	dir, err := os.MkdirTemp("", "lmice-handover-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, f := range files {
		local := filepath.Join(dir, f.name)
		if err := handoverWritePrivate(local, f.bytes); err != nil {
			return err
		}
		if err := handoverPushFile(t.config, t.device, local, handoverPlainStateRel(t.name())+"/"+f.name); err != nil {
			return fmt.Errorf("copy %s to %s: %w", f.name, t.device, err)
		}
	}
	return nil
}

func (t handoverThere) classifyScript(rels []string) (string, bool) {
	home, _ := handoverHome()
	b, ok := handoverJunkProvider(home)
	if !ok {
		return "", false
	}
	quoted := make([]string, len(rels))
	for i, r := range rels {
		quoted[i] = shellQuote(r)
	}
	return fmt.Sprintf(`cd "$HOME" || exit 1
cmd=%s
gp="$HOME/.local/bin/$cmd"; [ -x "$gp" ] || gp=$(command -v "$cmd" 2>/dev/null) || gp=
words=%s
printf 'M %%s\n' "$gp"
i=0
for p in %s; do
  if [ -n "$gp" ] && { [ -e "$p" ] || [ -L "$p" ]; }; then
    if j=$("$gp" $words "$p" 2>/dev/null); then
      printf 'N %%s %%s\n' "$i" "$(printf '%%s' "$j" | tr '\n' ' ')"
    else
      c=$?; printf 'n %%s %%s\n' "$i" "$c"
    fi
  fi
  i=$((i+1))
done
printf 'END\n'
`, shellQuote(b.Command), shellQuote(strings.Join(b.Words, " ")), strings.Join(quoted, " ")), true
}

func (t handoverThere) classify(rels []string) (handoverJunk, error) {
	script, ok := t.classifyScript(rels)
	if !ok {
		return newHandoverJunk(), nil
	}
	said, err := t.run(script, handoverPartOutput, handoverStatusTimeout)
	if err != nil {
		return handoverJunk{}, err
	}
	raw := handoverPlainParse(said, len(rels))
	if !raw.ended {
		return handoverJunk{}, fmt.Errorf("%s's classify stopped before its end; run it again", t.device)
	}
	return handoverPlainJunkThere(&raw, rels, t.device), nil
}

func (t handoverThere) listingScript(rels []string, junk *handoverJunk) string {
	name := t.name()
	skips := append(slices.Clone(handoverSkipDirs), t.definition.Skip...)
	own := t.definition.Skip
	pruneFor := func(names []string, git, folders bool) string {
		var inner []string
		if git {
			inner = append(inner, "-name .git")
		}
		if expr := handoverPlainNamesExpression(names); expr != "" {
			inner = append(inner, expr)
		}
		joined := strings.Join(inner, " -o ")
		if folders {
			if joined == "" {
				joined = `-name "*$nl*"`
			}
			joined += ` "$@"`
		}
		if joined == "" {
			return `\( -name "*$nl*" \) -prune -o`
		}
		return fmt.Sprintf(`\( -name "*$nl*" -o -type d \( %s \) \) -prune -o`, joined)
	}
	prune := pruneFor(skips, true, false)
	pruneKeepGit := pruneFor(skips, false, false)
	pruneJudged := pruneFor(own, true, true)
	pruneJudgedKeepGit := pruneFor(own, false, true)
	builds := handoverPlainNamesExpression(handoverBuildDirs)
	links := `-type l -exec sh -c 'for l do printf "L %s\n" "$l"; printf "T %s\n" "$(readlink "$l" | tr "\n" " ")"; done' sh {} +`
	closed := `-type d -exec sh -c 'for d do [ -r "$d" ] && [ -x "$d" ] || printf "D %s\n" "$d"; done' sh {} +`
	quotedRels := make([]string, len(rels))
	for i, r := range rels {
		quotedRels[i] = shellQuote(r)
	}
	quoted := strings.Join(quotedRels, " ")
	var walks strings.Builder
	for at, rel := range rels {
		var walk string
		if junk.judged[rel] {
			var folders []string
			for _, f := range junk.foldersUnder(rel) {
				if handoverPlainPrunable(f) {
					folders = append(folders, f)
				}
			}
			sort.Strings(folders)
			var w strings.Builder
			fmt.Fprintf(&w, "judged %s", shellQuote(rel))
			for _, f := range folders {
				fmt.Fprintf(&w, " -o -path %s", handoverPlainFindName(f))
			}
			walk = w.String()
		} else {
			walk = "list " + shellQuote(rel)
		}
		fmt.Fprintf(&walks, "if there %d %s; then %s; fi\n", at, shellQuote(rel), walk)
	}
	state := shellQuote(handoverPlainStateRel(name))
	var b strings.Builder
	b.WriteString(`look() {
  i=$1; shift; p=; n=0; last=$#
  for c do
    n=$((n+1)); p=${p:+$p/}$c
    if [ -L "$p" ]; then printf 'E %s link %s\n' "$i" "$n"; return; fi
    if [ ! -e "$p" ]; then printf 'E %s gone\n' "$i"; return; fi
    if [ ! -d "$p" ]; then
      if [ "$n" = "$last" ]; then printf 'E %s file\n' "$i"; else printf 'E %s gone\n' "$i"; fi
      return
    fi
  done
  q=$p
  while :; do
    if [ -e "$q/.git" ] || [ -L "$q/.git" ]; then printf 'E %s git %s\n' "$i" "$q"; return; fi
    case $q in */*) q=${q%/*} ;; *) break ;; esac
  done
  h=$(find "$p" -name .git -prune -print 2>/dev/null | head -n 1)
  if [ -n "$h" ]; then printf 'E %s holds %s\n' "$i" "${h%/.git}"; return; fi
  printf 'E %s present %s %s %s\n' "$i" "$(find "$p" ! -type d 2>/dev/null | wc -l | tr -d ' ')" "$(du -sk "$p" 2>/dev/null | cut -f1)" "$(find "$p" -type d -exec sh -c 'for d do [ -r "$d" ] && [ -x "$d" ] || echo; done' sh {} + 2>/dev/null | wc -l | tr -d ' ')"
}
`)
	fmt.Fprintf(&b, `cd "$HOME" || exit 1
umask 077
nl='
'
tab=$(printf '\t')
%sprintf 'H %%s\n' "$HOME"
printf 'S %%s\n' "$(uname -s)"
command -v docker >/dev/null 2>&1 && printf 'DOCKER\n'
t=$(mktemp -d "${TMPDIR:-/tmp}/lmice-handover.XXXXXX") || exit 1
trap 'rm -rf "$t"' EXIT
s=%s
tarlist() {
  [ -f "$1" ] && [ ! -L "$1" ] && tar -tf "$1" >/dev/null 2>&1 || return 0
  printf 'J %%s\n' "$1"
  tar -tf "$1" 2>/dev/null | sed -n '1,6s/^/j /p'
}
list() {
  find "$1" %s -type f -name '*.tar' -print >> "$t/tars"
  find "$1" %s -type f -exec stat $so "$sf" {} +
  find "$1" %s %s
  find "$1" %s %s
  find "$1" %s -type d \( %s \) -exec sh -c 'for d do git -C "$(dirname "$d")" check-ignore -q -- "$(basename "$d")" 2>/dev/null && printf "I %%s\n" "$d"; done' sh {} +
  find "$1" %s -type d -name .git -prune -print > "$t/gits"
  repos
}
judged() {
  p=$1; shift
  find "$p" %s -type f -name '*.tar' -print >> "$t/tars"
  find "$p" %s -type f -exec stat $so "$sf" {} +
  find "$p" %s %s
  find "$p" %s %s
  find "$p" %s -type d -name .git -prune -print > "$t/gits"
  repos
}
there() {
  if [ -e "$2" ] || [ -L "$2" ]; then printf 'P %%s 1\n' "$1"; any=1; return 0; fi
  printf 'P %%s 0\n' "$1"; return 1
}
repos() {
  while IFS= read -r g; do
    find "$g" -name "*$nl*" -prune -o -type f -exec stat $so "$sf" {} +
    find "$g" -name "*$nl*" -prune -o %s
    find "$g" -name "*$nl*" -prune -o %s
    [ -f "$g/HEAD" ] || continue
    d=${g%%/.git}
    printf 'G %%s\n' "$d"
    printf 'B %%s\n' "$(git -C "$d" symbolic-ref --short -q HEAD 2>/dev/null)"
    printf 'C %%s\n' "$(git -C "$d" rev-parse -q --verify 'HEAD^{commit}' 2>/dev/null)"
    printf 'O %%s\n' "$(git -C "$d" remote 2>/dev/null | head -n 1)"
    if git -C "$d" rev-list --all --not --remotes > "$t/rev" 2> "$t/err"; then
      awk '{print "V " $0}' "$t/rev"; printf 'W 0\n'
    else
      printf 'W 1 %%s\n' "$(head -n 1 "$t/err")"
    fi
  done < "$t/gits"
}
any=
%s# A package sent as one file: PACKAGE.tar beside its package folder.
[ -f "$t/tars" ] && while IFS= read -r f; do
  d=${f%%.tar}
  [ -d "$d" ] && [ ! -L "$d" ] && [ -f "$d/files.tar" ] && [ -f "$d/SHA256SUMS" ] && [ -f "$d/README.txt" ] && tarlist "$f"
done < "$t/tars"
[ -n "$any" ] && mkdir -p "$s/receipts" && chmod 700 "$s"
[ -f "$s/hashes.tsv" ] && awk '{print "X " $0}' "$s/hashes.tsv"
[ -f "$s/sent.txt" ] && awk '{print "Y " $0}' "$s/sent.txt"
if [ -f "$s/packs.tsv" ]; then
  awk '{print "Z " $0}' "$s/packs.tsv"
  while IFS= read -r l; do d=${l#*"$tab"*"$tab"*"$tab"*"$tab"}; [ -d "$d" ] && printf 'K %%s\n' "$d" && tarlist "$d.tar"; done < "$s/packs.tsv"
fi
for f in "$s"/receipts/*.txt; do [ -f "$f" ] || continue; b=${f##*/}; printf 'R %%s\n' "${b%%.txt}"; awk '{print "Q " $0}' "$f"; done
for f in %s/handover-%s-*; do [ -e "$f" ] || [ -L "$f" ] || continue; printf 'A %%s\n' "${f##*/}"; done
for p in %s; do printf '%%s\n%%%%h/%%s\n' "$HOME/$p" "$p"; done > "$t/pat"
for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist /etc/systemd/system/*.service "$HOME"/.config/systemd/user/*.service; do
  [ -f "$f" ] && grep -qF -f "$t/pat" -- "$f" 2>/dev/null || continue
  i=0
  for p in %s; do
    if grep -qF -e "$HOME/$p" -e "%%h/$p" -- "$f" 2>/dev/null; then
      printf 'U %%s %%s\n' "$i" "$f"
      grep -F -e "$HOME/$p" -e "%%h/$p" -- "$f" 2>/dev/null | head -n 20 | awk '{print "u " $0}'
    fi
    i=$((i+1))
  done
done
`,
		handoverPlainStatKind, state,
		prune, prune, prune, links, prune, closed, prune, builds, pruneKeepGit,
		pruneJudged, pruneJudged, pruneJudged, links, pruneJudged, closed, pruneJudgedKeepGit,
		links, closed,
		walks.String(),
		handoverPlainRetiredRel, name,
		quoted, quoted,
	)
	for i, folder := range t.definition.Purge.Folders {
		rel, err := handoverRelative(folder)
		if err != nil {
			continue
		}
		parts := strings.Split(rel, "/")
		qParts := make([]string, len(parts))
		for j, p := range parts {
			qParts[j] = shellQuote(p)
		}
		fmt.Fprintf(&b, "look %d %s\n", i, strings.Join(qParts, " "))
	}
	b.WriteString("printf 'END\\n'\n")
	return b.String()
}

func (t handoverThere) list(rels []string, junk *handoverJunk) (handoverPlainRaw, error) {
	said, err := t.run(t.listingScript(rels, junk), handoverPartOutput, handoverStatusTimeout)
	if err != nil {
		return handoverPlainRaw{}, err
	}
	raw := handoverPlainParse(said, len(rels))
	if !raw.ended {
		return handoverPlainRaw{}, fmt.Errorf("%s's listing stopped before its end; run it again", t.device)
	}
	if !strings.HasPrefix(raw.home, "/") {
		return handoverPlainRaw{}, fmt.Errorf("%s named no home folder (%q)", t.device, raw.home)
	}
	return raw, nil
}

func (t handoverThere) gather(hash bool) (handoverPlainGathered, error) {
	rels, err := t.rels()
	if err != nil {
		return handoverPlainGathered{}, err
	}
	junk, err := t.classify(rels)
	if err != nil {
		return handoverPlainGathered{}, err
	}
	raw, err := t.list(rels, &junk)
	if err != nil {
		return handoverPlainGathered{}, err
	}
	paths, entries, repos := handoverPlainKept(&raw, rels, &junk)
	if hash && len(entries) > 0 {
		if err := t.hash(&raw, entries); err != nil {
			return handoverPlainGathered{}, err
		}
	}
	sent := map[string]bool{}
	for _, line := range raw.sentLines {
		if sha, _, ok := strings.Cut(line, "\t"); ok {
			sent[sha] = true
		}
	}
	return handoverPlainGathered{
		raw:          raw,
		paths:        paths,
		entries:      entries,
		repositories: repos,
		sent:         sent,
		junk:         junk,
	}, nil
}

func (t handoverThere) hash(raw *handoverPlainRaw, entries []handoverEntry) error {
	var wanted []string
	for i := range entries {
		e := &entries[i]
		if e.link || e.unreadable {
			continue
		}
		if c, ok := raw.cache[e.rel]; ok && c.size == e.size && c.mtime == e.mtime {
			e.sha = c.sha
		} else {
			wanted = append(wanted, e.rel)
		}
	}
	if len(wanted) > 0 {
		var list bytes.Buffer
		for _, rel := range wanted {
			list.WriteString(rel)
			list.WriteByte(0)
		}
		if err := t.put([]struct {
			name  string
			bytes []byte
		}{{".plain-hash", list.Bytes()}}); err != nil {
			return err
		}
		script := fmt.Sprintf(`cd "$HOME" || exit 1
l=%s
if command -v sha256sum >/dev/null 2>&1; then xargs -0 sha256sum -- < "$l"
elif command -v shasum >/dev/null 2>&1; then xargs -0 shasum -a 256 -- < "$l"
else rm -f "$l"; echo "neither sha256sum nor shasum is on this device" >&2; exit 3
fi
rm -f "$l"
exit 0
`, shellQuote(handoverPlainStateRel(t.name())+"/.plain-hash"))
		said, err := t.run(script, handoverPartOutput, handoverStatusTimeout)
		if err != nil {
			return err
		}
		sums := handoverPlainParseSums(said)
		for i := range entries {
			e := &entries[i]
			if e.link || e.unreadable || e.sha != "" {
				continue
			}
			if sha, ok := sums[e.rel]; ok {
				e.sha = sha
			} else {
				e.unreadable = true
			}
		}
	}
	var cache strings.Builder
	for _, e := range entries {
		if !e.unreadable {
			fmt.Fprintf(&cache, "%s\t%d\t%d\t%s\n", e.sha, e.size, e.mtime, e.rel)
		}
	}
	if cache.String() != raw.cacheText {
		if err := t.put([]struct {
			name  string
			bytes []byte
		}{{"hashes.tsv", []byte(cache.String())}}); err != nil {
			return err
		}
	}
	return nil
}

func (t handoverThere) servicesNaming(g *handoverPlainGathered) []string {
	rels, _ := t.rels()
	raw := &g.raw
	var out []string
	for _, svc := range raw.services {
		if svc.index < 0 || svc.index >= len(rels) {
			continue
		}
		rel := rels[svc.index]
		matched := false
		for _, line := range svc.lines {
			if handoverPlainNamesPath(line, raw.home+"/"+rel) || handoverPlainNamesPath(line, "%h/"+rel) {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, fmt.Sprintf("%s names ~/%s", svc.file, rel))
		}
	}
	return out
}

func (t handoverThere) extras(raw *handoverPlainRaw) []HandoverExtra {
	purge := &t.definition.Purge
	found := []HandoverExtra{}
	for _, grp := range []struct {
		kind  string
		names []string
	}{
		{"container", purge.Containers},
		{"volume", purge.Volumes},
	} {
		for _, name := range grp.names {
			if raw.docker {
				found = append(found, handoverItem(grp.kind, name, "unknown",
					fmt.Sprintf("Docker is on %s, whose lmice has no handover: check it there by hand", t.device)))
			} else {
				found = append(found, handoverItem(grp.kind, name, "gone", "no Docker on this device"))
			}
		}
	}
	for i, folder := range purge.Folders {
		found = append(found, handoverPlainLookFolderThere(folder, raw.folders[i]))
	}
	for _, repo := range purge.Forgejo {
		found = append(found, handoverItem("forgejo", repo, "elsewhere",
			"this device's lmice has no handover; the purge on the device that holds the token deletes it"))
	}
	return found
}

func (t handoverThere) judged(g *handoverPlainGathered) HandoverDeviceState {
	raw := &g.raw
	retired := []string{}
	for _, f := range raw.retired {
		if handoverRetiredName(t.name(), f) {
			retired = append(retired, fmt.Sprintf("%s/%s/%s", raw.home, handoverPlainRetiredRel, f))
		}
	}
	named := t.servicesNaming(g)
	localOnly := make([]handoverLocalRepo, 0, len(g.repositories))
	for _, repo := range g.repositories {
		localOnly = append(localOnly, handoverLocalRepo{rel: repo.rel, commits: repo.localOnly, err: repo.err})
	}
	packs := []HandoverPack{}
	for _, line := range raw.packLines {
		if p, ok := handoverPlainPackLine(line, raw); ok {
			packs = append(packs, p)
		}
	}
	state := handoverJudge(handoverHeld{
		name:      t.name(),
		device:    t.device,
		paths:     g.paths,
		entries:   g.entries,
		localOnly: localOnly,
		receipts:  &raw.receipts,
		sent:      g.sent,
		packs:     packs,
		retired:   retired,
	}, func() string {
		if len(named) == 0 {
			return ""
		}
		return fmt.Sprintf("refuses while %s (a service that runs from them: stop it and move its file aside first), else it ", strings.Join(named, ", "))
	})
	state.Extras = t.extras(raw)
	g.junk.fill(&state)
	rels, _ := t.rels()
	entryRels := make([]string, len(g.entries))
	for i, e := range g.entries {
		entryRels[i] = e.rel
	}
	state.Biggest = handoverBiggest(rels, entryRels)
	if state.Verdict == "nothing-here" {
		for _, ex := range state.Extras {
			if ex.State == "present" {
				state.Detail = fmt.Sprintf("none of the paths is on this device; purge still deletes the extras here: lmice handover purge %s --device %s", t.name(), t.device)
				break
			}
		}
	}
	return state
}

// ---------------------------------------------------------------- actions

func (t handoverThere) status() (HandoverDeviceState, error) {
	g, err := t.gather(true)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	return t.judged(&g), nil
}

func (t handoverThere) checklist() (HandoverPart, error) {
	g, err := t.gather(true)
	if err != nil {
		return HandoverPart{}, err
	}
	state := t.judged(&g)
	receipts := &g.raw.receipts
	var unreadable uint64
	files := []HandoverListed{}
	for _, e := range g.entries {
		if e.unreadable {
			unreadable++
			continue
		}
		if e.git || e.link || e.size == 0 {
			continue
		}
		st := "not-sent"
		if receipts.files[e.sha] {
			st = "confirmed"
		} else if g.sent[e.sha] {
			st = "sent"
		}
		files = append(files, HandoverListed{SHA: e.sha, Size: e.size, Status: st, Path: "~/" + e.rel})
	}
	repos := make([]HandoverRepository, 0, len(g.repositories))
	for _, repo := range g.repositories {
		branch := repo.branch
		if branch == "" {
			branch = "(no branch)"
		}
		local := make([]HandoverCommit, 0, len(repo.localOnly))
		for _, id := range repo.localOnly {
			local = append(local, HandoverCommit{ID: id, Confirmed: receipts.commits[id]})
		}
		repos = append(repos, HandoverRepository{
			Path:          "~/" + repo.rel,
			Branch:        branch,
			Head:          repo.head,
			HeadConfirmed: receipts.commits[repo.head],
			Remote:        repo.remote,
			LocalOnly:     local,
			Error:         repo.err,
		})
	}
	return HandoverPart{
		SchemaVersion: handoverPartSchema,
		State:         state,
		Files:         files,
		Repositories:  repos,
		Unreadable:    unreadable,
		Forgejo:       []HandoverExtra{},
	}, nil
}

func (t handoverThere) pack(to string) (HandoverDeviceState, error) {
	name := t.name()
	rels, err := t.rels()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	g, err := t.gather(true)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	state := t.judged(&g)
	raw := &g.raw
	sentPairs := map[string]bool{}
	for _, line := range raw.sentLines {
		sentPairs[line] = true
	}
	var chosen []handoverEntry
	for _, e := range g.entries {
		if !e.unreadable && handoverToPack(e, sentPairs, raw.receipts.files) {
			chosen = append(chosen, e)
		}
	}
	if len(chosen) == 0 {
		state.Result = "nothing to pack: the receiver has, or was sent, every file here"
		return state, nil
	}
	base, err := handoverFolder(raw.home, to, name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	id := fmt.Sprintf("%s-%s-%s", name, t.device, handoverStamp())
	dir := base + "/" + id
	var needed uint64
	var list bytes.Buffer
	for _, e := range chosen {
		needed += e.size
		list.WriteString(e.rel)
		list.WriteByte(0)
	}
	if err := t.put([]struct {
		name  string
		bytes []byte
	}{{".plain-pack", list.Bytes()}}); err != nil {
		return HandoverDeviceState{}, err
	}
	named := 0
	if to != "" {
		named = 1
	}
	needKiB := needed/1024 + 1 + (1 << 20)
	script := fmt.Sprintf(`cd "$HOME" || exit 1
umask 077
%ss=%s; l="$s/.plain-pack"; dir=%s
if [ %d = 1 ] && [ ! -d %s ]; then printf 'MISSING\n'; rm -f "$l"; exit 0; fi
a=$dir; while [ ! -e "$a" ]; do a=$(dirname "$a"); done
free=$(df -Pk "$a" | awk 'NR == 2 {print $4}')
if [ -n "$free" ] && [ %d -gt "$free" ]; then printf 'ROOM %%s\n' "$free"; rm -f "$l"; exit 0; fi
mkdir -p "$dir" || { rm -f "$l"; exit 1; }
if ! COPYFILE_DISABLE=1 tar -c -f "$dir/files.tar" --no-recursion --null -T "$l" 2> "$s/.plain-tar"; then
  printf 'TAR %%s\n' "$(head -n 3 "$s/.plain-tar" | tr '\n' ' ')"; rm -f "$l" "$s/.plain-tar"; exit 0
fi
rm -f "$s/.plain-tar"
chmod 600 "$dir/files.tar"
xargs -0 stat $so "$sf" -- < "$l" 2>/dev/null
rm -f "$l"
printf 'END\n'
`, handoverPlainStatKind, shellQuote(handoverPlainStateRel(name)), shellQuote(dir), named, shellQuote(base), needKiB)
	said, err := t.run(script, handoverPartOutput, handoverPackTimeout)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	ended := false
	now := map[string][2]int64{}
	for _, line := range strings.Split(said, "\n") {
		switch {
		case line == "MISSING":
			return HandoverDeviceState{}, fmt.Errorf("not packed: no folder %s on %s; make it first or give one that exists", base, t.device)
		case strings.HasPrefix(line, "ROOM "):
			freeKiB, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "ROOM ")), 10, 64)
			return HandoverDeviceState{}, fmt.Errorf("not packed: %s to pack, %s free at %s (1 GB is kept free); give a folder with room, such as a USB stick: lmice handover pack %s --device %s --to /Volumes/STICK",
				handoverHuman(needed), handoverHuman(freeKiB*1024), dir, name, t.device)
		case strings.HasPrefix(line, "TAR "):
			return HandoverDeviceState{}, fmt.Errorf("tar failed on %s: %s", t.device, strings.TrimSpace(strings.TrimPrefix(line, "TAR ")))
		case line == "END":
			ended = true
		default:
			if rel, sz, mt, ok := handoverPlainFileLine(line); ok {
				now[rel] = [2]int64{int64(sz), mt}
			}
		}
	}
	if !ended {
		return HandoverDeviceState{}, fmt.Errorf("the pack on %s stopped before its end", t.device)
	}
	changed := 0
	var sums strings.Builder
	var packed []handoverEntry
	for _, e := range chosen {
		stat, ok := now[e.rel]
		same := ok && (e.link || (uint64(stat[0]) == e.size && stat[1] == e.mtime))
		if !same {
			changed++
			continue
		}
		if !e.link {
			fmt.Fprintf(&sums, "%s  %s\n", e.sha, e.rel)
		}
		packed = append(packed, e)
	}
	var packedBytes uint64
	for _, e := range packed {
		packedBytes += e.size
	}
	clashes := handoverCaseClashes(packed)
	readmeText := handoverReadme(name, id, len(packed), packedBytes, rels)
	if len(clashes) > 0 {
		readmeText += handoverCaseNote(clashes)
	}
	var sentText strings.Builder
	for _, line := range raw.sentLines {
		sentText.WriteString(line + "\n")
	}
	for _, e := range packed {
		sentText.WriteString(handoverEntryPair(e) + "\n")
	}
	var packsText strings.Builder
	for _, line := range raw.packLines {
		packsText.WriteString(line + "\n")
	}
	fmt.Fprintf(&packsText, "%s\t%s\t%d\t%d\t%s\n", id, handoverStamp(), len(packed), packedBytes, dir)
	if err := t.put([]struct {
		name  string
		bytes []byte
	}{
		{".plain-sums", []byte(sums.String())},
		{".plain-readme", []byte(readmeText)},
		{".plain-sent", []byte(sentText.String())},
		{".plain-packs", []byte(packsText.String())},
	}); err != nil {
		return HandoverDeviceState{}, err
	}
	mvScript := fmt.Sprintf("cd \"$HOME\" || exit 1\ns=%s; dir=%s\nmv \"$s/.plain-sums\" \"$dir/SHA256SUMS\" && mv \"$s/.plain-readme\" \"$dir/README.txt\" && mv \"$s/.plain-sent\" \"$s/sent.txt\" && mv \"$s/.plain-packs\" \"$s/packs.tsv\"\n",
		shellQuote(handoverPlainStateRel(name)), shellQuote(dir))
	if _, err := t.run(mvScript, 64*1024, handoverStatusTimeout); err != nil {
		return HandoverDeviceState{}, err
	}
	after, err := t.status()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	changedNote := ""
	if changed > 0 {
		changedNote = fmt.Sprintf("; %d changed while packing and are left for the next pack", changed)
	}
	after.Result = fmt.Sprintf("packed %d file(s) (%s) into %s on %s%s", len(packed), handoverHuman(packedBytes), dir, t.device, changedNote)
	if len(clashes) > 0 {
		after.Result += fmt.Sprintf("; %d file(s) share a name with another but for upper and lower case: a Windows or macOS receiver keeps one of each (README.txt names them; skip their folder, or unpack on Linux)", len(clashes))
	}
	return after, nil
}

func (t handoverThere) clear() (HandoverDeviceState, error) {
	name := t.name()
	rels, err := t.rels()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	g, err := t.gather(true)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	state := t.judged(&g)
	if state.Verdict != "ready-to-clear" {
		return HandoverDeviceState{}, fmt.Errorf("not cleared: %s on %s (%s)", state.Verdict, state.Device, state.Detail)
	}
	if named := t.servicesNaming(&g); len(named) > 0 {
		return HandoverDeviceState{}, fmt.Errorf("not cleared: %s on %s; a service there runs from it: stop it and move its file aside, then clear again", strings.Join(named, ", "), t.device)
	}
	target := fmt.Sprintf("%s/handover-%s-%s", handoverPlainRetiredRel, name, handoverStamp())
	qRels := make([]string, len(rels))
	for i, r := range rels {
		qRels[i] = shellQuote(r)
	}
	script := fmt.Sprintf(`cd "$HOME" || exit 1
umask 077
%starget=%s
mkdir -p "$target" || exit 1
there=$(stat $so "$sd" "$target")
for p in %s; do
  [ -e "$p" ] || [ -L "$p" ] || continue
  if [ "$(stat $so "$sd" "$p")" != "$there" ]; then printf 'DISK %%s\n' "$p"; exit 0; fi
  if ! { mkdir -p "$target/$(dirname "$p")" && mv "$p" "$target/$p"; } 2> "$target.err"; then
    printf 'FAIL %%s\n' "$(head -n 1 "$target.err")"; rm -f "$target.err"; exit 0
  fi
  rm -f "$target.err"
  printf 'MOVED %%s\n' "$p"
done
printf 'END\n'
`, handoverPlainStatKind, shellQuote(target), strings.Join(qRels, " "))
	said, err := t.run(script, 1<<20, handoverStatusTimeout)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	var moved []string
	shown := "~/" + target
	ended := false
	for _, line := range strings.Split(said, "\n") {
		switch {
		case strings.HasPrefix(line, "MOVED "):
			moved = append(moved, "~/"+strings.TrimPrefix(line, "MOVED "))
		case strings.HasPrefix(line, "DISK "):
			rel := strings.TrimPrefix(line, "DISK ")
			return HandoverDeviceState{}, fmt.Errorf("move ~/%s to %s on %s: it must be on the same disk; nothing after it was moved%s", rel, shown, t.device, handoverPlainMovedNote(moved))
		case strings.HasPrefix(line, "FAIL "):
			msg := strings.TrimPrefix(line, "FAIL ")
			return HandoverDeviceState{}, fmt.Errorf("move aside on %s: %s; nothing after it was moved%s", t.device, msg, handoverPlainMovedNote(moved))
		case line == "END":
			ended = true
		}
	}
	if !ended {
		return HandoverDeviceState{}, fmt.Errorf("the clear on %s stopped before its end%s", t.device, handoverPlainMovedNote(moved))
	}
	afterG, err := t.gather(false)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	after := t.judged(&afterG)
	after.Result = fmt.Sprintf("moved %s aside to %s on %s; delete them with lmice handover purge %s --device %s once the receiver is settled",
		strings.Join(moved, ", "), shown, t.device, name, t.device)
	return after, nil
}

func (t handoverThere) purge() (HandoverDeviceState, error) {
	name := t.name()
	g, err := t.gather(false)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	for _, p := range g.paths {
		if p.Exists {
			return HandoverDeviceState{}, fmt.Errorf("not purged: the paths are still on %s; clear them first (lmice handover clear %s --device %s)", t.device, name, t.device)
		}
	}
	state := t.judged(&g)
	refused := 0
	for _, ex := range state.Extras {
		if ex.State == "refused" {
			refused++
		}
	}
	if refused > 0 {
		state.Result = fmt.Sprintf("not purged, nothing was deleted: %d extra(s) refused, each says why (a Forgejo repository not received waits for the receiver's receipt; anything else comes out of handover %s's [handover.purge] in handover.toml)", refused, name)
		return state, nil
	}
	raw := &g.raw
	type purgeStep struct {
		shown  string
		target string
		check  string
		stops  bool
	}
	var steps []purgeStep
	for _, f := range raw.retired {
		if !handoverRetiredName(name, f) {
			continue
		}
		target := handoverPlainRetiredRel + "/" + f
		qt := shellQuote(target)
		steps = append(steps, purgeStep{
			shown:  raw.home + "/" + target,
			target: target,
			check:  fmt.Sprintf("[ -e %s ] || [ -L %s ]", qt, qt),
			stops:  true,
		})
	}
	for _, line := range raw.packLines {
		pack, ok := handoverPlainPackLine(line, raw)
		if !ok || !pack.Present {
			continue
		}
		ours := fmt.Sprintf("grep -qF -- %s %s 2>/dev/null", shellQuote("package "+pack.ID), shellQuote(pack.Dir+"/README.txt"))
		tarPath := pack.Dir + ".tar"
		if pack.Tar {
			if listing, ok := raw.packageTar(tarPath); ok {
				seen := slices.Clone(listing)
				sort.Strings(seen)
				qt := shellQuote(tarPath)
				steps = append(steps, purgeStep{
					shown:  tarPath,
					target: tarPath,
					check:  fmt.Sprintf(`%s && [ -f %s ] && [ ! -L %s ] && [ "$(tar -tf %s 2>/dev/null | LC_ALL=C sort)" = %s ]`, ours, qt, qt, qt, shellQuote(strings.Join(seen, "\n"))),
					stops:  true,
				})
			}
		}
		steps = append(steps, purgeStep{shown: pack.Dir, target: pack.Dir, check: ours, stops: true})
	}
	type folderPair struct {
		name string
		rel  string
	}
	var folders []folderPair
	for _, ex := range state.Extras {
		if ex.Kind == "folder" && ex.State == "present" {
			if rel, err := handoverRelative(ex.Name); err == nil {
				folders = append(folders, folderPair{name: ex.Name, rel: rel})
			}
		}
	}
	for _, fp := range folders {
		qr := shellQuote(fp.rel)
		steps = append(steps, purgeStep{
			shown:  raw.home + "/" + fp.rel,
			target: fp.rel,
			check:  fmt.Sprintf("[ -d %s ] && [ ! -L %s ]", qr, qr),
			stops:  false,
		})
	}
	var script strings.Builder
	script.WriteString("cd \"$HOME\" || exit 1\ne=$(mktemp \"${TMPDIR:-/tmp}/lmice-handover.XXXXXX\") || exit 1\ntrap 'rm -f \"$e\"' EXIT\nok=1\ndel() { if rm -rf -- \"$2\" 2> \"$e\"; then printf 'X %s\\n' \"$1\"; else printf 'FAIL %s %s\\n' \"$1\" \"$(head -n 1 \"$e\")\"; ok=0; fi; }\n")
	for i, st := range steps {
		fmt.Fprintf(&script, "if %s; then del %d %s; fi\n", st.check, i, shellQuote(st.target))
		if st.stops {
			script.WriteString("[ \"$ok\" = 1 ] || { printf 'END\\n'; exit 0; }\n")
		}
	}
	stateIdx := len(steps)
	qs := shellQuote(handoverPlainStateRel(name))
	fmt.Fprintf(&script, "[ \"$ok\" = 1 ] && [ -d %s ] && del %d %s\nprintf 'END\\n'\n", qs, stateIdx, qs)
	said, err := t.run(script.String(), 1<<20, handoverStatusTimeout)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	shownAt := func(i int) string {
		if i < len(steps) {
			return steps[i].shown
		}
		return raw.home + "/" + handoverPlainStateRel(name)
	}
	var deleted []int
	type failPair struct {
		idx int
		msg string
	}
	var failures []failPair
	ended := false
	for _, line := range strings.Split(said, "\n") {
		switch {
		case line == "END":
			ended = true
		case strings.HasPrefix(line, "X "):
			if idx, err := strconv.Atoi(strings.TrimPrefix(line, "X ")); err == nil {
				deleted = append(deleted, idx)
			}
		case strings.HasPrefix(line, "FAIL "):
			rest := strings.TrimPrefix(line, "FAIL ")
			idxStr, msg, _ := strings.Cut(rest, " ")
			if idx, err := strconv.Atoi(idxStr); err == nil {
				failures = append(failures, failPair{idx: idx, msg: msg})
			}
		}
	}
	if !ended {
		return HandoverDeviceState{}, fmt.Errorf("the purge on %s stopped before its end", t.device)
	}
	for _, f := range failures {
		if f.idx < len(steps) && steps[f.idx].stops {
			return HandoverDeviceState{}, fmt.Errorf("delete %s on %s: %s (this user cannot delete some files there; nothing after it was deleted)", shownAt(f.idx), t.device, f.msg)
		}
	}
	afterG, err := t.gather(false)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	after := t.judged(&afterG)
	firstFolder := len(steps) - len(folders)
	for i := range after.Extras {
		if after.Extras[i].Kind != "folder" {
			continue
		}
		at := -1
		for j, fp := range folders {
			if fp.name == after.Extras[i].Name {
				at = j
				break
			}
		}
		if at < 0 {
			continue
		}
		idx := firstFolder + at
		if slices.Contains(deleted, idx) {
			after.Extras[i].Result = "deleted"
		} else {
			for _, f := range failures {
				if f.idx == idx {
					after.Extras[i].Result = "failed: " + f.msg
					break
				}
			}
		}
	}
	failedExtras := 0
	var stateFail string
	for _, f := range failures {
		if f.idx >= firstFolder && f.idx < len(steps) {
			failedExtras++
		}
		if f.idx == stateIdx {
			stateFail = f.msg
		}
	}
	kept := ""
	if failedExtras > 0 {
		kept = fmt.Sprintf("; %d extra(s) could not be deleted, so the handover's state (~/%s) stays for the next purge", failedExtras, handoverPlainStateRel(name))
	} else if stateFail != "" {
		kept = fmt.Sprintf("; its state ~/%s could not be deleted: %s", handoverPlainStateRel(name), stateFail)
	}
	var names []string
	for _, idx := range deleted {
		var label string
		if idx >= firstFolder && idx < len(steps) {
			label = "folder " + folders[idx-firstFolder].name
		} else {
			label = shownAt(idx)
		}
		if !slices.Contains(names, label) {
			names = append(names, label)
		}
	}
	switch {
	case len(names) == 0 && failedExtras == 0:
		after.Result = "nothing left to delete"
	case len(names) == 0:
		after.Result = "nothing deleted" + kept
	default:
		after.Result = fmt.Sprintf("deleted %s on %s%s", strings.Join(names, ", "), t.device, kept)
	}
	return after, nil
}

// ---------------------------------------------------------------- parsers & rules

func handoverPlainMovedNote(moved []string) string {
	if len(moved) == 0 {
		return ""
	}
	return fmt.Sprintf(" (moved before it: %s)", strings.Join(moved, ", "))
}

func handoverPlainLookFolderThere(folder string, said []string) HandoverExtra {
	say := func(state, detail string) HandoverExtra {
		return handoverItem("folder", folder, state, detail)
	}
	rel, err := handoverRelative(folder)
	if err != nil {
		return say("refused", "not a home-relative folder")
	}
	parts := strings.Split(rel, "/")
	if len(said) == 0 {
		return say("unknown", "the device did not say")
	}
	word := func(i int) string {
		if i < len(said) {
			return said[i]
		}
		return ""
	}
	switch word(0) {
	case "gone":
		return say("gone", "not on this device")
	case "link":
		upto, err := strconv.Atoi(word(1))
		if err != nil || upto <= 0 {
			upto = len(parts)
		}
		if upto > len(parts) {
			upto = len(parts)
		}
		return say("refused", fmt.Sprintf("~/%s is a link; purge never follows one", strings.Join(parts[:upto], "/")))
	case "file":
		return say("refused", "not a folder (purge deletes folders only)")
	case "git":
		return say("refused", fmt.Sprintf("~/%s is a git checkout; a checkout goes in paths, where the receiver's receipt checks its commits", strings.Join(said[1:], " ")))
	case "holds":
		return say("refused", fmt.Sprintf("it holds the git checkout ~/%s; a checkout goes in paths, where the receiver's receipt checks its commits", strings.Join(said[1:], " ")))
	case "present":
		for _, own := range []string{".config/linuxmice", ".local/state/linuxmice", ".local/share/linuxmice"} {
			inside := func(a, b string) bool { return a == b || strings.HasPrefix(a, b+"/") }
			if inside(rel, own) || inside(own, rel) {
				return say("refused", "it is in or holds lmice's own ~/"+own)
			}
		}
		files, _ := strconv.ParseUint(word(1), 10, 64)
		kib, _ := strconv.ParseUint(word(2), 10, 64)
		unread, _ := strconv.ParseUint(word(3), 10, 64)
		unreadStr := ""
		if unread > 0 {
			unreadStr = fmt.Sprintf(", %d folder(s) this user cannot read", unread)
		}
		return say("present", fmt.Sprintf("%d file(s), %s%s", files, handoverHuman(kib*1024), unreadStr))
	default:
		return say("unknown", fmt.Sprintf("the device said %q", word(0)))
	}
}

func handoverPlainNamesPath(line, path string) bool {
	rest := line
	for {
		at := strings.Index(rest, path)
		if at < 0 {
			return false
		}
		starts := true
		if at > 0 {
			r := rune(rest[at-1])
			starts = !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '/'
		}
		ends := true
		afterAt := at + len(path)
		if afterAt < len(rest) {
			c := rest[afterAt]
			ends = c == '/' || c == ' ' || c == '"' || c == '\'' || c == ';' || c == '<' || c == ':'
		}
		if starts && ends {
			return true
		}
		rest = rest[afterAt:]
	}
}

func handoverPlainFileLine(line string) (rel string, size uint64, mtime int64, ok bool) {
	rest, found := strings.CutPrefix(line, "F ")
	if !found {
		return "", 0, 0, false
	}
	parts := strings.SplitN(rest, " ", 3)
	if len(parts) != 3 {
		return "", 0, 0, false
	}
	sz, err1 := strconv.ParseUint(parts[0], 10, 64)
	mt, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, 0, false
	}
	return parts[2], sz, mt, true
}

func handoverPlainParseSums(said string) map[string]string {
	sums := map[string]string{}
	for _, line := range strings.Split(said, "\n") {
		escaped := false
		if rest, ok := strings.CutPrefix(line, `\`); ok {
			escaped, line = true, rest
		}
		if len(line) < 67 {
			continue
		}
		sha, rest := line[:64], line[64:]
		if !handoverIsHex(sha) {
			continue
		}
		name, ok := strings.CutPrefix(rest, "  ")
		if !ok {
			name, ok = strings.CutPrefix(rest, " *")
			if !ok {
				continue
			}
		}
		if escaped {
			var out strings.Builder
			for i := 0; i < len(name); i++ {
				if name[i] == '\\' && i+1 < len(name) {
					switch name[i+1] {
					case '\\':
						out.WriteByte('\\')
						i++
						continue
					case 'n':
						out.WriteByte('\n')
						i++
						continue
					}
				}
				out.WriteByte(name[i])
			}
			name = out.String()
		}
		sums[name] = strings.ToLower(sha)
	}
	return sums
}

func handoverPlainPackLine(line string, raw *handoverPlainRaw) (HandoverPack, bool) {
	fields := strings.SplitN(line, "\t", 5)
	if len(fields) != 5 {
		return HandoverPack{}, false
	}
	files, _ := strconv.ParseUint(fields[2], 10, 64)
	sz, _ := strconv.ParseUint(fields[3], 10, 64)
	present := raw.packsPresent[fields[4]]
	_, hasTar := raw.packageTar(fields[4] + ".tar")
	return HandoverPack{
		ID:      fields[0],
		At:      fields[1],
		Files:   files,
		Bytes:   sz,
		Dir:     fields[4],
		Present: present,
		Tar:     present && hasTar,
	}, true
}

func handoverPlainParse(said string, paths int) handoverPlainRaw {
	raw := handoverPlainRaw{
		exists:       make([]bool, paths),
		ignored:      map[string]bool{},
		cache:        map[string]handoverPlainCacheEntry{},
		packsPresent: map[string]bool{},
		receipts:     newHandoverReceipts(),
		folders:      map[int][]string{},
	}
	index := 0
	var cacheLines []string
	receipt := false
	serviceIdx := -1
	linkActive := false
	linkIndex := 0
	linkRel := ""
	listing := false
	for _, line := range strings.Split(said, "\n") {
		if line == "" {
			continue
		}
		tag, rest, _ := strings.Cut(line, " ")
		if tag != "T" {
			linkActive = false
		}
		if tag != "u" {
			serviceIdx = -1
		}
		if tag != "j" {
			listing = tag == "J"
		}
		switch tag {
		case "H":
			raw.home = rest
		case "J":
			raw.tars = append(raw.tars, handoverPlainTar{path: rest})
		case "j":
			if listing && len(raw.tars) > 0 {
				raw.tars[len(raw.tars)-1].entries = append(raw.tars[len(raw.tars)-1].entries, rest)
			}
		case "S":
			raw.darwin = strings.TrimSpace(rest) == "Darwin"
		case "DOCKER":
			raw.docker = true
		case "P":
			parts := strings.Split(rest, " ")
			if len(parts) >= 2 {
				if idx, err := strconv.Atoi(parts[0]); err == nil {
					index = idx
					if idx >= 0 && idx < paths {
						raw.exists[idx] = parts[1] == "1"
					}
				} else {
					index = -1
				}
			}
		case "F":
			if index >= 0 && index < paths {
				if rel, sz, mt, ok := handoverPlainFileLine(line); ok {
					raw.files = append(raw.files, handoverPlainFile{index: index, rel: rel, size: sz, mtime: mt})
				}
			}
		case "L":
			if index >= 0 && index < paths {
				linkActive = true
				linkIndex = index
				linkRel = rest
			}
		case "T":
			if linkActive {
				raw.links = append(raw.links, handoverPlainLink{index: linkIndex, rel: linkRel, target: strings.TrimRightFunc(rest, unicode.IsSpace)})
				linkActive = false
			}
		case "D":
			if index >= 0 && index < paths {
				raw.unreadable = append(raw.unreadable, handoverPlainUnreadable{index: index, rel: rest})
			}
		case "I":
			raw.ignored[rest] = true
		case "G":
			raw.repositories = append(raw.repositories, handoverPlainRepo{rel: rest})
		case "B", "C", "O", "V", "W":
			if len(raw.repositories) == 0 {
				continue
			}
			repo := &raw.repositories[len(raw.repositories)-1]
			switch tag {
			case "B":
				repo.branch = strings.TrimSpace(rest)
			case "C":
				repo.head = strings.TrimSpace(rest)
			case "O":
				repo.remote = strings.TrimSpace(rest) != ""
			case "V":
				repo.localOnly = append(repo.localOnly, strings.TrimSpace(rest))
			case "W":
				if errMsg, ok := strings.CutPrefix(rest, "1"); ok {
					repo.localOnly = nil
					repo.err = fmt.Sprintf("git could not read ~/%s: %s", repo.rel, strings.TrimSpace(errMsg))
				}
			}
		case "X":
			cacheLines = append(cacheLines, rest)
			fields := strings.SplitN(rest, "\t", 4)
			if len(fields) == 4 {
				sz, err1 := strconv.ParseUint(fields[1], 10, 64)
				mt, err2 := strconv.ParseInt(fields[2], 10, 64)
				if err1 == nil && err2 == nil {
					raw.cache[fields[3]] = handoverPlainCacheEntry{size: sz, mtime: mt, sha: fields[0]}
				}
			}
		case "Y":
			raw.sentLines = append(raw.sentLines, rest)
		case "Z":
			raw.packLines = append(raw.packLines, rest)
		case "K":
			raw.packsPresent[rest] = true
		case "R":
			raw.receipts.ids = append(raw.receipts.ids, rest)
			receipt = true
		case "Q":
			if receipt {
				tok := strings.TrimSpace(rest)
				switch len(tok) {
				case 64:
					raw.receipts.files[tok] = true
				case 40:
					raw.receipts.commits[tok] = true
				}
			}
		case "A":
			raw.retired = append(raw.retired, rest)
		case "U":
			atStr, file, _ := strings.Cut(rest, " ")
			if at, err := strconv.Atoi(atStr); err == nil {
				raw.services = append(raw.services, handoverPlainService{index: at, file: file})
				serviceIdx = len(raw.services) - 1
			}
		case "u":
			if serviceIdx >= 0 && serviceIdx < len(raw.services) {
				raw.services[serviceIdx].lines = append(raw.services[serviceIdx].lines, rest)
			}
		case "E":
			words := strings.Split(rest, " ")
			if len(words) > 0 {
				if at, err := strconv.Atoi(words[0]); err == nil {
					raw.folders[at] = words[1:]
				}
			}
		case "M":
			raw.junkTool = strings.TrimSpace(rest)
		case "N":
			atStr, js, ok := strings.Cut(rest, " ")
			if ok {
				if at, err := strconv.Atoi(atStr); err == nil {
					raw.classified = append(raw.classified, struct {
						index int
						json  string
					}{at, js})
				}
			}
		case "n":
			atStr, code, ok := strings.Cut(rest, " ")
			if ok {
				if at, err := strconv.Atoi(atStr); err == nil {
					raw.unclassified = append(raw.unclassified, struct {
						index int
						code  string
					}{at, strings.TrimSpace(code)})
				}
			}
		case "END":
			raw.ended = true
		}
	}
	sort.Strings(raw.receipts.ids)
	var ct strings.Builder
	for _, l := range cacheLines {
		ct.WriteString(l + "\n")
	}
	raw.cacheText = ct.String()
	return raw
}

func handoverPlainJunkThere(raw *handoverPlainRaw, rels []string, device string) handoverJunk {
	junk := newHandoverJunk()
	home, _ := handoverHome()
	b, ok := handoverJunkProvider(home)
	if !ok {
		return junk
	}
	if raw.junkTool == "" {
		junk.absent = handoverJunkMissing(b, device)
		return junk
	}
	name := b.Name
	if name == "" {
		name = b.Command
	}
	junk.by = name
	for _, c := range raw.classified {
		if c.index < 0 || c.index >= len(rels) {
			continue
		}
		rel := rels[c.index]
		if err := junk.take(rel, c.json); err != nil {
			junk.unjudged = append(junk.unjudged, [2]string{rel, err.Error()})
		}
	}
	for _, u := range raw.unclassified {
		if u.index < 0 || u.index >= len(rels) {
			continue
		}
		rel := rels[u.index]
		junk.unjudged = append(junk.unjudged, [2]string{
			rel,
			fmt.Sprintf("it does not classify there (exit %s); %s", u.code, b.Update),
		})
	}
	return junk
}

func handoverPlainKept(raw *handoverPlainRaw, rels []string, junk *handoverJunk) ([]HandoverPathState, []handoverEntry, []handoverPlainRepo) {
	isGit := func(rel string) bool {
		parts := strings.Split(rel, "/")
		for i := 0; i < len(parts)-1; i++ {
			if parts[i] == ".git" {
				return true
			}
		}
		return false
	}
	skipped := map[string]bool{}
	for dir := range raw.ignored {
		if !isGit(dir) {
			skipped[dir] = true
		}
	}
	packageParts := map[string]int{}
	for _, f := range raw.files {
		slash := strings.LastIndexByte(f.rel, '/')
		if slash < 0 {
			continue
		}
		dir, file := f.rel[:slash], f.rel[slash+1:]
		if isGit(f.rel) {
			continue
		}
		judged := f.index >= 0 && f.index < len(rels) && junk.judged[rels[f.index]]
		if (file == "CACHEDIR.TAG" || file == "pyvenv.cfg") && !judged {
			skipped[dir] = true
		} else if slices.Contains(handoverPackageFiles[:], file) {
			packageParts[dir]++
		}
	}
	packages := map[string]bool{}
	for dir, count := range packageParts {
		if count == len(handoverPackageFiles) {
			packages[dir] = true
			skipped[dir] = true
		}
	}
	within := func(rel string, check func(string) bool) bool {
		if check(rel) {
			return true
		}
		for i := 0; i < len(rel); i++ {
			if rel[i] == '/' && check(rel[:i]) {
				return true
			}
		}
		return false
	}
	leftOut := func(rel string) bool {
		if within(rel, func(folder string) bool { return skipped[folder] }) {
			return true
		}
		return within(rel, func(folder string) bool {
			if _, ok := junk.paths[folder]; !ok {
				return false
			}
			for _, root := range rels {
				if (folder == root || strings.HasPrefix(folder, root+"/")) && junk.judged[root] {
					return true
				}
			}
			return false
		})
	}
	litter := func(rel string) bool {
		file := rel
		if i := strings.LastIndexByte(rel, '/'); i >= 0 {
			file = rel[i+1:]
		}
		if file == ".DS_Store" || strings.HasPrefix(file, "._") {
			return true
		}
		if !isGit(rel) && handoverIsChecklist(file) {
			return true
		}
		if !isGit(rel) {
			if dir, ok := strings.CutSuffix(rel, ".tar"); ok && packages[dir] {
				if _, ok := raw.packageTar(rel); ok {
					return true
				}
			}
		}
		return false
	}
	byPath := make([][]handoverEntry, len(rels))
	for _, f := range raw.files {
		if leftOut(f.rel) || litter(f.rel) {
			continue
		}
		if f.index >= 0 && f.index < len(byPath) {
			byPath[f.index] = append(byPath[f.index], handoverEntry{
				rel:   f.rel,
				size:  f.size,
				mtime: f.mtime,
				git:   isGit(f.rel),
			})
		}
	}
	for _, l := range raw.links {
		if leftOut(l.rel) || litter(l.rel) {
			continue
		}
		if l.index >= 0 && l.index < len(byPath) {
			byPath[l.index] = append(byPath[l.index], handoverEntry{
				rel:  l.rel,
				link: true,
				git:  isGit(l.rel),
				sha:  handoverHashSymlink(l.target),
			})
		}
	}
	for _, u := range raw.unreadable {
		if leftOut(u.rel) {
			continue
		}
		if u.index >= 0 && u.index < len(byPath) {
			byPath[u.index] = append(byPath[u.index], handoverEntry{
				rel:        u.rel + "/",
				git:        isGit(u.rel + "/x"),
				unreadable: true,
			})
		}
	}
	paths := make([]HandoverPathState, 0, len(rels))
	var entries []handoverEntry
	for at, list := range byPath {
		sort.Slice(list, func(i, j int) bool { return list[i].rel < list[j].rel })
		var total uint64
		for _, e := range list {
			total += e.size
		}
		exists := at < len(raw.exists) && raw.exists[at]
		paths = append(paths, HandoverPathState{
			Path:   "~/" + rels[at],
			Exists: exists,
			Files:  uint64(len(list)),
			Bytes:  total,
		})
		entries = append(entries, list...)
	}
	var repos []handoverPlainRepo
	for _, repo := range raw.repositories {
		if !leftOut(repo.rel) && !isGit(repo.rel+"/x") {
			repos = append(repos, repo)
		}
	}
	return paths, entries, repos
}
