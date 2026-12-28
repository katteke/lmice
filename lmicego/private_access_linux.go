package main

import (
	"archive/tar"
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/filelock"
	"linuxmice/lmicego/internal/vault"
)

type accessRequest struct {
	ID      string    `json:"id"`
	Thread  string    `json:"thread"`
	Expires time.Time `json:"expires"`
}
type accessEvent struct {
	accessRequest
	At    time.Time `json:"at"`
	Event string    `json:"event"`
	Items []string  `json:"items,omitempty"`
}
type accessReport struct {
	Pending []accessRequest `json:"pending"`
	History []accessEvent   `json:"history"`
}

var accessID = regexp.MustCompile("^[0-9a-f]{16}$")
var accessSession = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")
var accessGone = errors.New("private request ended, expired or does not match the receiving process")

func privateRequestSession(args []string) (string, error) {
	if len(args) > 1 {
		return "", cli.UsageError("lmice private request [SESSION]")
	}
	if len(args) == 1 {
		if !accessSession.MatchString(args[0]) {
			return "", cli.UsageError("session label must use letters, digits, ., _ or - (up to 128 characters)")
		}
		return args[0], nil
	}
	for _, env := range []string{"CODEX_THREAD_ID", "CLAUDE_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID", "GEMINI_SESSION_ID", "OPENCODE_SESSION_ID"} {
		if v := strings.TrimSpace(os.Getenv(env)); accessSession.MatchString(v) {
			return v, nil
		}
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("session-%x", b), nil
}

// A thread label alone can be copied. The owner compares the code from
// the conversation. Bind it to the live peer PID and a fresh random nonce.
type accessHello struct {
	accessRequest
	Nonce string
}

func (h accessHello) code(pid int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d/%s/%d/%s", pid, h.Thread, h.Expires.UnixNano(), h.Nonce))
	return fmt.Sprintf("%x", sum[:8])
}
func accessAddress(id string) *net.UnixAddr {
	return &net.UnixAddr{Name: fmt.Sprintf("@lmice-private-%d-%s", os.Getuid(), id), Net: "unix"}
}
func accessPeer(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var e error
	if err = raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if e != nil || cred.Uid != uint32(os.Getuid()) {
		return 0, accessGone
	}
	return int(cred.Pid), nil
}
func accessLog() string { return filepath.Join(privateDir(), "access.jsonl") }
func (r accessRequest) record(event string, items []string) error {
	f, err := os.OpenFile(accessLog(), os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = filelock.Lock(f); err != nil {
		return err
	}
	if err = json.NewEncoder(f).Encode(accessEvent{r, time.Now().UTC(), event, items}); err != nil {
		return err
	}
	return f.Sync()
}

func sameAccessBinary(pid int) bool {
	self, se := os.Stat("/proc/self/exe")
	peer, pe := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	return se == nil && pe == nil && os.SameFile(self, peer)
}

func dialRequest(id string) (*net.UnixConn, accessRequest, error) {
	var h accessHello
	c, err := net.DialTimeout("unix", accessAddress(id).Name, time.Second)
	if err != nil {
		return nil, h.accessRequest, accessGone
	}
	u := c.(*net.UnixConn)
	u.SetDeadline(time.Now().Add(2 * time.Second))
	pid, err := accessPeer(u)
	if err != nil || !sameAccessBinary(pid) || json.NewDecoder(io.LimitReader(u, 1024)).Decode(&h) != nil || h.ID != id || h.code(pid) != id || !accessSession.MatchString(h.Thread) || !time.Now().Before(h.Expires) {
		u.Close()
		return nil, accessRequest{}, accessGone
	}
	u.SetDeadline(minTime(h.Expires, time.Now().Add(10*time.Second)))
	return u, h.accessRequest, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func accessList() (accessReport, error) {
	report := accessReport{[]accessRequest{}, []accessEvent{}}
	f, err := os.OpenFile(accessLog(), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return report, nil
	}
	if err != nil {
		return report, err
	}
	defer f.Close()
	if err = filelock.Lock(f); err != nil {
		return report, err
	}
	scan := bufio.NewScanner(f)
	pending := map[string]accessRequest{}
	for scan.Scan() {
		var e accessEvent
		if json.Unmarshal(scan.Bytes(), &e) != nil || !accessID.MatchString(e.ID) || !accessSession.MatchString(e.Thread) {
			return report, errors.New("invalid private access history")
		}
		if e.Event == "requested" && time.Now().Before(e.Expires) {
			pending[e.ID] = e.accessRequest
		} else if e.Event == "shared" || e.Event == "revoked" || e.Event == "expired" {
			delete(pending, e.ID)
		}
		report.History = append(report.History, e)
	}
	if err = scan.Err(); err != nil {
		return report, err
	}
	f.Close()
	slices.Reverse(report.History)
	if len(report.History) > 100 {
		report.History = report.History[:100]
	}
	for id, r := range pending {
		if c, live, err := dialRequest(id); err == nil {
			c.Close()
			if live == r {
				report.Pending = append(report.Pending, r)
			}
		}
	}
	return report, nil
}

type accessFile struct {
	Item   string `json:"item"`
	Path   string `json:"path"`
	Text   string `json:"text,omitempty"`
	Binary []byte `json:"base64,omitempty"`
}
type accessTransfer struct {
	Action string
	Items  []string
	Files  []accessFile
}

func accessContents(key age.Identity, names []string) (accessTransfer, error) {
	x := accessTransfer{Action: "share", Items: names}
	remaining := int64(8 << 20)
	for _, name := range names {
		if !privateNameOK(name) {
			return accessTransfer{}, errors.New("invalid private item name")
		}
		err := privateDecryptItem(name, key, func(h *tar.Header, r io.Reader) error {
			if h.Typeflag == tar.TypeDir {
				return nil
			}
			if h.Typeflag != tar.TypeReg || h.Size > remaining || len(x.Files) >= 256 || len(h.Name) > 4096 {
				return errors.New("share only regular files, up to 256 files and 8 MiB total")
			}
			remaining -= h.Size
			body, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			entry := accessFile{Item: name, Path: h.Name}
			if utf8.Valid(body) {
				entry.Text = string(body)
				vault.Wipe(body)
			} else {
				entry.Binary = body
			}
			x.Files = append(x.Files, entry)
			return nil
		})
		if err != nil {
			return accessTransfer{}, err
		}
	}
	if len(x.Files) == 0 {
		return accessTransfer{}, errors.New("no files to share")
	}
	return x, nil
}

// A request lives in one invocation. No named plaintext file, reusable
// token or background key holder survives a transfer.
func receiveAccess(out io.Writer, thread string, lifetime time.Duration) error {
	// Observe the actual destination even when run wraps stdout. Private
	// content is data and must never undergo fleet command rewriting.
	if seen, ok := out.(*seenWriter); ok {
		out = seen.w
	}
	if named, ok := out.(*fleetNamedWriter); ok {
		out = named.w
	}
	h := accessHello{accessRequest{Thread: thread, Expires: time.Now().UTC().Add(lifetime)}, rand.Text()}
	h.ID = h.code(os.Getpid())
	l, err := net.ListenUnix("unix", accessAddress(h.ID))
	if err != nil {
		return err
	}
	defer l.Close()
	if err = h.record("requested", nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Compare this code in the receiving chat: %s (session %s). Expires %s. Owner terminal: lmice private share\n", h.ID, h.Thread, h.Expires.Format(time.RFC3339))
	// Check the owner binary before it disables tracing to unlock the key.
	// A pidfd pins that process during the passphrase prompt, even on PID reuse.
	owner, pin := 0, -1
	defer func() {
		if pin >= 0 {
			unix.Close(pin)
		}
	}()
	parent := os.Getppid()
	for time.Now().Before(h.Expires) && os.Getppid() == parent {
		if f, ok := out.(*os.File); ok {
			poll := []unix.PollFd{{Fd: int32(f.Fd())}}
			if _, e := unix.Poll(poll, 0); e == nil && poll[0].Revents != 0 {
				break
			}
		}
		l.SetDeadline(minTime(h.Expires, time.Now().Add(time.Second)))
		c, e := l.AcceptUnix()
		if errors.Is(e, os.ErrDeadlineExceeded) {
			continue
		}
		if e != nil {
			return e
		}
		c.SetDeadline(minTime(h.Expires, time.Now().Add(10*time.Second)))
		peer, pe := accessPeer(c)
		if pe != nil || json.NewEncoder(c).Encode(h) != nil {
			c.Close()
			continue
		}
		var x accessTransfer
		e = json.NewDecoder(io.LimitReader(c, 64<<20)).Decode(&x)
		if e != nil || !time.Now().Before(h.Expires) || os.Getppid() != parent {
			c.Close()
			continue
		}
		if x.Action == "prepare" {
			fd, err := unix.PidfdOpen(peer, 0)
			if err == nil {
				if sameAccessBinary(peer) {
					if pin >= 0 {
						unix.Close(pin)
					}
					owner, pin = peer, fd
					fmt.Fprintln(c, "ok")
				} else {
					unix.Close(fd)
				}
			}
			c.Close()
			continue
		}
		if x.Action != "revoke" {
			if x.Action != "share" || peer != owner || pin < 0 || unix.PidfdSendSignal(pin, 0, nil, 0) != nil {
				c.Close()
				continue
			}
		}
		defer c.Close()
		switch x.Action {
		case "revoke":
			if err = h.record("revoked", nil); err != nil {
				return err
			}
			fmt.Fprintln(c, "ok")
			return errors.New("private request revoked")
		case "share":
			if len(x.Files) == 0 || len(x.Items) == 0 || len(x.Items) > 32 {
				return errors.New("empty transfer")
			}
			for _, item := range x.Items {
				if !privateNameOK(item) {
					return errors.New("invalid transfer")
				}
			}
			if err = h.record("releasing", x.Items); err != nil {
				return err
			}
			if !time.Now().Before(h.Expires) || os.Getppid() != parent {
				return accessGone
			}
			if err = json.NewEncoder(out).Encode(x.Files); err != nil {
				return err
			}
			if err = h.record("shared", x.Items); err != nil {
				return err
			}
			_, err = fmt.Fprintln(c, "ok")
			return err
		}
	}
	if err = h.record("expired", nil); err != nil {
		return err
	}
	return accessGone
}

func sendAccess(r accessRequest, x accessTransfer) error {
	c, live, err := dialRequest(r.ID)
	if err != nil {
		return err
	}
	defer c.Close()
	if live != r {
		return accessGone
	}
	if err = json.NewEncoder(c).Encode(x); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "ok\n" {
		return errors.New("no confirmation from receiver, check private access before retrying")
	}
	return nil
}

func privateShareResolve(in io.Reader, out io.Writer, args []string) (string, []string, bool, error) {
	var id string
	var names []string
	if len(args) == 0 {
		report, err := accessList()
		if err != nil {
			return "", nil, false, err
		}
		switch len(report.Pending) {
		case 0:
			return "", nil, false, errors.New("no pending private requests (run lmice private request in the receiving session first)")
		case 1:
			id = report.Pending[0].ID
			fmt.Fprintf(out, "Pending request: %s (session %s, expires %s)\n", id, report.Pending[0].Thread, report.Pending[0].Expires.Format(time.RFC3339))
		default:
			for i, p := range report.Pending {
				fmt.Fprintf(out, "%d: %s (session %s, expires %s)\n", i+1, p.ID, p.Thread, p.Expires.Format(time.RFC3339))
			}
			fmt.Fprint(out, "Select request number (blank to cancel): ")
			line, err := privateMigrationLine(in)
			if err != nil {
				return "", nil, false, errors.New("could not read selection")
			}
			if line == "" {
				return "", nil, true, nil
			}
			n, err := strconv.Atoi(line)
			if err != nil || n < 1 || n > len(report.Pending) {
				return "", nil, false, errors.New("invalid selection")
			}
			id = report.Pending[n-1].ID
		}
	} else {
		if !accessID.MatchString(args[0]) {
			return "", nil, false, cli.UsageError("expected private share [ID [NAME...]]")
		}
		id = args[0]
		names = args[1:]
	}
	if len(names) == 0 {
		items := privateItems()
		if len(items) == 0 {
			return "", nil, false, errors.New("no items in the private store")
		}
		for i, item := range items {
			fmt.Fprintf(out, "%d: %s (%d B)\n", i+1, item.Name, item.Bytes)
		}
		fmt.Fprint(out, "Select item numbers separated by spaces (blank to cancel): ")
		line, err := privateMigrationLine(in)
		if err != nil {
			return "", nil, false, errors.New("could not read selection")
		}
		if line == "" {
			return "", nil, true, nil
		}
		chosen := map[int]bool{}
		for _, word := range strings.Fields(line) {
			n, err := strconv.Atoi(word)
			if err != nil || n < 1 || n > len(items) || chosen[n] {
				return "", nil, false, errors.New("invalid selection")
			}
			chosen[n] = true
			names = append(names, items[n-1].Name)
		}
	}
	if len(names) == 0 || len(names) > 32 {
		return "", nil, false, cli.UsageError("select 1 to 32 whole items")
	}
	for _, name := range names {
		if !privateNameOK(name) {
			return "", nil, false, cli.UsageError("invalid private item name")
		}
	}
	return id, names, false, nil
}

func privateAccessCommand(opts cli.Options, out io.Writer, verb string, args []string) error {
	switch verb {
	case "access":
		if len(args) != 0 {
			return cli.UsageError("lmice private access [-o json]")
		}
		r, err := accessList()
		if err != nil {
			return err
		}
		if opts.JSON {
			return json.NewEncoder(out).Encode(r)
		}
		fmt.Fprintf(out, "%d pending private requests\n", len(r.Pending))
		for _, p := range r.Pending {
			fmt.Fprintf(out, "%s session %s until %s\n", p.ID, p.Thread, p.Expires.Format(time.RFC3339))
		}
		for _, e := range r.History {
			fmt.Fprintf(out, "%s %s %s %s %s\n", e.At.Format(time.RFC3339), e.ID, e.Thread, cli.Printable(e.Event), cli.Printable(strings.Join(e.Items, ", ")))
		}
		return nil
	case "request":
		session, err := privateRequestSession(args)
		if err != nil {
			return err
		}
		if opts.DryRun {
			return cli.Approve(opts, "Request a one-time share for ten minutes in session "+session+"?")
		}
		return receiveAccess(out, session, 10*time.Minute)
	case "revoke":
		if len(args) != 1 || !accessID.MatchString(args[0]) {
			return cli.UsageError("expected private revoke ID")
		}
		c, r, err := dialRequest(args[0])
		if err != nil {
			return err
		}
		c.Close()
		if err = cli.Approve(opts, "Cancel pending private request "+r.ID+"?"); err != nil {
			return err
		}
		if err = sendAccess(r, accessTransfer{Action: "revoke"}); err != nil {
			return err
		}
		fmt.Fprintln(out, "Private request revoked")
		return nil
	}
	if err := privateOwnerOnly("lmice private share"); err != nil {
		return err
	}
	id, names, cancelled, err := privateShareResolve(os.Stdin, out, args)
	if err != nil || cancelled {
		return err
	}
	c, r, err := dialRequest(id)
	if err != nil {
		return err
	}
	c.Close()
	// Do not allow -y to skip the human comparison, even in a terminal.
	opts.Yes = false
	if err = cli.Approve(opts, fmt.Sprintf("Compare %s with the code in your receiving chat. Send whole items %s (including all files) once to session %s, where they may be retained by the model provider and in transcripts?", r.ID, strings.Join(names, ", "), r.Thread)); err != nil {
		return err
	}
	if err = sendAccess(r, accessTransfer{Action: "prepare"}); err != nil {
		return err
	}
	if err = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	key, err := privateOpenIdentity()
	if err != nil {
		return err
	}
	x, err := accessContents(key, names)
	if err != nil {
		return err
	}
	if err = r.record("approved", x.Items); err != nil {
		return err
	}
	if err = sendAccess(r, x); err != nil {
		return err
	}
	fmt.Fprintln(out, "Shared once. The request has ended.")
	return nil
}
