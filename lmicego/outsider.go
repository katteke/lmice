package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

const outsiderHelp = `lmice agents outsider new [--file RELATIVE ...] [--phone] -n|-y < request.txt
lmice agents outsider resume ID [--phone] -n|-y < followup.txt
lmice agents outsider read ID [--phone]
lmice agents outsider list [--phone]

Linux with a signed-in Codex CLI. Each new GPT-6.3 Astra medium thread
starts with separate state and no owner skills, hooks, history or apps.
Vendor instructions and system skills remain. Only send approved text and
visible files relative to this directory. The provider sees submitted data.
Drafts edit retained copies. A direct phone project task edits a Git worktree
on a separate branch. No automatic merge, publication or access to host secrets.
Use resume to ask the same thread to fix findings. Read shows the work path.
Use latest instead of an ID for the last selected thread in each group.
--phone puts the thread in a separate group accessible to the assistant.
Phone turns run in the background. Use read to check progress.
Treat generated files as untrusted. Review changes before applying them.
`

const outsiderModel = "gpt-6.3-astra"

var outsiderUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func outsiderRoot(phone bool) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	group := "local"
	if phone {
		group = "phone"
	}
	return filepath.Join(home, ".local", "state", "lmice", "outsider", group), nil
}

func outsiderPath(root, id string) (string, error) {
	if id == "latest" {
		data, err := os.ReadFile(filepath.Join(root, "latest"))
		if err != nil {
			return "", err
		}
		id = string(data)
	}
	if !delegateID.MatchString(id) {
		return "", errors.New("invalid outsider session ID")
	}
	dir := filepath.Join(root, id)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return "", errors.New("unknown outsider session")
	}
	return dir, nil
}

func outsiderNew(root string, files []string, plan bool) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	var src string
	var checked []boxFile
	if len(files) > 0 {
		src, err = boxFolder(".", home)
		if err != nil {
			return "", err
		}
		for _, name := range files {
			switch strings.ToLower(filepath.Base(name)) {
			case "agents.md", "agents.override.md", "skill.md", "claude.md", "hooks.json":
				return "", errors.New("omit instruction and hook files")
			}
		}
		checked, err = boxSelectedFiles(src, "", files, nil)
		if err != nil {
			return "", err
		}
	}
	if plan {
		return "", nil
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	var token [8]byte
	if _, err = rand.Read(token[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(root, hex.EncodeToString(token[:]))
	if err = os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	for _, leaf := range []string{"work", "config", "home"} {
		if err = os.Mkdir(filepath.Join(dir, leaf), 0700); err != nil {
			return "", err
		}
	}
	if len(files) > 0 {
		if _, err = boxSelectedFiles(src, filepath.Join(dir, "work"), files, checked); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func outsiderAllowed() error {
	if runtime.GOOS != "linux" {
		return errors.New("outsider requires Linux")
	}
	if moveGuard(Command{Name: "agents outsider", Data: dataMoves}) != nil {
		return errors.New("this device keeps its data local")
	}
	return nil
}

func runOutsider(opts cli.Options, in io.Reader, out io.Writer) error {
	args := opts.Rest[1:]
	if len(args) == 0 || cli.WantsHelp(args, true) {
		_, err := io.WriteString(out, outsiderHelp)
		return err
	}
	if opts.Fleet || len(opts.Devices) > 0 || opts.In != "" {
		return cli.UsageError("outsider runs on this machine")
	}
	action := args[0]
	var files []string
	phone := false
	id := ""
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--phone":
			phone = true
		case args[i] == "--file" && action == "new" && i+1 < len(args):
			i++
			files = append(files, args[i])
		case (action == "resume" || action == "read" || action == "worker") && id == "":
			id = args[i]
		default:
			return cli.UsageError(outsiderHelp)
		}
	}
	root, err := outsiderRoot(phone)
	if err != nil {
		return err
	}
	if action == "list" {
		entries, err := os.ReadDir(root)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, e := range entries {
			if e.IsDir() && delegateID.MatchString(e.Name()) {
				fmt.Fprintln(out, e.Name())
			}
		}
		return nil
	}
	var dir string
	if action != "new" {
		dir, err = outsiderPath(root, id)
		if err != nil {
			return err
		}
		if action == "read" {
			result, err := outsiderRead(dir)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, filepath.Join(dir, "work"), "\n"+result)
			return err
		}
	}
	if err = outsiderAllowed(); err != nil {
		return err
	}
	if !opts.Yes && !opts.DryRun {
		return cli.UsageError("use -n to plan or -y to send")
	}
	if action == "new" {
		dir, err = outsiderNew(root, files, opts.DryRun)
		if err != nil {
			return err
		}
	}
	if opts.DryRun {
		_, err = fmt.Fprintf(out, "Would %s %s with %d selected files (phone access %t)\n", action, outsiderModel, len(files), phone)
		return err
	}
	if action == "worker" {
		if !phone {
			return cli.UsageError("worker requires phone group")
		}
		return outsiderWorker(dir)
	}
	if action != "resume" && action != "new" {
		return cli.UsageError(outsiderHelp)
	}
	data, err := io.ReadAll(io.LimitReader(in, 65537))
	if err != nil || len(data) > 65536 || strings.TrimSpace(string(data)) == "" || len(typedSecrets(string(data))) > 0 {
		return errors.New("expected a non-secret prompt up to 64 KiB on stdin")
	}
	fmt.Fprintln(out, "Session", filepath.Base(dir), "workspace", filepath.Join(dir, "work"))
	if err = outsiderQueue(dir, string(data), action == "resume"); err != nil {
		return err
	}
	if phone {
		answer, err := outsiderLaunch(context.Background(), dir)
		if err == nil {
			_, err = fmt.Fprintln(out, answer)
		}
		return err
	}
	if err = outsiderWorker(dir); err != nil {
		return err
	}
	answer, err := outsiderRead(dir)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, answer)
	return err
}

func outsiderRead(dir string) (string, error) {
	if st, err := os.Stat(filepath.Join(dir, "pending")); err == nil {
		if time.Since(st.ModTime()) > 35*time.Minute {
			return "Interrupted. Check the worker before retrying.", nil
		}
		return "In progress", nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "result"))
	return string(data), err
}

func outsiderQueue(dir, prompt string, resume bool) error {
	lock, err := outsiderLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if resume {
		data, err := os.ReadFile(filepath.Join(dir, "thread"))
		if err != nil || !outsiderUUID.Match(data) {
			return errors.New("no saved thread to resume")
		}
	}
	pending := filepath.Join(dir, "pending")
	if st, err := os.Stat(pending); err != nil && !os.IsNotExist(err) {
		return err
	} else if err == nil && time.Since(st.ModTime()) < 35*time.Minute {
		return errors.New("session already running")
	}
	if err = writeFileAtomic(pending, []byte(prompt)); err != nil {
		return err
	}
	// A failed write must never make the previous turn look current.
	if err = os.Remove(filepath.Join(dir, "result")); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(pending)
		return err
	}
	tmp := filepath.Join(filepath.Dir(dir), "latest-"+filepath.Base(dir))
	if err = writeFileAtomic(tmp, []byte(filepath.Base(dir))); err == nil {
		err = os.Rename(tmp, filepath.Join(filepath.Dir(dir), "latest"))
	}
	if err != nil {
		_ = os.Remove(pending)
	}
	return err
}

func outsiderWorker(dir string) error {
	lock, err := outsiderLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	pending := filepath.Join(dir, "pending")
	prompt, err := os.ReadFile(pending)
	if err != nil {
		return err
	}
	defer os.Remove(pending)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	answer, runErr := outsiderExec(ctx, dir, string(prompt))
	if ctx.Err() == context.DeadlineExceeded {
		runErr = ctx.Err()
		answer = "Coding turn timed out."
	} else if runErr != nil {
		answer = "Coding turn failed. Check Codex sign-in and sandbox support on the controller."
	}
	if err = writeFileAtomic(filepath.Join(dir, "result"), []byte(answer)); err != nil {
		return err
	}
	return runErr
}

func outsiderExec(ctx context.Context, dir, prompt string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	blocked := []string{".codex", ".agents"}
	_, markerErr := os.Lstat(filepath.Join(dir, "project"))
	project := markerErr == nil
	if project {
		if err = outsiderProjectValid(dir); err != nil {
			return "", err
		}
	} else if os.IsNotExist(markerErr) {
		blocked = append(blocked, ".git")
	} else {
		return "", markerErr
	}
	for _, name := range blocked {
		if _, err := os.Lstat(filepath.Join(dir, "work", name)); !os.IsNotExist(err) {
			return "", errors.New("unexpected workspace configuration; review locally")
		}
	}
	cfg := filepath.Join(dir, "config")
	auth := filepath.Join(cfg, "auth.json")
	source := filepath.Join(home, ".codex", "auth.json")
	if _, err = os.Stat(source); err != nil {
		return "", errors.New("sign in with Codex first")
	}
	// A killed worker may have left its link behind. Never replace other files.
	if target, linkErr := os.Readlink(auth); linkErr == nil && target == source {
		if err = os.Remove(auth); err != nil {
			return "", err
		}
	}
	if err = os.Symlink(source, auth); err != nil {
		return "", err
	}
	defer os.Remove(auth)
	bin, err := exec.LookPath("codex")
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return "", err
	}
	// npm launches the platform binary from the same package. Bubblewrap
	// also needs that binary read-only inside its nested tool sandbox.
	runtimePath := real
	if filepath.Base(real) == "codex.js" && filepath.Base(filepath.Dir(filepath.Dir(real))) == "codex" {
		runtimePath = filepath.Dir(filepath.Dir(real))
	}
	profile := fmt.Sprintf(`permissions.draft.filesystem={":minimal"="read","/usr"="read",%q="read",":workspace_roots"="write"}`, runtimePath)
	if project {
		work := filepath.Join(dir, "work")
		profile = fmt.Sprintf(`permissions.draft.filesystem={":minimal"="read","/usr"="read",%q="read",%q="write",%q="read"}`, runtimePath, work, filepath.Join(work, ".git"))
	}
	args := []string{"exec", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "--json", "--enable", "skip_host_skill_discovery", "-m", outsiderModel, "-c", `model_reasoning_effort="medium"`, "-c", "project_doc_max_bytes=0", "-c", `approval_policy="never"`, "-c", `web_search="disabled"`, "-c", `default_permissions="draft"`, "-c", profile}
	for _, feature := range []string{"hooks", "plugins", "apps", "image_generation", "view_image", "multi_agent", "memories"} {
		args = append(args, "--disable", feature)
	}
	threadFile := filepath.Join(dir, "thread")
	prev, err := os.ReadFile(threadFile)
	if err == nil {
		if !outsiderUUID.Match(prev) {
			return "", errors.New("invalid thread")
		}
		args = append(args, "resume", string(prev))
	} else if !os.IsNotExist(err) {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, append(args, "-")...)
	cmd.Dir = filepath.Join(dir, "work")
	cmd.Env = []string{"HOME=" + filepath.Join(dir, "home"), "CODEX_HOME=" + cfg, "PATH=" + filepath.Dir(bin) + ":/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stdin = strings.NewReader(prompt)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	// A descendant can keep stdout open after the launcher exits.
	kill := outsiderProcessGroup(cmd)
	cmd.Cancel = func() error {
		_ = pipe.Close()
		return kill()
	}
	cmd.WaitDelay = 2 * time.Second
	if err = cmd.Start(); err != nil {
		return "", err
	}
	decoder := json.NewDecoder(pipe)
	var answer, thread string
	complete := false
	for {
		var event struct {
			Type     string
			ThreadID string `json:"thread_id"`
			Item     struct{ Type, Phase, Text string }
		}
		if err = decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			_ = cmd.Cancel()
			_ = cmd.Wait()
			return "", err
		}
		switch event.Type {
		case "thread.started":
			thread = event.ThreadID
		case "item.completed":
			if event.Item.Type == "agent_message" && event.Item.Phase == "final_answer" {
				answer = event.Item.Text
			}
		case "turn.completed":
			complete = true
		}
	}
	if err = cmd.Wait(); err != nil {
		return "", fmt.Errorf("codex exec failed: %w", err)
	}
	if !complete || answer == "" || !outsiderUUID.MatchString(thread) || len(prev) > 0 && string(prev) != thread {
		return "", errors.New("incomplete answer or different thread")
	}
	if err = writeFileAtomic(threadFile, []byte(thread)); err != nil {
		return "", err
	}
	return answer, nil
}

func outsiderPhone(ctx context.Context, action, id, prompt string) (string, error) {
	root, err := outsiderRoot(true)
	if err != nil {
		return "", err
	}
	if action != "read" {
		if err = outsiderAllowed(); err != nil {
			return "", err
		}
	}
	var dir string
	if action == "project" {
		dir, err = outsiderProject(root, os.Getenv("LMICE_ASSISTANT_PROJECT"))
	} else if action == "new" {
		dir, err = outsiderNew(root, nil, false)
	} else {
		dir, err = outsiderPath(root, id)
	}
	if err != nil {
		return "", err
	}
	id = filepath.Base(dir)
	if action == "read" {
		text, err := outsiderRead(dir)
		if err != nil {
			return "", err
		}
		if len(typedSecrets(text)) > 0 {
			return "", errors.New("review output locally")
		}
		if len(text) > 12000 {
			text = text[:12000] + "… See complete answer locally."
		}
		return "Coding task " + id + " (untrusted output): " + text, nil
	}
	if err = outsiderQueue(dir, prompt, action == "resume"); err != nil {
		return "", err
	}
	if _, err = outsiderLaunch(ctx, dir); err != nil {
		return "", err
	}
	return id, nil
}

func outsiderLaunch(ctx context.Context, dir string) (string, error) {
	id := filepath.Base(dir)
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	pending := filepath.Join(dir, "pending")
	queued, err := os.Stat(pending)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run", "--user", "--quiet", "--collect", "--property=RuntimeMaxSec=32min", "--property=TasksMax=128", "--property=MemoryMax=2G", exe, "agents", "outsider", "worker", id, "--phone", "-y")
	if err = cmd.Run(); err != nil {
		// systemd may have started the worker even if the client timed out.
		if lock, lockErr := outsiderLock(dir); lockErr == nil {
			defer lock.Close()
			if current, statErr := os.Stat(pending); statErr == nil && os.SameFile(queued, current) && queued.ModTime() == current.ModTime() {
				_ = writeFileAtomic(filepath.Join(dir, "result"), []byte("Launch failed"))
				_ = os.Remove(pending)
			}
		}
		return "", err
	}
	return "Queued coding task " + id + ". Ask to read coding task latest.", nil
}
