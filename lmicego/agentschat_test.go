package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
)

type unreadableChat struct{}

func (unreadableChat) Read([]byte) (int, error) { panic("plan consumed stdin") }

func TestAgentsChatPlanDoesNotRead(t *testing.T) {
	opts := cli.Options{DryRun: true, Rest: []string{"chat", "--model", "vendor/model", "--key", "work/router"}}
	if err := runAgentsChat(opts, unreadableChat{}, io.Discard); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v", err)
	}
}

func TestAgentsChatRelay(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "test-key", "--domain", "127.0.0.1")
	headers, bodies := boxTestProvider(t, `{"choices":[{"message":{"content":"answer","role":"assistant"}}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3},"id":"discard"}`)
	old := boxProviders["openrouter"]
	boxProviders["openrouter"] = boxProviders["test"]
	t.Cleanup(func() { boxProviders["openrouter"] = old })
	opts := cli.Options{Yes: true, Rest: []string{"chat", "--model", "vendor/model", "--key", "work/router"}}
	input := `{"model":"vendor/model","messages":[{"role":"user","content":"hello"}],"temperature":0.2,"stream":false}`
	var out bytes.Buffer
	if err := runAgentsChat(opts, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "discard") || !strings.Contains(out.String(), `"content":"answer"`) {
		t.Fatalf("output: %s", out.String())
	}
	if len(headers()) != 1 || headers()[0].Get("Authorization") != "Bearer test-key" {
		t.Fatal("vault key not passed")
	}
	p := bodies()[0]["provider"].(map[string]any)
	if p["data_collection"] != "deny" || p["zdr"] != true || bodies()[0]["store"] != false {
		t.Fatal("privacy not enforced")
	}
	for _, bad := range []string{
		`{"Model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false}`,
		`{"model":"vendor/model","messages":[{"role":"user","Content":"hi"}],"stream":false}`,
		`{"model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false,"tools":[]}`,
		`{"model":"other","messages":[{"role":"user","content":"hello"}],"stream":false}`,
		`{"model":"vendor/model","messages":[],"stream":false}`,
		`{"model":"vendor/model","messages":[{"role":"user","content":"hi","extra":1}],"stream":false}`,
		`{"model":"vendor/model","messages":[{"role":"user","content":["hi"]}],"stream":false}`,
		`{"model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":true}`,
		`{"model":"vendor/model","model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false}`,
	} {
		out.Reset()
		if err := runAgentsChat(opts, strings.NewReader(bad), &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted invalid request %s", bad)
		}
	}
	if len(headers()) != 1 {
		t.Fatal("invalid request reached provider")
	}
}

func TestAgentsChatRejectsBadProviderAnswer(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "test-key", "--domain", "127.0.0.1")
	boxTestProvider(t, `{"choices":[{"message":{"content":null}}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`)
	old := boxProviders["openrouter"]
	boxProviders["openrouter"] = boxProviders["test"]
	t.Cleanup(func() { boxProviders["openrouter"] = old })
	opts := cli.Options{Yes: true, Rest: []string{"chat", "--model", "vendor/model", "--key", "work/router"}}
	var out bytes.Buffer
	err := runAgentsChat(opts, strings.NewReader(`{"model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false}`), &out)
	if err == nil || out.Len() != 0 {
		t.Fatal("invalid provider output accepted")
	}
}

func TestAgentsChatArguments(t *testing.T) {
	for _, args := range [][]string{{"--model", "a", "--model", "b", "--key", "v/n"}, {"--model", "openrouter/auto", "--key", "v/n"}, {"--model", "a", "--key", "v/n", "--provider", "x"}, {"--model", "a", "--key", "v/n", "--file", "x"}} {
		if _, err := parseChatArgs(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	var out bytes.Buffer
	if handled, err := agentsCommand("agents", cli.Options{Rest: []string{"chat", "--help"}}, &out); !handled || err != nil || !strings.Contains(out.String(), "agents chat") {
		t.Fatalf("help %v %v %s", handled, err, out.String())
	}
}

func TestAgentsChatBrowser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	dir := t.TempDir()
	setTestHome(t, dir)
	t.Setenv("PATH", dir)
	client := filepath.Join(dir, "client with spaces.js")
	if err := os.WriteFile(client, nil, 0600); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
[ "$1" = "$CLIENT" ] && [ "$2" = "--session" ] && [ "$3" = vendor/model ] &&
[ "$5 $6 $7 $8 $9 ${10} ${11}" = "agents chat --model vendor/model --key work/router -y" ] || exit 1
echo "Client listening on $LINK"
i=0; while [ $i -lt 4000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done
`
	if err := os.WriteFile(filepath.Join(dir, "node"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLIENT", client)
	token := strings.Repeat("x", 43)
	link := "http://127.0.0.1:12345/#session=" + token
	t.Setenv("LINK", link)
	old := desktopBrowser
	t.Cleanup(func() { desktopBrowser = old })
	calls := 0
	desktopBrowser = func(url string) error {
		calls++
		if url != link {
			t.Fatal("unexpected browser target")
		}
		return nil
	}
	person := vault.Person
	t.Cleanup(func() { vault.Person = person })
	vault.Person = func() bool { return true }
	var out bytes.Buffer
	run := func(o cli.Options) error { return runAgentsChat(o, unreadableChat{}, &out) }
	bare := cli.Options{Rest: []string{"chat"}}
	yes := cli.Options{Rest: []string{"chat"}, Yes: true}
	setup := cli.Options{Rest: []string{"chat", "setup", client, "--model", "vendor/model", "--key", "work/router"}, DryRun: true}
	if !errors.Is(run(setup), cli.ErrPlanned) || run(bare) == nil {
		t.Fatal("plan must not configure")
	}
	setup.DryRun = false
	setup.Yes = true
	if err := run(setup); err != nil {
		t.Fatal(err)
	}
	if run(setup) == nil {
		t.Fatal("overwrote profile")
	}
	plan := bare
	plan.DryRun = true
	if !errors.Is(run(plan), cli.ErrPlanned) || calls != 0 {
		t.Fatal("plan opened browser")
	}
	if run(bare) == nil || calls != 0 {
		t.Fatal("opened the browser without a yes")
	}
	vault.Person = func() bool { return false }
	if err := run(yes); err == nil || !strings.Contains(err.Error(), "run it yourself") || calls != 0 {
		t.Fatalf("an agent opened the browser: %v", err)
	}
	// Nor does an agent choose the program the chat runs.
	profile := filepath.Join(filepath.Dir(vault.ConfigPath()), "chat.json")
	if err := os.Remove(profile); err != nil {
		t.Fatal(err)
	}
	if err := run(setup); err == nil || !strings.Contains(err.Error(), "run it yourself") {
		t.Fatalf("an agent set up the chat: %v", err)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatal("an agent's setup wrote the profile")
	}
	vault.Person = func() bool { return true }
	if err := run(setup); err != nil {
		t.Fatal(err)
	}
	vault.Person = func() bool { return true }
	// The client writes 200 KB after its first line: it is read and dropped,
	// so the client is never stuck on a full pipe and the session ends.
	if err := run(yes); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || strings.Contains(out.String(), token) {
		t.Fatal("expected one private browser handoff")
	}
	for _, bad := range []string{"https://example.invalid/#session=" + token, link + "?next=x", "http://127.0.0.1:8080/"} {
		t.Setenv("LINK", bad)
		if run(yes) == nil || calls != 1 {
			t.Fatal("accepted unsafe link")
		}
	}
}

// A secret that asks first is not used by an agent's chat, -y or not:
// only a person at a terminal answers that question.
func TestAgentsChatAsksForASecretThatAsksFirst(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "test-key", "--domain", "127.0.0.1")
	person := vault.Person
	vault.Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "ask", "work/router", "on", "-y"); err != nil {
		t.Fatal(err)
	}
	vault.Person = person
	headers, _ := boxTestProvider(t, `{"choices":[{"message":{"content":"answer","role":"assistant"}}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`)
	old := boxProviders["openrouter"]
	boxProviders["openrouter"] = boxProviders["test"]
	t.Cleanup(func() { boxProviders["openrouter"] = old })
	opts := cli.Options{Yes: true, Rest: []string{"chat", "--model", "vendor/model", "--key", "work/router"}}
	var out bytes.Buffer
	err := runAgentsChat(opts, strings.NewReader(`{"model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false}`), &out)
	if err == nil || !strings.Contains(err.Error(), "asks before each use") || out.Len() != 0 {
		t.Fatalf("an agent's chat used a secret that asks first: %v %q", err, out.String())
	}
	if len(headers()) != 0 {
		t.Fatal("the request reached the provider")
	}
}

// A request the relay refuses is refused before the key's gates: the owner
// is not asked about a chat that would not go out.
func TestAgentsChatRefusesBeforeAsking(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "test-key", "--domain", "127.0.0.1")
	person := vault.Person
	vault.Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "ask", "work/router", "on", "-y"); err != nil {
		t.Fatal(err)
	}
	vault.Person = person
	headers, _ := boxTestProvider(t, `{"choices":[{"message":{"content":"answer","role":"assistant"}}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`)
	old := boxProviders["openrouter"]
	refusing := boxProviders["test"]
	refusing.DenyCollection = func(map[string]any) error { return errors.New("the provider's privacy settings can't be set") }
	boxProviders["openrouter"] = refusing
	t.Cleanup(func() { boxProviders["openrouter"] = old })
	opts := cli.Options{Yes: true, Rest: []string{"chat", "--model", "vendor/model", "--key", "work/router"}}
	var out bytes.Buffer
	err := runAgentsChat(opts, strings.NewReader(`{"model":"vendor/model","messages":[{"role":"user","content":"hi"}],"stream":false}`), &out)
	if err == nil || !strings.Contains(err.Error(), "privacy settings") || strings.Contains(err.Error(), "asks before each use") {
		t.Fatalf("refused after asking, or not at all: %v", err)
	}
	if len(headers()) != 0 || out.Len() != 0 {
		t.Fatal("the request reached the provider")
	}
}
