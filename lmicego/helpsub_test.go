package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"strings"
	"testing"
)

// A subcommand's help is its own part of the command's page, not the
// parent's whole page, whichever way it is asked.
func TestSubcommandHelpIsItsOwnPart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, args := range [][]string{{"help", "ports", "kex"}, {"ports", "kex", "--help"}, {"ports", "kex", "-h"}} {
		var out bytes.Buffer
		if err := run(args, &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		page := out.String()
		if !strings.HasPrefix(page, "lmice ports kex:\n") || !strings.Contains(page, "key exchange") || !strings.Contains(page, "lmice ports kex -d") {
			t.Fatalf("%v: not kex's page:\n%s", args, page)
		}
		if strings.Contains(page, "Every listener on a device") || strings.Contains(page, "`wall` compares") {
			t.Fatalf("%v: the parent's page or another subcommand's:\n%s", args, page)
		}
	}
	var out bytes.Buffer
	if err := run([]string{"help", "heat", "schedule"}, &out); err != nil || !strings.Contains(out.String(), "schedule on|off") {
		t.Fatalf("heat schedule's options: %v\n%s", err, out.String())
	}
	out.Reset()
	err := run([]string{"help", "ports", "nosuchsub"}, &out)
	var usage cli.UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("a subcommand the page does not name: %v %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"help", "ports"}, &out); err != nil || !strings.HasPrefix(out.String(), "lmice ports: Every listener") {
		t.Fatalf("the command's own page: %v\n%s", err, out.String())
	}
}

func TestAgentsSetupHelpOnEverySystem(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var out bytes.Buffer
	if err := run([]string{"help", "agents", "setup"}, &out); err != nil || !strings.HasPrefix(out.String(), "lmice agents setup: ") {
		t.Fatalf("help agents setup: %v\n%s", err, out.String())
	}
}

func TestSplitSentencesAndWords(t *testing.T) {
	got := splitSentences("One thing. `two` does it. three e.g. four")
	if len(got) != 2 || got[1] != "`two` does it. three e.g. four" {
		t.Fatalf("%q", got)
	}
	if !hasWord("recover on adapter", "on") || hasWord("one only", "on") {
		t.Fatal("hasWord")
	}
}

func TestHelpForCommandsListedInOptions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, tc := range []struct {
		command string
		verbs   string
	}{
		{"app", "list inspect status plan apply update open remove"},
		{"https", "schedule"},
	} {
		for _, verb := range strings.Fields(tc.verbs) {
			var out bytes.Buffer
			if err := run([]string{tc.command, verb, "--help"}, &out); err != nil || !strings.HasPrefix(out.String(), "lmice "+tc.command+" "+verb+":") {
				t.Errorf("%s %s help: %v %s", tc.command, verb, err, out.String())
			}
		}
	}
}
