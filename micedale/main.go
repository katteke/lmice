// micedale serves the LinuxMice GUI: every lmice view and action in a
// browser, behind one long token per device (LinuxMice ADR 0098).
//
//	micedale serve [--listen ADDR]   run the GUI (default 127.0.0.1:7347)
//	micedale token                   print this device's token (a person's terminal)
//	micedale token --new             replace it with a new random one
//	micedale token --set             take a token from stdin (at least 32 characters)
//	micedale version
//
// Settings come from the environment (see internal/gui/config.go); the
// token lives in ~/.config/linuxmice/micedale.env. Standard library only.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"linuxmice/micedale/internal/gui"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "micedale:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	command := "serve"
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	switch command {
	case "serve":
		return serve(args)
	case "token":
		return token(args, stdin, stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, "micedale", gui.Version)
		return nil
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n%s", command, usage)
}

const usage = `micedale: the lmice GUI
  micedale serve [--listen ADDR]   run it (default 127.0.0.1:7347)
  micedale token                   print this device's token
  micedale token --new             replace the token with a new one
  micedale token --set             read a token from stdin
  micedale version
`

func serve(args []string) error {
	listen := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--listen" && i+1 < len(args):
			listen = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--listen="):
			listen = strings.TrimPrefix(args[i], "--listen=")
		default:
			return fmt.Errorf("unknown argument %q", args[i])
		}
	}
	cfg, err := gui.LoadConfig()
	if err != nil {
		return err
	}
	if listen != "" {
		cfg.Listen = listen
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "micedale %s: the lmice GUI on http://%s/fleet\n", gui.Version, cfg.Listen)
	return gui.NewServer(cfg).ListenAndServeContext(ctx)
}

func token(args []string, stdin io.Reader, stdout io.Writer) error {
	path := gui.DefaultEnvFile()
	switch {
	case len(args) == 0:
		value, err := gui.EnsureToken(path)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, value)
		return nil
	case len(args) == 1 && args[0] == "--new":
		value, err := gui.NewToken()
		if err != nil {
			return err
		}
		if err := gui.SetToken(path, value); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "a new token is in", path, "(micedale takes it without a restart; browsers signed in with the old token are signed out, the others stay)")
		return nil
	case len(args) == 1 && args[0] == "--set":
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if err := gui.SetToken(path, strings.TrimSpace(line)); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "token set in", path)
		return nil
	}
	return fmt.Errorf("token takes no argument, --new or --set")
}
