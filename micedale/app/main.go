// lmice-app shows the lmice GUI in a native window: no browser, no address
// to type (LinuxMice ADR 0138).
//
//	lmice-app                                 open the window
//	lmice-app --url https://host.example:7347/
//	lmice-app --setup                         choose a remote URL or local mode
//	lmice-app --print-target --format json    print target and integration tabs
//	lmice-app version
//
// It resolves its target in order: --url, LMICE_APP_URL, saved app.json, a
// running local micedale on MICEDALE_LISTEN, or an in-process micedale on a
// free loopback port. Optional integration tabs declared under [bridge.app_tab]
// in components/*.toml appear automatically when configured or running locally.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"linuxmice/micedale/internal/gui"
)

//go:embed icon.png
var appIcon []byte

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("lmice-app", gui.Version)
		return
	}

	var (
		flagURL           string
		flagConfig        string
		flagComponentsDir string
		flagTab           string
		flagSetup         bool
		flagNoLocal       bool
		flagPrint         bool
		flagFormat        string
		flagVersion       bool
		deskAction        string
		deskKey           string
		deskCheckout      string
		deskPush          bool
		deskTarget        string
		deskCmd           string
		deskWhy           string
	)
	fs := flag.NewFlagSet("lmice-app", flag.ContinueOnError)
	fs.StringVar(&flagURL, "url", "", "micedale URL to open (overrides LMICE_APP_URL and app.json)")
	fs.StringVar(&flagConfig, "config", "", "path to app.json config file")
	fs.StringVar(&flagComponentsDir, "components-dir", "", "directory holding components/*.toml files")
	fs.StringVar(&flagTab, "tab", "", "tab ID to open on startup (default: linuxmice; use desk for Operator)")
	fs.BoolVar(&flagSetup, "setup", false, "open the connect/server URL screen")
	fs.BoolVar(&flagNoLocal, "no-local-server", false, "do not start an in-process micedale if none answers locally")
	fs.BoolVar(&flagPrint, "print-target", false, "print the resolved target and tabs, then exit")
	fs.StringVar(&flagFormat, "format", "text", "output format for --print-target: text or json")
	fs.BoolVar(&flagVersion, "version", false, "print version and exit")
	fs.StringVar(&deskAction, "desk-action", "", "Operator tab action to pre-select (sign, sudo, or vault)")
	fs.StringVar(&deskKey, "desk-key", "", "Operator tab signing key to pre-fill (VAULT/NAME)")
	fs.StringVar(&deskCheckout, "desk-checkout", "", "Operator tab checkout path to pre-fill")
	fs.BoolVar(&deskPush, "desk-push", false, "Operator tab: pre-check GitHub releases push")
	fs.StringVar(&deskTarget, "desk-target", "", "Operator tab SSH target to pre-fill (user@host or alias)")
	fs.StringVar(&deskCmd, "desk-cmd", "", "Operator tab remote root command to pre-fill")
	fs.StringVar(&deskWhy, "desk-why", "", "Operator tab reason banner / audit note to pre-fill")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: lmice-app [flags]\n\nDesktop client for the lmice GUI (micedale), built-in Operator tab (signing & remote sudo), and optional integration tabs.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  lmice-app\n")
		fmt.Fprintf(os.Stderr, "  lmice-app --tab desk --desk-action sign --desk-key work/lmice-release-key --desk-push\n")
		fmt.Fprintf(os.Stderr, "  lmice-app --url https://host.example:7347/\n")
		fmt.Fprintf(os.Stderr, "  lmice-app --setup\n")
		fmt.Fprintf(os.Stderr, "  lmice-app --print-target --format json\n")
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return
		}
		os.Exit(2)
	}
	if flagVersion {
		fmt.Println("lmice-app", gui.Version)
		return
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "lmice-app: unexpected argument %q\n", fs.Arg(0))
		os.Exit(2)
	}
	if deskAction != "" && deskAction != "sign" && deskAction != "sudo" && deskAction != "vault" {
		fmt.Fprintf(os.Stderr, "lmice-app: --desk-action must be sign, sudo, or vault (got %q)\n", deskAction)
		os.Exit(2)
	}
	prefill := deskPrefill{
		Action:     deskAction,
		Key:        deskKey,
		Checkout:   deskCheckout,
		PushGitHub: deskPush,
		Target:     deskTarget,
		Command:    deskCmd,
		Why:        deskWhy,
	}
	if flagTab == "" && prefill.hasAny() {
		flagTab = deskTabID
	}

	if err := run(runOptions{
		flagURL:       flagURL,
		flagConfig:    flagConfig,
		componentsDir: flagComponentsDir,
		flagTab:       flagTab,
		flagSetup:     flagSetup,
		flagNoLocal:   flagNoLocal,
		flagPrint:     flagPrint,
		flagFormat:    flagFormat,
		deskPrefill:   prefill,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "lmice-app:", err)
		os.Exit(1)
	}
}

type runOptions struct {
	flagURL       string
	flagConfig    string
	componentsDir string
	flagTab       string
	flagSetup     bool
	flagNoLocal   bool
	flagPrint     bool
	flagFormat    string
	deskPrefill   deskPrefill
}

func run(opts runOptions) error {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	homeDir, _ := os.UserHomeDir()
	userCfgDir, _ := os.UserConfigDir()
	exePath, _ := os.Executable()
	cfgPath := ResolveConfigPath(opts.flagConfig, os.Getenv("XDG_CONFIG_HOME"), homeDir, userCfgDir, runtime.GOOS)

	listenAddr := strings.TrimSpace(os.Getenv("MICEDALE_LISTEN"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:7347"
	}

	target, savedCfg, err := ResolveTarget(ctx, TargetOptions{
		FlagURL:       opts.flagURL,
		EnvURL:        os.Getenv("LMICE_APP_URL"),
		ConfigPath:    cfgPath,
		ListenAddr:    listenAddr,
		ForceSetup:    opts.flagSetup,
		NoLocalServer: opts.flagNoLocal,
	})
	if err != nil {
		return err
	}

	compDirs := DefaultComponentDirs(opts.componentsDir, os.Getenv("LMICE_COMPONENTS_DIR"), homeDir, exePath)
	modulesPath := strings.TrimSpace(os.Getenv("LINUXMICE_MODULES_CONFIG"))
	if modulesPath == "" && homeDir != "" {
		modulesPath = filepath.Join(homeDir, ".config", "linuxmice", "modules.toml")
	}

	var (
		servedMu sync.Mutex
		served   <-chan error
		localURL string
	)
	ensureLocal := func(callCtx context.Context) (string, error) {
		servedMu.Lock()
		defer servedMu.Unlock()
		if localURL != "" {
			return localURL, nil
		}
		if base := gui.RunningGUI(callCtx, listenAddr, nil); base != "" {
			return base + "/fleet", nil
		}
		if opts.flagNoLocal {
			return "", fmt.Errorf("no running micedale answered on %s", listenAddr)
		}
		guiCfg, err := gui.LoadConfig()
		if err != nil {
			return "", err
		}
		base, ch, err := gui.StartLocal(ctx, guiCfg)
		if err != nil {
			return "", err
		}
		served = ch
		localURL = base + "/fleet"
		log.Printf("lmice-app: micedale %s in this process on %s", gui.Version, base)
		return localURL, nil
	}

	if opts.flagPrint {
		primaryURL := target.URL
		if target.NeedsLocal && primaryURL == "" {
			primaryURL = "http://127.0.0.1:0/fleet"
		}
		target.Tabs = DiscoverTabs(ctx, primaryURL, savedCfg, TabDiscoverOptions{
			ComponentDirs: compDirs,
			ModulesPath:   modulesPath,
			ConfigHome:    os.Getenv("XDG_CONFIG_HOME"),
			HomeDir:       homeDir,
			UserConfigDir: userCfgDir,
			GOOS:          runtime.GOOS,
			DeskURL:       "http://127.0.0.1:0/",
		})
		return printTarget(target, opts.flagFormat)
	}

	deskSrv, stopDesk, err := startDeskServer(homeDir, exePath, opts.deskPrefill)
	if err != nil {
		return fmt.Errorf("start operator desk: %w", err)
	}
	// TabBarScript receives only the tokenless base URL (never a launch token).
	deskBaseURL := deskSrv.baseURL()

	var (
		tabsMu       sync.RWMutex
		tabs         []AppTab
		shortcutTabs []AppTab
		tabJS        string
		sidebarJS    string
		setupURL     string
		setupH       *setupHandler
	)
	refreshTabs := func(primaryURL string) []AppTab {
		deskSrv.setPrimaryURL(primaryURL)
		if setupH != nil {
			setupH.setCurrentURL(primaryURL)
		}
		discovered := DiscoverTabs(ctx, primaryURL, savedCfg, TabDiscoverOptions{
			ComponentDirs: compDirs,
			ModulesPath:   modulesPath,
			ConfigHome:    os.Getenv("XDG_CONFIG_HOME"),
			HomeDir:       homeDir,
			UserConfigDir: userCfgDir,
			GOOS:          runtime.GOOS,
			DeskURL:       deskBaseURL,
		})
		// Operator lives directly inside the unified micedale left sidebar, so
		// only render the top 34px tab strip when external integration tabs exist.
		// OrderShortcutTabs keeps CmdOrCtrl+1..9 aligned with visible top-bar
		// numbers first, followed by Operator.
		topBarTabs, ordered := OrderShortcutTabs(discovered)
		js := ""
		if primaryURL != "" && len(topBarTabs) > 1 {
			js = TabBarScript(topBarTabs)
		}
		sbJS := ""
		if primaryURL != "" {
			sbJS = SidebarOperatorScript(primaryURL, deskBaseURL, setupURL)
		}
		tabsMu.Lock()
		tabs = discovered
		shortcutTabs = ordered
		tabJS = js
		sidebarJS = sbJS
		tabsMu.Unlock()
		return ordered
	}

	// Always run the loopback setup server so "Switch server…" works inside the
	// running window with zero CLI --setup flag requirement.
	setupToken, err := newCSRFToken()
	if err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	setupH = &setupHandler{
		configPath:  target.ConfigPath,
		localURL:    target.LocalURL,
		initialURL:  target.URL,
		operatorURL: deskBaseURL,
		csrfToken:   setupToken,
		startLocal:  ensureLocal,
		onURLChange: func(newURL string) {
			refreshTabs(newURL)
		},
	}
	setupURL, stopSetup, err := startSetupServer(setupH)
	if err != nil {
		return fmt.Errorf("start setup page: %w", err)
	}

	openURL := target.URL
	if target.NeedsLocal {
		localURL, err := ensureLocal(ctx)
		if err != nil {
			stopSetup()
			stopDesk()
			return err
		}
		target.URL = localURL
		openURL = localURL
	} else if target.NeedsSetup {
		if launchURL, err := setupH.mintLaunchURL(); err == nil {
			openURL = launchURL
		} else {
			openURL = setupURL
		}
	} else {
		log.Printf("lmice-app: opening %s (%s)", target.URL, target.Source)
	}

	var probeCh chan error
	if shouldProbeStartup(target, opts.flagTab) {
		probeCh = make(chan error, 1)
		probeTarget := target.URL
		go func() {
			probeCh <- probeRemoteTarget(ctx, probeTarget, nil)
		}()
	}

	var initialTabs []AppTab
	if !target.NeedsSetup {
		initialTabs = refreshTabs(target.URL)
	}
	target.Tabs = initialTabs

	if !target.NeedsSetup && strings.TrimSpace(opts.flagTab) != "" {
		chosen, _, ok := FindTab(initialTabs, opts.flagTab)
		if !ok {
			stopSetup()
			stopDesk()
			ids := make([]string, len(initialTabs))
			for i, t := range initialTabs {
				ids[i] = t.ID
			}
			return fmt.Errorf("unknown tab %q (available: %s)", opts.flagTab, strings.Join(ids, ", "))
		}
		if chosen.ID == deskTabID {
			if launchURL, err := deskSrv.mintLaunchURL(); err == nil {
				openURL = launchURL
			} else {
				openURL = chosen.URL
			}
		} else {
			openURL = chosen.URL
		}
	}

	if probeCh != nil {
		openURL, _ = resolveStartupOpenURL(ctx, startupProbeOptions{
			Target:      target,
			FlagTab:     opts.flagTab,
			InitialOpen: openURL,
			Probe: func(context.Context, string) error {
				return <-probeCh
			},
			Setup: setupH,
		})
	}

	tabTargetURL := func(t AppTab) string {
		if t.ID == deskTabID {
			if launchURL, err := deskSrv.mintLaunchURL(); err == nil {
				return launchURL
			}
		}
		return t.URL
	}

	keyBindings := map[string]func(window application.Window){
		"F5": func(w application.Window) {
			if wv, ok := w.(*application.WebviewWindow); ok {
				wv.Reload()
			}
		},
		"CmdOrCtrl+r": func(w application.Window) {
			if wv, ok := w.(*application.WebviewWindow); ok {
				wv.Reload()
			}
		},
		"CmdOrCtrl+Shift+r": func(w application.Window) {
			if wv, ok := w.(*application.WebviewWindow); ok {
				wv.ForceReload()
			}
		},
	}
	for idx := 0; idx < 9; idx++ {
		slot := idx + 1
		keyBindings[fmt.Sprintf("CmdOrCtrl+%d", slot)] = func(w application.Window) {
			tabsMu.RLock()
			chosen, found := ShortcutTabAt(shortcutTabs, slot)
			tabsMu.RUnlock()
			if wv, ok := w.(*application.WebviewWindow); ok && found && chosen.URL != "" {
				wv.SetURL(tabTargetURL(chosen))
			}
		}
	}

	var win *application.WebviewWindow
	singleData := map[string]string{
		"tab":      opts.flagTab,
		"action":   opts.deskPrefill.Action,
		"key":      opts.deskPrefill.Key,
		"checkout": opts.deskPrefill.Checkout,
		"target":   opts.deskPrefill.Target,
		"command":  opts.deskPrefill.Command,
		"why":      opts.deskPrefill.Why,
	}
	if opts.deskPrefill.PushGitHub {
		singleData["push"] = "1"
	}

	app := application.New(application.Options{
		Name:        "LinuxMice",
		Description: "The lmice GUI in a window of its own",
		Icon:        appIcon,
		Linux:       application.LinuxOptions{ApplicationID: "org.linuxmice.App"},
		Mac:         application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID:       "org.linuxmice.App",
			AdditionalData: singleData,
			OnSecondInstanceLaunch: func(data application.SecondInstanceData) {
				if win == nil {
					return
				}
				ad := data.AdditionalData
				p := deskPrefill{
					Action:     ad["action"],
					Key:        ad["key"],
					Checkout:   ad["checkout"],
					PushGitHub: ad["push"] == "1",
					Target:     ad["target"],
					Command:    ad["command"],
					Why:        ad["why"],
				}
				wantTab := strings.TrimSpace(ad["tab"])
				if p.hasAny() {
					deskSrv.setPrefill(p)
					if wantTab == "" {
						wantTab = deskTabID
					}
				}
				if wantTab != "" {
					tabsMu.RLock()
					chosen, _, ok := FindTab(tabs, wantTab)
					tabsMu.RUnlock()
					if ok && chosen.URL != "" {
						win.SetURL(tabTargetURL(chosen))
					}
				}
				win.UnMinimise()
				win.Show()
				win.Focus()
			},
		},
		OnShutdown: func() {
			if stopDesk != nil {
				stopDesk()
			}
			if stopSetup != nil {
				stopSetup()
			}
		},
	})

	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:              "LinuxMice",
		Width:              target.Width,
		Height:             target.Height,
		MinWidth:           minWindowWidth,
		MinHeight:          minWindowHeight,
		URL:                openURL,
		BackgroundColour:   application.NewRGBA(5, 4, 3, 255),
		ZoomControlEnabled: true,
		KeyBindings:        keyBindings,
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})
	deskSrv.onBootstrap = func(launchURL string) {
		win.SetURL(launchURL)
	}
	setupH.setOnBootstrap(func(launchURL string) {
		win.SetURL(launchURL)
	})
	setupH.setOnOpenOperator(func() {
		if launchURL, err := deskSrv.mintLaunchURL(); err == nil {
			win.SetURL(launchURL)
		} else {
			win.SetURL(deskBaseURL)
		}
	})
	setupH.setOnNavigate(func(targetURL string) {
		win.SetURL(targetURL)
	})
	deskSrv.onSwitchServer = func() {
		if launchURL, err := setupH.mintLaunchURL(); err == nil {
			win.SetURL(launchURL)
		} else {
			win.SetURL(setupURL)
		}
	}

	inject := func(_ *application.WindowEvent) {
		tabsMu.RLock()
		js := tabJS
		sb := sidebarJS
		tabsMu.RUnlock()
		if js != "" {
			win.ExecJS(js)
		}
		if sb != "" {
			win.ExecJS(sb)
		}
	}
	win.OnWindowEvent(events.Linux.WindowLoadFinished, inject)
	win.OnWindowEvent(events.Mac.WebViewDidFinishNavigation, inject)
	win.OnWindowEvent(events.Windows.WebViewNavigationCompleted, inject)

	if runtime.GOOS == "darwin" {
		menu := app.NewMenu()
		menu.AddRole(application.AppMenu)
		menu.AddRole(application.EditMenu)
		tabMenu := menu.AddSubmenu("Tabs")
		for i, t := range initialTabs {
			slot := i + 1
			item := tabMenu.Add(t.Title)
			if slot <= 9 {
				item.SetAccelerator(fmt.Sprintf("CmdOrCtrl+%d", slot))
			}
			item.OnClick(func(_ *application.Context) {
				tabsMu.RLock()
				chosen, found := ShortcutTabAt(shortcutTabs, slot)
				tabsMu.RUnlock()
				if found && chosen.URL != "" {
					win.SetURL(tabTargetURL(chosen))
				}
			})
		}
		if len(initialTabs) > 0 {
			tabMenu.AddSeparator()
		}
		switchItem := tabMenu.Add("Switch server…")
		switchItem.OnClick(func(_ *application.Context) {
			if launchURL, err := setupH.mintLaunchURL(); err == nil {
				win.SetURL(launchURL)
			} else {
				win.SetURL(setupURL)
			}
		})
		app.Menu.SetApplicationMenu(menu)
	}

	err = app.Run()
	stop()
	servedMu.Lock()
	ch := served
	servedMu.Unlock()
	if ch != nil {
		if serveErr := <-ch; err == nil {
			err = serveErr
		}
	}
	return err
}

func printTarget(target TargetResult, format string) error {
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(target)
	}
	if target.NeedsSetup {
		fmt.Printf("setup (config: %s, local: %s)\n", target.ConfigPath, target.LocalURL)
	} else if target.NeedsLocal {
		fmt.Printf("embedded local micedale (config: %s)\n", target.ConfigPath)
	} else {
		fmt.Printf("%s (%s)\n", target.URL, target.Source)
	}
	if len(target.Tabs) > 1 {
		for i, t := range target.Tabs {
			fmt.Printf("  [%d] %s (%s): %s [%s]\n", i+1, t.Title, t.ID, t.URL, t.Source)
		}
	}
	return nil
}
