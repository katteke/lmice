package main

// lmice tools update NAME: rebuild and reinstall one tool from the
// device's own checkout with its recipe; the previous install is kept as
// *.bak-DATE first (the two newest backups stay).

import (
	"errors"
	"time"
)

const (
	toolUpdateSchema = "linuxmice.tools.update.v1"
	toolUpdateTime   = time.Hour
)

// ToolUpdateReport is one tool's update on one device, planned or done.
type ToolUpdateReport struct {
	Schema   string `json:"schema_version"`
	Device   string `json:"device"`
	Tool     string `json:"tool"`
	Executed bool   `json:"executed"`
	Script   string `json:"script"`
	Success  *bool  `json:"success"`
	Output   string `json:"output"`
}

// besidePackage stops an update where the system's package manager
// installed the tool (/usr/bin/NAME) and lmice's own copy is not there:
// the package manager updates that one, and a build in ~/.local/bin would
// be a second copy shadowing it.
func besidePackage() string {
	p := packagedBin
	return "tool_name=${TOOL_BINARY##*/}\nif [ ! -e \"$TOOL_BINARY\" ] && [ ! -L \"$TOOL_BINARY\" ] && [ -x \"" + p + "/$tool_name\" ]; then echo \"$tool_name here is the system package's (" + p + "/$tool_name), which the package manager updates; lmice puts no second copy beside it, so nothing was changed\" >&2; exit 6; fi\n"
}

// pruneToolBackups keeps the two newest *.bak-* copies an update left
// beside the tool.
func pruneToolBackups(name string) string {
	return `for pattern in "$HOME/.local/bin/` + name + `.bak-" "$HOME/.local/opt/` + name + `.bak-"; do ls -1dt "$pattern"* 2>/dev/null | tail -n +3 | while IFS= read -r old; do rm -rf -- "$old"; done; done`
}

// toolUpdateScript is the script an update runs on the device.
func toolUpdateScript(r toolRecipe) string {
	return "set -eu\nexport PATH=\"$HOME/.local/bin:$HOME/.cargo/bin:$HOME/go/bin:/usr/local/go/bin:/opt/homebrew/bin:$PATH\"\nunset GOROOT GOBIN\nTOOL_BINARY=" + shellPath(r.Binary) +
		"\nTOOL_TARGET=$(readlink -f \"$TOOL_BINARY\" 2>/dev/null || echo \"$TOOL_BINARY\")\nexport TOOL_BINARY TOOL_TARGET\n" + besidePackage() +
		"cd " + shellPath(r.Repo) + "\nbuilt=$(git rev-parse HEAD 2>/dev/null || true)\n( " + r.Update + " )\n" +
		"# The commit this build came from: commit times can be older than the install\n# (pushed later from another device), so outdated is counted from it.\n" +
		"if [ -n \"$built\" ]; then mkdir -p \"$HOME/.local/state/linuxmice/tools\" && printf '%s\\n' \"$built\" > \"$HOME/.local/state/linuxmice/tools/" + r.Name + ".commit\"; fi\n" +
		r.Restart + "\n" + pruneToolBackups(r.Name) + "\necho \"updated " + r.Name + "\"\n"
}

// updateTool plans or runs one tool's update recipe on a device.
func updateTool(f *toolsFleet, device, name string, execute bool) (ToolUpdateReport, error) {
	if err := validToolName(name); err != nil {
		return ToolUpdateReport{}, err
	}
	recipes, err := toolRecipes()
	if err != nil {
		return ToolUpdateReport{}, err
	}
	var recipe *toolRecipe
	for i := range recipes {
		if recipes[i].Name == name {
			recipe = &recipes[i]
		}
	}
	if recipe == nil {
		return ToolUpdateReport{}, unknownTool(name, recipes)
	}
	if recipe.Update == "" {
		return ToolUpdateReport{}, errors.New(name + " has no update recipe; add one in ~/.config/linuxmice/tools.toml")
	}
	r := ToolUpdateReport{Schema: toolUpdateSchema, Device: device, Tool: name, Script: toolUpdateScript(*recipe)}
	if !execute {
		return r, nil
	}
	ok, output, away := f.run(device, r.Script, toolUpdateTime)
	if away != nil {
		ok, output = false, away.detail
	}
	r.Executed, r.Success, r.Output = true, &ok, lastLinesOf(output, 40)
	return r, nil
}

// textToolUpdate is one update's lines.
func textToolUpdate(r ToolUpdateReport) string {
	switch {
	case r.Success == nil:
		return "Would update " + r.Tool + " on " + r.Device + " with:\n" + r.Script + "\nRun `lmice tools update " + r.Tool + " --device " + r.Device + " -y` to do it."
	case *r.Success:
		return "Updated " + r.Tool + " on " + r.Device + ".\n" + r.Output
	}
	return "Updating " + r.Tool + " on " + r.Device + " failed:\n" + r.Output
}
