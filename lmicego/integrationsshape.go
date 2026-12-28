// The shape of a component file's [bridge] and [health] as the Rust lmice
// read them (crates/lmice/src/features/bridge.rs: File, Bridge and its
// tables, each deny_unknown_fields; crates/linuxmice-component's
// manifest.rs: HealthCheck, CommandProbe, HttpProbe): a key they did not
// know, or one they needed and is missing, makes the file one lmice cannot
// use, said on stderr with the component's name, as the Rust lmice said it.
package main

import (
	"fmt"
	"linuxmice/lmicego/internal/toml"
	"slices"
	"strings"
)

// componentBridgeShape is every key of [bridge] bridge.rs's Bridge knew.
type componentBridgeShape struct {
	SpokenNames     []string                      `toml:"spoken_names"`
	Command         string                        `toml:"command"`
	JSON            []string                      `toml:"json"`
	Text            *string                       `toml:"text"`
	Result          *string                       `toml:"result"`
	UsageExit       int64                         `toml:"usage_exit"`
	Windows         bool                          `toml:"windows"`
	Off             string                        `toml:"off"`
	Install         string                        `toml:"install"`
	InstallWindows  *string                       `toml:"install_windows"`
	Update          string                        `toml:"update"`
	Setup           string                        `toml:"setup"`
	Health          []string                      `toml:"health"`
	DetailLine      *string                       `toml:"detail_line"`
	BrokenWhen      *string                       `toml:"broken_when"`
	Repair          string                        `toml:"repair"`
	Config          []string                      `toml:"config"`
	Purpose         string                        `toml:"purpose"`
	Agent           string                        `toml:"agent"`
	HookMark        *string                       `toml:"hook_mark"`
	WindowsSetting  *componentWindowsSettingShape `toml:"windows_setting"`
	BackupData      [][]string                    `toml:"backup_data"`
	State           *string                       `toml:"state"`
	Code            *string                       `toml:"code"`
	BackupRecipient *string                       `toml:"backup_recipient"`
	Rebuild         *componentRebuildShape        `toml:"rebuild"`
	Copies          *componentCopiesShape         `toml:"copies"`
	Module          *string                       `toml:"module"`
	Capabilities    map[string][]string           `toml:"capabilities"`
	Words           map[string]componentWordShape `toml:"words"`
	// [[bridge.tool]]: tools.rs's Recipe, which took keys it did not know.
	Tool []any `toml:"tool"`
	// [bridge.app_tab] / [[bridge.app_tab]]: optional lmice-app tabs.
	AppTab any `toml:"app_tab"`
}

type componentWindowsSettingShape struct {
	File      string `toml:"file"`
	Key       string `toml:"key"`
	FleetFile string `toml:"fleet_file"`
}

type componentRebuildShape struct {
	Capture  [][]string `toml:"capture"`
	Version  string     `toml:"version"`
	Install  string     `toml:"install"`
	Live     string     `toml:"live"`
	Stop     string     `toml:"stop"`
	Rehome   string     `toml:"rehome"`
	Converge string     `toml:"converge"`
}

type componentCopiesShape struct {
	Program       string   `toml:"program"`
	Manifests     []string `toml:"manifests"`
	ServiceTable  string   `toml:"service_table"`
	UnitKey       string   `toml:"unit_key"`
	UnitSourceKey string   `toml:"unit_source_key"`
	Generated     string   `toml:"generated"`
}

type componentWordShape struct {
	Run      []string `toml:"run"`
	Provides *string  `toml:"provides"`
	About    string   `toml:"about"`
	Example  string   `toml:"example"`
	Fleet    bool     `toml:"fleet"`
	Timeout  uint64   `toml:"timeout"`
	Changes  []string `toml:"changes"`
	Logged   []string `toml:"logged"`
	Here     []string `toml:"here"`
	Data     string   `toml:"data"`
	Moves    []string `toml:"moves"`
	Share    *struct {
		From  []string `toml:"from"`
		Field string   `toml:"field"`
		Flag  []string `toml:"flag"`
		For   []string `toml:"for"`
	} `toml:"share"`
	Reach *struct {
		For     []string `toml:"for"`
		Rsh     string   `toml:"rsh"`
		Host    string   `toml:"host"`
		Bwlimit string   `toml:"bwlimit"`
		Pack    *string  `toml:"pack"`
	} `toml:"reach"`
	Nightly *struct {
		Run   []string `toml:"run"`
		At    string   `toml:"at"`
		About string   `toml:"about"`
	} `toml:"nightly"`
	Findings bool    `toml:"findings"`
	Role     *string `toml:"role"`
}

// componentHealthShape is every key of [health] HealthCheck knew.
type componentHealthShape struct {
	Kind      string `toml:"kind"`
	ReadOnly  bool   `toml:"read_only"`
	TimeoutMS int64  `toml:"timeout_ms"`
	Command   *struct {
		Executable string   `toml:"executable"`
		Args       []string `toml:"args"`
	} `toml:"command"`
	HTTP *struct {
		URL            string `toml:"url"`
		ExpectedStatus int64  `toml:"expected_status"`
	} `toml:"http"`
}

// componentKeysRequired is, for each table (dotted from the file's top; *
// any one entry of a map or array of tables), the keys it must have.
var componentKeysRequired = []struct {
	table string
	keys  []string
}{
	{"", []string{"display_name"}},
	{"bridge", []string{"command", "off", "install", "update", "setup", "purpose"}},
	{"bridge.windows_setting", []string{"file", "key", "fleet_file"}},
	{"bridge.copies", []string{"program", "manifests", "service_table", "unit_key", "unit_source_key", "generated"}},
	{"bridge.words.*", []string{"about", "example", "data"}},
	{"bridge.words.*.share", []string{"from", "field", "flag", "for"}},
	{"bridge.words.*.reach", []string{"for", "rsh", "host", "bwlimit"}},
	{"bridge.words.*.nightly", []string{"run", "at", "about"}},
	{"bridge.tool.*", []string{"name", "binary", "repo"}},
	{"health", []string{"kind", "read_only", "timeout_ms"}},
	{"health.command", []string{"executable"}},
	{"health.http", []string{"url"}},
}

// componentTables is every table at the dotted path in doc (an entry of a
// map or array of tables for *), named by its own dotted path.
func componentTables(doc map[string]any, path string) map[string]map[string]any {
	// Each value reached so far by its dotted name: a table, or an array
	// of tables ([[bridge.tool]]) before a *.
	found := map[string]any{"": doc}
	if path != "" {
		for _, part := range strings.Split(path, ".") {
			next := map[string]any{}
			for at, value := range found {
				prefix := at
				if prefix != "" {
					prefix += "."
				}
				switch v := value.(type) {
				case map[string]any:
					if part != "*" {
						if inner, ok := v[part]; ok {
							next[prefix+part] = inner
						}
						continue
					}
					for key, inner := range v {
						next[prefix+key] = inner
					}
				case []any:
					if part == "*" {
						for i, inner := range v {
							next[fmt.Sprintf("%s%d", prefix, i)] = inner
						}
					}
				}
			}
			found = next
		}
	}
	tables := map[string]map[string]any{}
	for at, value := range found {
		if table, ok := value.(map[string]any); ok {
			tables[at] = table
		}
	}
	return tables
}

// componentShapeError is why a component file's [bridge] or [health] does
// not have the shape the Rust lmice read: a key it did not know or one it
// needed and is missing; "" when it does.
func componentShapeError(doc map[string]any) string {
	var bridge componentBridgeShape
	var health componentHealthShape
	var unknown []string
	for _, part := range []struct {
		name   string
		target any
	}{{"bridge", &bridge}, {"health", &health}} {
		table, ok := doc[part.name].(map[string]any)
		if !ok {
			continue
		}
		keys, err := toml.Decode(table, part.target)
		if err != nil {
			return fmt.Sprintf("[%s] %v", part.name, err)
		}
		for _, k := range keys {
			unknown = append(unknown, part.name+"."+k)
		}
	}
	if len(unknown) > 0 {
		at := unknown[0]
		table, key := at[:strings.LastIndex(at, ".")], at[strings.LastIndex(at, ".")+1:]
		return fmt.Sprintf("[%s] unknown field `%s`", table, key)
	}
	for _, r := range componentKeysRequired {
		tables := componentTables(doc, r.table)
		names := make([]string, 0, len(tables))
		for name := range tables {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			for _, key := range r.keys {
				if _, ok := tables[name][key]; !ok {
					if name == "" {
						return fmt.Sprintf("missing field `%s`", key)
					}
					return fmt.Sprintf("[%s] missing field `%s`", name, key)
				}
			}
		}
	}
	return ""
}
