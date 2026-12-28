package main

// `lmice app`: generic external-application lifecycle and privacy-policy front
// door. The application adapter is trusted code installed separately from the
// manifest; the manifest is declarative metadata and never supplies a shell
// command or an unbounded process pipeline.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/qr"
	"linuxmice/lmicego/internal/toml"
)

const (
	appSchemaVersion         = "linuxmice.application.v1"
	appCatalogSchemaVersion  = "linuxmice.application-catalog.v1"
	appResponseSchemaVersion = "linuxmice.response.v1"
	appComponent             = "linuxmice.cli"
	appListSchema            = "linuxmice.application-list.v1"
	appInspectionSchema      = "linuxmice.application-inspection.v1"
	appStatusSchema          = "linuxmice.application-status.v1"
	appPlanSchema            = "linuxmice.application-plan.v1"
	appOperationSchema       = "linuxmice.application-operation.v1"
	appRequestSchema         = "linuxmice.application-request.v1"
	appAdapterResponseSchema = "linuxmice.application-adapter-response.v1"

	appSystemDir   = "/usr/share/linuxmice/applications.d"
	appUserDir     = ".config/linuxmice/applications.d"
	appOverrideDir = "/etc/linuxmice/applications.d"
)

var (
	appCorrelationCounter atomic.Uint64
	appStdinTerminal      = func() bool { return cli.Terminal(os.Stdin) }
	appStderrTerminal     = func() bool { return cli.Terminal(os.Stderr) }
	appStdoutTerminal     = func() bool { return cli.Terminal(os.Stdout) }
	appStdinReader        = func() io.Reader { return os.Stdin }
	appGOOS               = runtime.GOOS
)

var cmdApp = Command{
	Name:    "app",
	About:   "Inspect and manage declared external applications",
	Example: "lmice app list; lmice app status NAME",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Subcommands:\n  list          list declared external applications\n  inspect ID    inspect one application's source, policy, and ownership\n  status ID     show one application's current adapter health\n  plan ID       plan an application install or activation\n  apply ID      apply an approved application plan\n  update ID     update an application through its pinned overlay\n  open ID       open a short-lived private application handoff\n  remove ID     remove an application while retaining its data\nOptions: -y, -n, -o json\n",
	run:     runApp,
}

type appResponseEnvelope[T any] struct {
	SchemaVersion string          `json:"schema_version"`
	Component     string          `json:"component"`
	Operation     string          `json:"operation"`
	Outcome       string          `json:"outcome"`
	Data          *T              `json:"data"`
	Warnings      []string        `json:"warnings"`
	Error         *appErrorDetail `json:"error"`
	CorrelationID string          `json:"correlation_id"`
}

type appErrorDetail struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Details map[string]string `json:"details"`
}

func appCorrelationID(component string) string {
	ts := time.Now().UnixNano()
	seq := appCorrelationCounter.Add(1) - 1
	var safe strings.Builder
	for i := 0; i < len(component) && safe.Len() < 20; i++ {
		b := component[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			safe.WriteByte(b)
		}
	}
	return fmt.Sprintf("lm-%s-%x-%x", safe.String(), uint64(ts), seq)
}

func appEnvelopeSuccess[T any](op string, data T) appResponseEnvelope[T] {
	return appResponseEnvelope[T]{
		SchemaVersion: appResponseSchemaVersion,
		Component:     appComponent,
		Operation:     op,
		Outcome:       "success",
		Data:          &data,
		Warnings:      []string{},
		Error:         nil,
		CorrelationID: appCorrelationID(appComponent),
	}
}

func appEnvelopePartial[T any](op string, data T, warnings []string) appResponseEnvelope[T] {
	if warnings == nil {
		warnings = []string{}
	}
	return appResponseEnvelope[T]{
		SchemaVersion: appResponseSchemaVersion,
		Component:     appComponent,
		Operation:     op,
		Outcome:       "partial",
		Data:          &data,
		Warnings:      warnings,
		Error:         nil,
		CorrelationID: appCorrelationID(appComponent),
	}
}

func appEnvelopeFailure[T any](op string, errDetail appErrorDetail) appResponseEnvelope[T] {
	if errDetail.Details == nil {
		errDetail.Details = map[string]string{}
	}
	return appResponseEnvelope[T]{
		SchemaVersion: appResponseSchemaVersion,
		Component:     appComponent,
		Operation:     op,
		Outcome:       "error",
		Data:          nil,
		Warnings:      []string{},
		Error:         &errDetail,
		CorrelationID: appCorrelationID(appComponent),
	}
}

type appManifest struct {
	SchemaVersion string        `toml:"schema_version" json:"schema_version"`
	ID            string        `toml:"id" json:"id"`
	DisplayName   string        `toml:"display_name" json:"display_name"`
	Version       string        `toml:"version" json:"version"`
	Summary       string        `toml:"summary" json:"summary"`
	Publisher     string        `toml:"publisher" json:"publisher"`
	License       string        `toml:"license" json:"license"`
	Platforms     []string      `toml:"platforms" json:"platforms"`
	Documentation string        `toml:"documentation" json:"documentation"`
	Source        appSource     `toml:"source" json:"source"`
	Overlay       appOverlay    `toml:"overlay" json:"overlay"`
	Build         appBuild      `toml:"build" json:"build"`
	Adapter       appAdapter    `toml:"adapter" json:"adapter"`
	Runtime       appRuntime    `toml:"runtime" json:"runtime"`
	Data          appData       `toml:"data" json:"data"`
	Continuity    appContinuity `toml:"continuity" json:"continuity"`
	Network       appNetwork    `toml:"network" json:"network"`
	Health        appHealth     `toml:"health" json:"health"`
	Update        appUpdate     `toml:"update" json:"update"`
	Resources     appResources  `toml:"resources" json:"resources"`
}

type appSource struct {
	Kind     string `toml:"kind" json:"kind"`
	URL      string `toml:"url" json:"url"`
	Revision string `toml:"revision" json:"revision"`
}

type appOverlay struct {
	Version string     `toml:"version" json:"version"`
	Patches []appPatch `toml:"patches" json:"patches"`
}

type appPatch struct {
	ID     string `toml:"id" json:"id"`
	Path   string `toml:"path" json:"path"`
	Digest string `toml:"digest" json:"digest"`
}

type appBuild struct {
	Strategy             string `toml:"strategy" json:"strategy"`
	PackageManager       string `toml:"package_manager" json:"package_manager"`
	Lockfile             string `toml:"lockfile" json:"lockfile"`
	Builder              string `toml:"builder" json:"builder"`
	ArtifactOnlyOnTarget bool   `toml:"artifact_only_on_target" json:"artifact_only_on_target"`
}

type appAdapter struct {
	Executable string `toml:"executable" json:"executable"`
	Protocol   string `toml:"protocol" json:"protocol"`
}

type appRuntime struct {
	ServiceManager string `toml:"service_manager" json:"service_manager"`
	Service        string `toml:"service" json:"service"`
	Runtime        string `toml:"runtime" json:"runtime"`
	Entrypoint     string `toml:"entrypoint" json:"entrypoint"`
	StateRoot      string `toml:"state_root" json:"state_root"`
	Port           uint64 `toml:"port" json:"port"`
}

type appData struct {
	StateOwner           string `toml:"state_owner" json:"state_owner"`
	CredentialsOwner     string `toml:"credentials_owner" json:"credentials_owner"`
	BackupResponsibility string `toml:"backup_responsibility" json:"backup_responsibility"`
	LinuxmiceBoundary    string `toml:"linuxmice_boundary" json:"linuxmice_boundary"`
}

type appContinuity struct {
	Policy         string   `toml:"policy" json:"policy"`
	State          string   `toml:"state" json:"state"`
	Credentials    string   `toml:"credentials" json:"credentials"`
	ConfigPaths    []string `toml:"config_paths" json:"config_paths"`
	SupportsExport bool     `toml:"supports_export" json:"supports_export"`
}

type appNetwork struct {
	PrivateAccessOnly bool   `toml:"private_access_only" json:"private_access_only"`
	Analytics         string `toml:"analytics" json:"analytics"`
	CloudIdentity     string `toml:"cloud_identity" json:"cloud_identity"`
	RemoteAssets      string `toml:"remote_assets" json:"remote_assets"`
	ProviderEgress    string `toml:"provider_egress" json:"provider_egress"`
}

type appHealth struct {
	Kind                      string `toml:"kind" json:"kind"`
	TimeoutMS                 uint64 `toml:"timeout_ms" json:"timeout_ms"`
	VerifiesAuthenticatedPath bool   `toml:"verifies_authenticated_path" json:"verifies_authenticated_path"`
}

type appUpdate struct {
	Automatic                bool   `toml:"automatic" json:"automatic"`
	ActiveWork               string `toml:"active_work" json:"active_work"`
	PreservePreviousArtifact bool   `toml:"preserve_previous_artifact" json:"preserve_previous_artifact"`
}

type appResources struct {
	NodeHeapMiB   *uint64 `toml:"node_heap_mib" json:"node_heap_mib,omitempty"`
	MemoryHighMiB uint64  `toml:"memory_high_mib" json:"memory_high_mib"`
}

type appCatalogPaths struct {
	System    string
	User      string
	Overrides string
}

type appSourceLayer struct {
	Layer string `json:"layer"`
	Path  string `json:"path"`
}

type loadedApp struct {
	Manifest appManifest    `json:"manifest"`
	Source   appSourceLayer `json:"source"`
}

type appDiagnostic struct {
	Level         string  `json:"level"`
	Code          string  `json:"code"`
	Message       string  `json:"message"`
	Path          *string `json:"path"`
	ApplicationID *string `json:"application_id"`
}

type appCatalogReport struct {
	SchemaVersion string          `json:"schema_version"`
	Applications  []loadedApp     `json:"applications"`
	Diagnostics   []appDiagnostic `json:"diagnostics"`
}

type appSummary struct {
	ID                string   `json:"id"`
	DisplayName       string   `json:"display_name"`
	Version           string   `json:"version"`
	Summary           string   `json:"summary"`
	Publisher         string   `json:"publisher"`
	License           string   `json:"license"`
	Platforms         []string `json:"platforms"`
	SourceURL         string   `json:"source_url"`
	SourceRevision    string   `json:"source_revision"`
	OverlayVersion    string   `json:"overlay_version"`
	Service           string   `json:"service"`
	StateRoot         string   `json:"state_root"`
	PrivateAccessOnly bool     `json:"private_access_only"`
	ContinuityPolicy  string   `json:"continuity_policy"`
	SourceLayer       string   `json:"source_layer"`
}

type appListView struct {
	SchemaVersion string              `json:"schema_version"`
	Applications  []appSummary        `json:"applications"`
	Diagnostics   []appDiagnosticView `json:"diagnostics"`
}

type appDiagnosticView struct {
	Level         string  `json:"level"`
	Code          string  `json:"code"`
	Message       string  `json:"message"`
	SourceFile    *string `json:"source_file"`
	ApplicationID *string `json:"application_id"`
}

type appInspectionView struct {
	SchemaVersion string              `json:"schema_version"`
	Application   appManifest         `json:"application"`
	SourceLayer   string              `json:"source_layer"`
	SourceFile    *string             `json:"source_file"`
	Adapter       appAdapterReadiness `json:"adapter"`
}

type appStatusView struct {
	SchemaVersion string              `json:"schema_version"`
	Application   appSummary          `json:"application"`
	State         string              `json:"state"`
	Adapter       appAdapterReadiness `json:"adapter"`
	Message       string              `json:"message"`
	Warnings      []string            `json:"warnings"`
}

type appPlanView struct {
	SchemaVersion    string          `json:"schema_version"`
	Application      appSummary      `json:"application"`
	State            string          `json:"state"`
	PlanDigest       string          `json:"plan_digest"`
	Mutating         bool            `json:"mutating"`
	RequiresApproval bool            `json:"requires_approval"`
	ExecutionReady   bool            `json:"execution_ready"`
	Actions          []appPlanAction `json:"actions"`
	Blockers         []string        `json:"blockers"`
	Warnings         []string        `json:"warnings"`
	Limitations      []string        `json:"limitations"`
}

type appPlanAction struct {
	Operation string `json:"operation"`
	Detail    string `json:"detail"`
}

type appOperationView struct {
	SchemaVersion string     `json:"schema_version"`
	Application   appSummary `json:"application"`
	Operation     string     `json:"operation"`
	State         string     `json:"state"`
	Message       string     `json:"message"`
	Handoff       *string    `json:"handoff"`
	QR            []string   `json:"qr,omitempty"`
	Warnings      []string   `json:"warnings"`
}

type appAdapterReadiness struct {
	Executable string `json:"executable"`
	Present    bool   `json:"present"`
	Trusted    bool   `json:"trusted"`
	Detail     string `json:"detail"`
}

type appAdapterRequest struct {
	SchemaVersion string  `json:"schema_version"`
	ApplicationID string  `json:"application_id"`
	Operation     string  `json:"operation"`
	Manifest      string  `json:"manifest"`
	PlanDigest    *string `json:"plan_digest"`
	Approved      bool    `json:"approved"`
}

type appAdapterResponse struct {
	SchemaVersion string   `json:"schema_version"`
	ApplicationID string   `json:"application_id"`
	Operation     string   `json:"operation"`
	State         string   `json:"state"`
	Message       string   `json:"message"`
	Handoff       *string  `json:"handoff"`
	Warnings      []string `json:"warnings"`
}

func defaultAppContinuity() appContinuity {
	return appContinuity{
		Policy:         "unsupported",
		State:          "application-owned",
		Credentials:    "relogin",
		ConfigPaths:    []string{},
		SupportsExport: false,
	}
}

func parseAppManifest(source string) (appManifest, error) {
	raw, err := toml.Parse(source)
	if err != nil {
		return appManifest{}, fmt.Errorf("invalid application TOML: %w", err)
	}
	manifest := appManifest{
		Platforms:  []string{},
		Continuity: defaultAppContinuity(),
	}
	unknown, err := toml.Decode(raw, &manifest)
	if err != nil {
		return appManifest{}, fmt.Errorf("invalid application TOML: %w", err)
	}
	if len(unknown) > 0 {
		return appManifest{}, fmt.Errorf("invalid application TOML: unknown field %q", unknown[0])
	}
	if err := checkAppManifestPresence(raw); err != nil {
		return appManifest{}, fmt.Errorf("invalid application TOML: %w", err)
	}
	if manifest.Platforms == nil {
		manifest.Platforms = []string{}
	}
	if manifest.Overlay.Patches == nil {
		manifest.Overlay.Patches = []appPatch{}
	}
	if manifest.Continuity.ConfigPaths == nil {
		manifest.Continuity.ConfigPaths = []string{}
	}
	if err := manifest.validate(); err != nil {
		return appManifest{}, err
	}
	return manifest, nil
}

func checkAppManifestPresence(raw map[string]any) error {
	requireKeys := func(table map[string]any, prefix string, keys ...string) error {
		for _, k := range keys {
			if _, ok := table[k]; !ok {
				return fmt.Errorf("missing field %q", prefix+k)
			}
		}
		return nil
	}
	if err := requireKeys(raw, "", "schema_version", "id", "display_name", "version", "summary", "publisher", "license", "platforms", "documentation", "source", "overlay", "build", "adapter", "runtime", "data", "network", "health", "update", "resources"); err != nil {
		return err
	}
	sub := func(name string) map[string]any {
		t, _ := raw[name].(map[string]any)
		return t
	}
	if err := requireKeys(sub("source"), "source.", "kind", "url", "revision"); err != nil {
		return err
	}
	if err := requireKeys(sub("overlay"), "overlay.", "version", "patches"); err != nil {
		return err
	}
	if patches, ok := sub("overlay")["patches"].([]any); ok {
		for i, item := range patches {
			pt, _ := item.(map[string]any)
			if err := requireKeys(pt, fmt.Sprintf("overlay.patches.%d.", i), "id", "path", "digest"); err != nil {
				return err
			}
		}
	}
	if err := requireKeys(sub("build"), "build.", "strategy", "package_manager", "lockfile", "builder", "artifact_only_on_target"); err != nil {
		return err
	}
	if err := requireKeys(sub("adapter"), "adapter.", "executable", "protocol"); err != nil {
		return err
	}
	if err := requireKeys(sub("runtime"), "runtime.", "service_manager", "service", "runtime", "entrypoint", "state_root", "port"); err != nil {
		return err
	}
	if err := requireKeys(sub("data"), "data.", "state_owner", "credentials_owner", "backup_responsibility", "linuxmice_boundary"); err != nil {
		return err
	}
	if cont := sub("continuity"); cont != nil {
		if err := requireKeys(cont, "continuity.", "policy", "state", "credentials", "config_paths", "supports_export"); err != nil {
			return err
		}
	}
	if err := requireKeys(sub("network"), "network.", "private_access_only", "analytics", "cloud_identity", "remote_assets", "provider_egress"); err != nil {
		return err
	}
	if err := requireKeys(sub("health"), "health.", "kind", "timeout_ms", "verifies_authenticated_path"); err != nil {
		return err
	}
	if err := requireKeys(sub("update"), "update.", "automatic", "active_work", "preserve_previous_artifact"); err != nil {
		return err
	}
	if err := requireKeys(sub("resources"), "resources.", "memory_high_mib"); err != nil {
		return err
	}
	return nil
}

func (m *appManifest) validate() error {
	if m.SchemaVersion != appSchemaVersion {
		return fmt.Errorf("unsupported schema_version %q; expected %s", m.SchemaVersion, appSchemaVersion)
	}
	if err := appValidateIdentifier("id", m.ID); err != nil {
		return err
	}
	if err := appValidateText("display_name", m.DisplayName, 120); err != nil {
		return err
	}
	if err := appValidateText("version", m.Version, 64); err != nil {
		return err
	}
	if err := appValidateText("summary", m.Summary, 280); err != nil {
		return err
	}
	if err := appValidateText("publisher", m.Publisher, 120); err != nil {
		return err
	}
	if err := appValidateText("license", m.License, 80); err != nil {
		return err
	}
	if err := appValidatePublicURL("documentation", m.Documentation); err != nil {
		return err
	}
	if err := appValidateIdentifiers("platforms", m.Platforms); err != nil {
		return err
	}
	if err := m.Source.validate(); err != nil {
		return err
	}
	if err := m.Overlay.validate(); err != nil {
		return err
	}
	if err := m.Build.validate(); err != nil {
		return err
	}
	if err := m.Adapter.validate(); err != nil {
		return err
	}
	if err := m.Runtime.validate(); err != nil {
		return err
	}
	if err := m.Data.validate(); err != nil {
		return err
	}
	if err := m.Continuity.validate(); err != nil {
		return err
	}
	if err := m.Network.validate(); err != nil {
		return err
	}
	if err := m.Health.validate(); err != nil {
		return err
	}
	if err := m.Update.validate(); err != nil {
		return err
	}
	if err := m.Resources.validate(); err != nil {
		return err
	}
	return nil
}

func (s *appSource) validate() error {
	if s.Kind != "git" {
		return errors.New("only Git application sources are supported")
	}
	if err := appValidatePublicURL("source.url", s.URL); err != nil {
		return err
	}
	if len(s.Revision) < 40 || len(s.Revision) > 64 || !isASCIIHex(s.Revision) {
		return errors.New("source.revision must be a 40-64 character hexadecimal Git revision")
	}
	return nil
}

func (o *appOverlay) validate() error {
	if err := appValidateText("overlay.version", o.Version, 64); err != nil {
		return err
	}
	if len(o.Patches) == 0 {
		return errors.New("overlay.patches must contain at least one patch")
	}
	seen := map[string]bool{}
	for _, patch := range o.Patches {
		if err := appValidateIdentifier("overlay.patch.id", patch.ID); err != nil {
			return err
		}
		if seen[patch.ID] {
			return fmt.Errorf("duplicate overlay patch id %q", patch.ID)
		}
		seen[patch.ID] = true
		if appValidateRelativeFile("overlay.patch.path", patch.Path, ".patch") != nil {
			if err := appValidateRelativeFile("overlay.patch.path", patch.Path, ".sh"); err != nil {
				return err
			}
		}
		if err := appValidateDigest("overlay.patch.digest", patch.Digest); err != nil {
			return err
		}
	}
	return nil
}

func (b *appBuild) validate() error {
	if b.Strategy != "pinned-overlay" {
		return errors.New("only pinned-overlay builds are supported")
	}
	if err := appValidateIdentifier("build.package_manager", b.PackageManager); err != nil {
		return err
	}
	if err := appValidateRelativeFile("build.lockfile", b.Lockfile, ""); err != nil {
		return err
	}
	return appValidateIdentifier("build.builder", b.Builder)
}

func (a *appAdapter) validate() error {
	if a.Protocol != "stdio-json" {
		return errors.New("only stdio-json application adapters are supported")
	}
	return appValidateAbsoluteExecutable("adapter.executable", a.Executable)
}

func (r *appRuntime) validate() error {
	if r.ServiceManager != "systemd-user" {
		return errors.New("only systemd-user application services are supported")
	}
	if err := appValidateUnitName("runtime.service", r.Service); err != nil {
		return err
	}
	if err := appValidateIdentifier("runtime.runtime", r.Runtime); err != nil {
		return err
	}
	if err := appValidateRelativeFile("runtime.entrypoint", r.Entrypoint, ""); err != nil {
		return err
	}
	if err := appValidateStateRoot(r.StateRoot); err != nil {
		return err
	}
	if r.Port == 0 || r.Port > 65535 {
		return errors.New("runtime.port must be a non-zero TCP port")
	}
	return nil
}

func (d *appData) validate() error {
	for _, pair := range [][2]string{
		{"data.state_owner", d.StateOwner},
		{"data.credentials_owner", d.CredentialsOwner},
		{"data.backup_responsibility", d.BackupResponsibility},
		{"data.linuxmice_boundary", d.LinuxmiceBoundary},
	} {
		if err := appValidateText(pair[0], pair[1], 240); err != nil {
			return err
		}
	}
	return nil
}

func (c *appContinuity) validate() error {
	switch c.Policy {
	case "unsupported", "rebuild-relogin", "optional-export":
	default:
		return errors.New("continuity.policy must be unsupported, rebuild-relogin, or optional-export")
	}
	switch c.State {
	case "application-owned", "linuxmice-owned":
	default:
		return errors.New("continuity.state must be application-owned or linuxmice-owned")
	}
	switch c.Credentials {
	case "relogin", "secret-reference":
	default:
		return errors.New("continuity.credentials must be relogin or secret-reference")
	}
	for _, p := range c.ConfigPaths {
		if !strings.HasPrefix(p, "~/") || hasDotDotSegment(p) || strings.ContainsAny(p, "\\\r\n\x00") {
			return errors.New("continuity.config_paths must contain safe user-relative paths")
		}
	}
	if c.SupportsExport && c.Policy != "optional-export" {
		return errors.New("continuity.supports_export requires optional-export policy")
	}
	return nil
}

func (n *appNetwork) validate() error {
	if !n.PrivateAccessOnly {
		return errors.New("application network policy must require private access")
	}
	for _, pair := range [][2]string{
		{"network.analytics", n.Analytics},
		{"network.cloud_identity", n.CloudIdentity},
		{"network.remote_assets", n.RemoteAssets},
		{"network.provider_egress", n.ProviderEgress},
	} {
		switch pair[1] {
		case "disabled", "required", "allowed", "optional":
		default:
			return fmt.Errorf("%s has invalid disposition %q", pair[0], pair[1])
		}
	}
	return nil
}

func (h *appHealth) validate() error {
	if h.Kind != "adapter" {
		return fmt.Errorf("unsupported health.kind %q", h.Kind)
	}
	if h.TimeoutMS < 50 || h.TimeoutMS > 10_000 {
		return errors.New("health.timeout_ms must be between 50 and 10000")
	}
	if !h.VerifiesAuthenticatedPath {
		return errors.New("application health must verify the authenticated client path")
	}
	return nil
}

func (u *appUpdate) validate() error {
	switch u.ActiveWork {
	case "confirm", "refuse":
	default:
		return fmt.Errorf("unsupported update.active_work %q", u.ActiveWork)
	}
	if u.Automatic && !u.PreservePreviousArtifact {
		return errors.New("automatic application updates require preserve_previous_artifact")
	}
	return nil
}

func (r *appResources) validate() error {
	var heap uint64
	if r.NodeHeapMiB != nil {
		heap = *r.NodeHeapMiB
		if heap < 256 || heap > 16_384 {
			return errors.New("resources.node_heap_mib must be between 256 and 16384")
		}
	}
	if r.MemoryHighMiB < heap || r.MemoryHighMiB < 512 || r.MemoryHighMiB > 32_768 {
		return errors.New("resources.memory_high_mib must be at least node_heap_mib and between 512 and 32768")
	}
	return nil
}

func appValidateIdentifier(field, value string) error {
	if len(value) < 3 || len(value) > 128 {
		return fmt.Errorf("%s must be 3-128 lowercase ASCII letters, digits, dots, dashes, or underscores", field)
	}
	first := value[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return fmt.Errorf("%s must be 3-128 lowercase ASCII letters, digits, dots, dashes, or underscores", field)
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_') {
			return fmt.Errorf("%s must be 3-128 lowercase ASCII letters, digits, dots, dashes, or underscores", field)
		}
	}
	return nil
}

func appValidateIdentifiers(field string, values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("%s must contain at least one value", field)
	}
	seen := map[string]bool{}
	for _, v := range values {
		if err := appValidateIdentifier(field, v); err != nil {
			return err
		}
		if seen[v] {
			return fmt.Errorf("%s contains duplicate value %q", field, v)
		}
		seen[v] = true
	}
	return nil
}

func appValidateText(field, value string, maximum int) error {
	if strings.TrimSpace(value) == "" || len(value) > maximum || strings.ContainsAny(value, "\r\n\x00") || appContainsSecretMarker(value) {
		return fmt.Errorf("%s must be non-secret, single-line text of at most %d bytes", field, maximum)
	}
	return nil
}

func appValidateRelativeFile(field, value, requiredSuffix string) error {
	bad := value == "" || filepath.IsAbs(value) || strings.HasPrefix(value, "/") || strings.ContainsRune(value, '\\') || hasDotDotSegment(value) || (requiredSuffix != "" && !strings.HasSuffix(value, requiredSuffix))
	if bad {
		suffix := ""
		if requiredSuffix != "" {
			suffix = " ending in " + requiredSuffix
		}
		return fmt.Errorf("%s must be a safe relative file path%s", field, suffix)
	}
	return nil
}

func appValidateAbsoluteExecutable(field, value string) error {
	if !(strings.HasPrefix(value, "/") || filepath.IsAbs(value)) || strings.ContainsAny(value, "\r\n\x00") || hasDotDotSegment(value) {
		return fmt.Errorf("%s must be an absolute executable path without '..'", field)
	}
	return nil
}

func appValidateStateRoot(value string) error {
	if !strings.HasPrefix(value, "~/") || strings.ContainsAny(value, "\r\n\x00") || hasDotDotSegment(value) {
		return errors.New("runtime.state_root must be a user-relative ~/ path without '..'")
	}
	return nil
}

func appValidateDigest(field, value string) error {
	hexPart, ok := strings.CutPrefix(value, "sha256:")
	if !ok || len(hexPart) != 64 {
		return fmt.Errorf("%s must use sha256:<64 lowercase hexadecimal characters>", field)
	}
	for i := 0; i < len(hexPart); i++ {
		b := hexPart[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return fmt.Errorf("%s must use sha256:<64 lowercase hexadecimal characters>", field)
		}
	}
	return nil
}

func appValidatePublicURL(field, value string) error {
	if len(value) <= len("https://") || !strings.HasPrefix(value, "https://") || strings.ContainsAny(value, "\r\n\x00?#@") || appContainsSecretMarker(value) {
		return fmt.Errorf("%s must be a non-secret HTTPS URL without credentials, query, or fragment", field)
	}
	return nil
}

func appValidateUnitName(field, value string) error {
	if !strings.HasSuffix(value, ".service") || strings.ContainsRune(value, '/') {
		return fmt.Errorf("%s must be a simple .service unit name", field)
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '@' || b == '_' || b == '.' || b == '-') {
			return fmt.Errorf("%s must be a simple .service unit name", field)
		}
	}
	return nil
}

func appContainsSecretMarker(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{"password=", "token=", "secret=", "api_key=", "apikey="} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isASCIIHex(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func hasDotDotSegment(value string) bool {
	for _, part := range strings.Split(value, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func defaultAppCatalogPaths() appCatalogPaths {
	system := os.Getenv("LINUXMICE_APPLICATION_SYSTEM_DIR")
	if system == "" {
		system = appSystemDir
	}
	user := os.Getenv("LINUXMICE_APPLICATION_USER_DIR")
	if user == "" {
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			user = filepath.Join(xdg, "linuxmice", "applications.d")
		} else if home := os.Getenv("HOME"); home != "" {
			user = filepath.Join(home, appUserDir)
		} else {
			user = appUserDir
		}
	}
	overrides := os.Getenv("LINUXMICE_APPLICATION_OVERRIDE_DIR")
	if overrides == "" {
		overrides = appOverrideDir
	}
	return appCatalogPaths{System: system, User: user, Overrides: overrides}
}

func loadAppCatalog(paths appCatalogPaths) appCatalogReport {
	diagnostics := []appDiagnostic{}
	apps := loadAppLayer(paths.System, "system", &diagnostics)
	users := loadAppLayer(paths.User, "user", &diagnostics)
	userKeys := appSortedKeys(users)
	for _, id := range userKeys {
		app := users[id]
		if _, existed := apps[id]; existed {
			p := app.Source.Path
			appID := id
			diagnostics = append(diagnostics, appDiagnostic{
				Level:         "warning",
				Code:          "application.user.applied",
				Message:       "user application manifest overrides the system manifest",
				Path:          &p,
				ApplicationID: &appID,
			})
		}
		apps[id] = app
	}
	overrides := loadAppLayer(paths.Overrides, "operator-override", &diagnostics)
	overrideKeys := appSortedKeys(overrides)
	for _, id := range overrideKeys {
		app := overrides[id]
		if _, existed := apps[id]; existed {
			p := app.Source.Path
			appID := id
			diagnostics = append(diagnostics, appDiagnostic{
				Level:         "warning",
				Code:          "application.override.applied",
				Message:       "operator application manifest overrides a lower-precedence manifest",
				Path:          &p,
				ApplicationID: &appID,
			})
		}
		apps[id] = app
	}

	keys := appSortedKeys(apps)
	list := make([]loadedApp, 0, len(keys))
	for _, id := range keys {
		list = append(list, apps[id])
	}
	return appCatalogReport{
		SchemaVersion: appCatalogSchemaVersion,
		Applications:  list,
		Diagnostics:   diagnostics,
	}
}

func appSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func loadAppLayer(dir, layer string, diagnostics *[]appDiagnostic) map[string]loadedApp {
	apps := map[string]loadedApp{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return apps
		}
		p := dir
		*diagnostics = append(*diagnostics, appDiagnostic{
			Level:   "error",
			Code:    "application.directory.unreadable",
			Message: fmt.Sprintf("cannot read application directory: %v", err),
			Path:    &p,
		})
		return apps
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".toml" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			p := path
			*diagnostics = append(*diagnostics, appDiagnostic{
				Level:   "error",
				Code:    "application.manifest.unreadable",
				Message: fmt.Sprintf("cannot read application manifest: %v", err),
				Path:    &p,
			})
			continue
		}
		manifest, err := parseAppManifest(string(raw))
		if err != nil {
			p := path
			*diagnostics = append(*diagnostics, appDiagnostic{
				Level:   "error",
				Code:    "application.manifest.invalid",
				Message: err.Error(),
				Path:    &p,
			})
			continue
		}
		id := manifest.ID
		if _, dup := apps[id]; dup {
			p := path
			appID := id
			*diagnostics = append(*diagnostics, appDiagnostic{
				Level:         "error",
				Code:          "application.duplicate",
				Message:       fmt.Sprintf("duplicate application id %q", id),
				Path:          &p,
				ApplicationID: &appID,
			})
			continue
		}
		apps[id] = loadedApp{
			Manifest: manifest,
			Source:   appSourceLayer{Layer: layer, Path: path},
		}
	}
	return apps
}

func (r *appCatalogReport) find(id string) (*loadedApp, bool) {
	for i := range r.Applications {
		if r.Applications[i].Manifest.ID == id {
			return &r.Applications[i], true
		}
	}
	if id == "" || strings.ContainsRune(id, '.') {
		return nil, false
	}
	var match *loadedApp
	for i := range r.Applications {
		full := r.Applications[i].Manifest.ID
		if dot := strings.LastIndexByte(full, '.'); dot >= 0 && full[dot+1:] == id {
			if match != nil {
				return nil, false
			}
			match = &r.Applications[i]
		}
	}
	if match != nil {
		return match, true
	}
	return nil, false
}

func (r *appCatalogReport) warningMessages() []string {
	msgs := make([]string, 0, len(r.Diagnostics))
	for _, d := range r.Diagnostics {
		msgs = append(msgs, fmt.Sprintf("%s: %s", d.Code, d.Message))
	}
	return msgs
}

func summarizeApp(app *loadedApp) appSummary {
	m := app.Manifest
	platforms := make([]string, len(m.Platforms))
	copy(platforms, m.Platforms)
	return appSummary{
		ID:                m.ID,
		DisplayName:       m.DisplayName,
		Version:           m.Version,
		Summary:           m.Summary,
		Publisher:         m.Publisher,
		License:           m.License,
		Platforms:         platforms,
		SourceURL:         m.Source.URL,
		SourceRevision:    m.Source.Revision,
		OverlayVersion:    m.Overlay.Version,
		Service:           m.Runtime.Service,
		StateRoot:         m.Runtime.StateRoot,
		PrivateAccessOnly: m.Network.PrivateAccessOnly,
		ContinuityPolicy:  m.Continuity.Policy,
		SourceLayer:       app.Source.Layer,
	}
}

func appFileName(path string) *string {
	base := filepath.Base(path)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil
	}
	return &base
}

func findApp(id string) (*loadedApp, bool) {
	report := loadAppCatalog(defaultAppCatalogPaths())
	return report.find(id)
}

func appNotFound[T any](op, id string) appResponseEnvelope[T] {
	return appEnvelopeFailure[T](op, appErrorDetail{
		Code:    "application.not-found",
		Message: "application is not present in the local catalog",
		Details: map[string]string{"id": id},
	})
}

func appList() appResponseEnvelope[appListView] {
	report := loadAppCatalog(defaultAppCatalogPaths())
	warnings := report.warningMessages()
	apps := make([]appSummary, 0, len(report.Applications))
	for i := range report.Applications {
		apps = append(apps, summarizeApp(&report.Applications[i]))
	}
	diags := make([]appDiagnosticView, 0, len(report.Diagnostics))
	for _, d := range report.Diagnostics {
		var sf *string
		if d.Path != nil {
			sf = appFileName(*d.Path)
		}
		diags = append(diags, appDiagnosticView{
			Level:         d.Level,
			Code:          d.Code,
			Message:       d.Message,
			SourceFile:    sf,
			ApplicationID: d.ApplicationID,
		})
	}
	data := appListView{
		SchemaVersion: appListSchema,
		Applications:  apps,
		Diagnostics:   diags,
	}
	if len(warnings) == 0 {
		return appEnvelopeSuccess("application.list", data)
	}
	return appEnvelopePartial("application.list", data, warnings)
}

func appInspect(id string) appResponseEnvelope[appInspectionView] {
	app, ok := findApp(id)
	if !ok {
		return appNotFound[appInspectionView]("application.inspect", id)
	}
	data := appInspectionView{
		SchemaVersion: appInspectionSchema,
		Application:   app.Manifest,
		SourceLayer:   app.Source.Layer,
		SourceFile:    appFileName(app.Source.Path),
		Adapter:       appAdapterCheck(&app.Manifest),
	}
	return appEnvelopeSuccess("application.inspect", data)
}

func appStatus(id string) appResponseEnvelope[appStatusView] {
	app, ok := findApp(id)
	if !ok {
		return appNotFound[appStatusView]("application.status", id)
	}
	summary := summarizeApp(app)
	readiness := appAdapterCheck(&app.Manifest)
	if !readiness.Trusted {
		data := appStatusView{
			SchemaVersion: appStatusSchema,
			Application:   summary,
			State:         "unavailable",
			Adapter:       readiness,
			Message:       "trusted application adapter is not installed",
			Warnings:      []string{"status is metadata-only until the trusted adapter is installed"},
		}
		return appEnvelopePartial("application.status", data, []string{"application health could not be executed"})
	}
	resp, err := appRunAdapter(app, "status", nil, false)
	if err != nil {
		return appEnvelopeFailure[appStatusView]("application.status", appErrorDetail{
			Code:    "application.health-failed",
			Message: "trusted application adapter health check failed",
			Details: map[string]string{"reason": appSafeError(err)},
		})
	}
	warnings := resp.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	if !appStateIsExpected(resp.State) {
		warnings = append(warnings, "application health is not ready")
	}
	data := appStatusView{
		SchemaVersion: appStatusSchema,
		Application:   summary,
		State:         resp.State,
		Adapter:       readiness,
		Message:       resp.Message,
		Warnings:      warnings,
	}
	if len(data.Warnings) == 0 {
		return appEnvelopeSuccess("application.status", data)
	}
	return appEnvelopePartial("application.status", data, []string{"application adapter returned warnings"})
}

func appStatusRequiresFailure(resp appResponseEnvelope[appStatusView]) bool {
	if resp.Error != nil {
		return true
	}
	return resp.Data != nil && !appStateIsExpected(resp.Data.State)
}

func appPlan(id string) appResponseEnvelope[appPlanView] {
	return appPlanFor(id, "")
}

func appPlanFor(id, op string) appResponseEnvelope[appPlanView] {
	app, ok := findApp(id)
	if !ok {
		return appNotFound[appPlanView]("application.plan", id)
	}
	return appEnvelopeSuccess("application.plan", makeAppPlan(app, op))
}

func appOperation(id, op string, approved, dryRun bool) appResponseEnvelope[appOperationView] {
	switch op {
	case "apply", "update", "open", "remove":
	default:
		return appEnvelopeFailure[appOperationView]("application.operation", appErrorDetail{
			Code:    "application.operation-invalid",
			Message: "application operation is not a supported mutating operation",
			Details: map[string]string{"operation": op},
		})
	}
	app, ok := findApp(id)
	if !ok {
		return appNotFound[appOperationView]("application.operation", id)
	}
	if dryRun {
		return appEnvelopeFailure[appOperationView]("application.operation", appErrorDetail{
			Code:    "application.preview-required",
			Message: "use lmice app plan for a read-only application preview",
			Details: map[string]string{},
		})
	}
	automaticUpdate := op == "update" && app.Manifest.Update.Automatic
	if !approved && !automaticUpdate {
		return appEnvelopeFailure[appOperationView]("application.operation", appErrorDetail{
			Code:    "application.approval-required",
			Message: "application changes require explicit confirmation",
			Details: map[string]string{"operation": op},
		})
	}
	digest := appOperationPlanDigest(app, op)
	resp, err := appRunAdapter(app, op, &digest, approved)
	if err != nil {
		return appEnvelopeFailure[appOperationView]("application.operation", appErrorDetail{
			Code:    "application.adapter-failed",
			Message: "trusted application adapter operation failed",
			Details: map[string]string{"reason": appSafeError(err)},
		})
	}
	warnings := resp.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	if appOperationStateRequiresFailure(resp.State) {
		warnings = append(warnings, "application adapter reported an unsuccessful operation")
	}
	var qrRows []string
	if resp.Handoff != nil {
		qrRows = appQRRows(*resp.Handoff)
	}
	data := appOperationView{
		SchemaVersion: appOperationSchema,
		Application:   summarizeApp(app),
		Operation:     resp.Operation,
		State:         resp.State,
		Message:       resp.Message,
		Handoff:       resp.Handoff,
		QR:            qrRows,
		Warnings:      warnings,
	}
	if len(data.Warnings) == 0 {
		return appEnvelopeSuccess("application.operation", data)
	}
	return appEnvelopePartial("application.operation", data, []string{"application adapter returned warnings"})
}

func appOperationRequiresFailure(resp appResponseEnvelope[appOperationView]) bool {
	return resp.Error != nil || (resp.Data != nil && appOperationStateRequiresFailure(resp.Data.State))
}

func appStateIsExpected(state string) bool {
	switch state {
	case "ready", "healthy", "running", "prepared":
		return true
	}
	return false
}

func appOperationStateRequiresFailure(state string) bool {
	switch state {
	case "failed", "blocked", "error", "unhealthy", "degraded", "stopped":
		return true
	}
	return false
}

func appQRRows(link string) []string {
	if !strings.HasPrefix(link, "https://") {
		return nil
	}
	return qr.Rows(link, qr.Medium)
}

func makeAppPlan(app *loadedApp, op string) appPlanView {
	summary := summarizeApp(app)
	readiness := appAdapterCheck(&app.Manifest)
	blockers := []string{}
	warnings := []string{}
	automaticUpdate := op == "update" && app.Manifest.Update.Automatic
	if appGOOS != "linux" {
		blockers = append(blockers, "this adapter currently supports Linux targets only")
	}
	if !readiness.Trusted {
		blockers = append(blockers, "trusted application adapter is not installed")
	}
	if !app.Manifest.Build.ArtifactOnlyOnTarget {
		warnings = append(warnings, "target builds are permitted by this profile")
	}
	if app.Manifest.Update.ActiveWork == "confirm" {
		warnings = append(warnings, "updates may restart the service and interrupt active terminal commands")
	}
	var continuityDetail string
	switch app.Manifest.Continuity.Policy {
	case "rebuild-relogin":
		continuityDetail = "rebuild application configuration and request provider re-authentication"
	case "optional-export":
		continuityDetail = "use the application-owned export/restore contract when explicitly selected"
	default:
		continuityDetail = "report application state as unsupported; do not copy private runtime data"
	}
	actions := []appPlanAction{
		{
			Operation: "verify-source",
			Detail:    fmt.Sprintf("verify %s at Git revision %s", app.Manifest.Source.URL, app.Manifest.Source.Revision),
		},
		{
			Operation: "apply-overlay",
			Detail:    fmt.Sprintf("apply %d ordered privacy patch(es) at overlay %s", len(app.Manifest.Overlay.Patches), app.Manifest.Overlay.Version),
		},
		{
			Operation: "continuity",
			Detail:    continuityDetail,
		},
		{
			Operation: "activate",
			Detail:    fmt.Sprintf("activate the verified artifact through %s", app.Manifest.Runtime.Service),
		},
		{
			Operation: "verify-health",
			Detail:    "verify service health and an authenticated private client path",
		},
	}
	basis := map[string]any{
		"application": summary,
		"source":      app.Manifest.Source,
		"overlay":     app.Manifest.Overlay,
		"build":       app.Manifest.Build,
		"runtime":     app.Manifest.Runtime,
		"network":     app.Manifest.Network,
		"health":      app.Manifest.Health,
		"data":        app.Manifest.Data,
		"update":      app.Manifest.Update,
		"resources":   app.Manifest.Resources,
		"actions":     actions,
	}
	state := "planned"
	if len(blockers) > 0 {
		state = "blocked"
	}
	updateLimitation := "updates require explicit confirmation"
	if app.Manifest.Update.Automatic {
		updateLimitation = "updates run automatically when the adapter's privacy and health gates pass"
	}
	return appPlanView{
		SchemaVersion:    appPlanSchema,
		Application:      summary,
		State:            state,
		PlanDigest:       appSHA256JSON(basis),
		Mutating:         false,
		RequiresApproval: !automaticUpdate,
		ExecutionReady:   len(blockers) == 0,
		Actions:          actions,
		Blockers:         blockers,
		Warnings:         warnings,
		Limitations: []string{
			fmt.Sprintf("continuity policy is %s; lmice never copies credentials implicitly", app.Manifest.Continuity.Policy),
			"provider network traffic remains required for model operation",
			updateLimitation,
		},
	}
}

func appOperationPlanDigest(app *loadedApp, op string) string {
	base := makeAppPlan(app, op).PlanDigest
	return appSHA256JSON(map[string]any{
		"operation":   op,
		"plan_digest": base,
	})
}

func appSHA256JSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func appAdapterCheck(manifest *appManifest) appAdapterReadiness {
	exe := manifest.Adapter.Executable
	info, err := os.Lstat(exe)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return appAdapterReadiness{
				Executable: exe,
				Present:    false,
				Trusted:    false,
				Detail:     "adapter executable is not installed",
			}
		}
		return appAdapterReadiness{
			Executable: exe,
			Present:    false,
			Trusted:    false,
			Detail:     fmt.Sprintf("adapter executable could not be inspected: %v", err),
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return appAdapterReadiness{
			Executable: exe,
			Present:    true,
			Trusted:    false,
			Detail:     "adapter executable must not be a symbolic link",
		}
	}
	if !info.Mode().IsRegular() {
		return appAdapterReadiness{
			Executable: exe,
			Present:    true,
			Trusted:    false,
			Detail:     "adapter executable is not a regular file",
		}
	}
	if err := trustedAdapterFile(exe); err != nil {
		return appAdapterReadiness{
			Executable: exe,
			Present:    true,
			Trusted:    false,
			Detail:     fmt.Sprintf("adapter trust was not proven: %s", err.Error()),
		}
	}
	return appAdapterReadiness{
		Executable: exe,
		Present:    true,
		Trusted:    true,
		Detail:     "adapter file passed ownership and write-permission checks",
	}
}

func appAdapterTimeout(manifest *appManifest, op string) time.Duration {
	ms := manifest.Health.TimeoutMS
	if ms < 5_000 {
		ms = 5_000
	}
	health := time.Duration(ms) * time.Millisecond
	switch op {
	case "status":
		return health
	case "open":
		return 15 * time.Second
	case "remove":
		return 30 * time.Second
	case "apply":
		return 120 * time.Second
	case "update":
		return 300 * time.Second
	default:
		return health
	}
}

func appRunAdapter(app *loadedApp, op string, planDigest *string, approved bool) (appAdapterResponse, error) {
	readiness := appAdapterCheck(&app.Manifest)
	if !readiness.Trusted {
		return appAdapterResponse{}, errors.New(readiness.Detail)
	}
	req := appAdapterRequest{
		SchemaVersion: appRequestSchema,
		ApplicationID: app.Manifest.ID,
		Operation:     op,
		Manifest:      app.Source.Path,
		PlanDigest:    planDigest,
		Approved:      approved,
	}
	var reqBuf bytes.Buffer
	enc := json.NewEncoder(&reqBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return appAdapterResponse{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), appAdapterTimeout(&app.Manifest, op))
	defer cancel()
	cmd := exec.CommandContext(ctx, app.Manifest.Adapter.Executable)
	cmd.Stdin = bytes.NewReader(reqBuf.Bytes())
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = 256*1024, 64*1024
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return appAdapterResponse{}, errors.New("application adapter exceeded its timeout")
	}
	if err != nil {
		return appAdapterResponse{}, errors.New("application adapter exited unsuccessfully")
	}
	if stdout.cut || stderr.cut {
		return appAdapterResponse{}, errors.New("application adapter output exceeded its limit")
	}
	var resp appAdapterResponse
	dec := json.NewDecoder(strings.NewReader(stdout.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return appAdapterResponse{}, fmt.Errorf("decode trusted application adapter response: %w", err)
	}
	if resp.SchemaVersion != appAdapterResponseSchema {
		return appAdapterResponse{}, errors.New("application adapter returned an unsupported schema")
	}
	if resp.ApplicationID != app.Manifest.ID {
		return appAdapterResponse{}, errors.New("application adapter returned the wrong application id")
	}
	if resp.Operation != op {
		return appAdapterResponse{}, errors.New("application adapter returned the wrong operation")
	}
	if !appValidProtocolText(resp.Message, 2_000) {
		return appAdapterResponse{}, errors.New("application adapter returned an invalid message")
	}
	if !appValidState(resp.State) {
		return appAdapterResponse{}, errors.New("application adapter returned an invalid state")
	}
	if resp.Handoff != nil && !appValidProtocolText(*resp.Handoff, 2_000) {
		return appAdapterResponse{}, errors.New("application adapter returned an invalid handoff")
	}
	for _, w := range resp.Warnings {
		if !appValidProtocolText(w, 500) {
			return appAdapterResponse{}, errors.New("application adapter returned an invalid warning")
		}
	}
	return resp, nil
}

func appValidState(state string) bool {
	if strings.TrimSpace(state) == "" || len(state) > 64 {
		return false
	}
	for i := 0; i < len(state); i++ {
		b := state[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func appValidProtocolText(value string, maximum int) bool {
	return strings.TrimSpace(value) != "" && len(value) <= maximum && !strings.ContainsAny(value, "\r\n\x00")
}

func appSafeError(err error) string {
	r := []rune(err.Error())
	if len(r) > 512 {
		return string(r[:512])
	}
	return string(r)
}

func textAppError(e *appErrorDetail) string {
	if e == nil {
		return "lmice application operation failed without an error detail."
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func textAppList(resp appResponseEnvelope[appListView]) string {
	if resp.Data == nil {
		return textAppError(resp.Error)
	}
	if len(resp.Data.Applications) == 0 {
		return "No lmice applications are declared."
	}
	blocks := make([]string, 0, len(resp.Data.Applications))
	for _, app := range resp.Data.Applications {
		priv := "not required"
		if app.PrivateAccessOnly {
			priv = "required"
		}
		blocks = append(blocks, fmt.Sprintf(
			"%s (%s)\n  version: %s\n  source: %s\n  private access: %s\n  continuity: %s",
			app.DisplayName, app.ID, app.Version, app.SourceRevision, priv, app.ContinuityPolicy,
		))
	}
	return strings.Join(blocks, "\n\n")
}

func textAppInspect(resp appResponseEnvelope[appInspectionView]) string {
	if resp.Data == nil {
		return textAppError(resp.Error)
	}
	d := resp.Data
	adapter := "unavailable"
	if d.Adapter.Trusted {
		adapter = "trusted"
	}
	return fmt.Sprintf(
		"%s (%s)\nVersion: %s\nPublisher: %s\nLicense: %s\nUpstream: %s\nRevision: %s\nOverlay: %s\nService: %s\nState root: %s\nContinuity: %s\nAdapter: %s\nAdapter detail: %s",
		d.Application.DisplayName, d.Application.ID, d.Application.Version,
		d.Application.Publisher, d.Application.License,
		d.Application.Source.URL, d.Application.Source.Revision,
		d.Application.Overlay.Version, d.Application.Runtime.Service,
		d.Application.Runtime.StateRoot, d.Application.Continuity.Policy,
		adapter, d.Adapter.Detail,
	)
}

func textAppStatus(resp appResponseEnvelope[appStatusView]) string {
	if resp.Data == nil {
		return textAppError(resp.Error)
	}
	d := resp.Data
	adapter := "unavailable"
	if d.Adapter.Trusted {
		adapter = "trusted"
	}
	warnings := "none"
	if len(d.Warnings) > 0 {
		warnings = strings.Join(d.Warnings, "; ")
	}
	return fmt.Sprintf(
		"%s (%s)\nState: %s\nMessage: %s\nAdapter: %s\nWarnings: %s",
		d.Application.DisplayName, d.Application.ID, d.State, d.Message, adapter, warnings,
	)
}

func textAppPlan(resp appResponseEnvelope[appPlanView]) string {
	if resp.Data == nil {
		return textAppError(resp.Error)
	}
	plan := resp.Data
	actions := make([]string, 0, len(plan.Actions))
	for _, a := range plan.Actions {
		actions = append(actions, fmt.Sprintf("- %s: %s", a.Operation, a.Detail))
	}
	blockers := "- none"
	if len(plan.Blockers) > 0 {
		lines := make([]string, 0, len(plan.Blockers))
		for _, b := range plan.Blockers {
			lines = append(lines, "- "+b)
		}
		blockers = strings.Join(lines, "\n")
	}
	limitations := make([]string, 0, len(plan.Limitations))
	for _, l := range plan.Limitations {
		limitations = append(limitations, "- "+l)
	}
	return fmt.Sprintf(
		"lmice application plan: %s\nApplication: %s\nPlan digest: %s\nExecution ready: %t\nRequires approval: %t\nActions:\n%s\nBlockers:\n%s\nLimitations:\n%s",
		plan.State, plan.Application.ID, plan.PlanDigest,
		plan.ExecutionReady, plan.RequiresApproval,
		strings.Join(actions, "\n"), blockers, strings.Join(limitations, "\n"),
	)
}

func textAppOperation(resp appResponseEnvelope[appOperationView]) string {
	if resp.Data == nil {
		return textAppError(resp.Error)
	}
	op := resp.Data
	status := "review"
	if appStateIsExpected(op.State) {
		status = "complete"
	}
	handoff := "none"
	if op.Handoff != nil {
		handoff = *op.Handoff
	}
	warnings := "none"
	if len(op.Warnings) > 0 {
		warnings = strings.Join(op.Warnings, "; ")
	}
	text := fmt.Sprintf(
		"lmice application %s: %s\nApplication: %s\nState: %s\nMessage: %s\nHandoff: %s\nWarnings: %s",
		op.Operation, status, op.Application.ID, op.State, op.Message, handoff, warnings,
	)
	if len(op.QR) > 0 {
		text += "\nScan with a phone camera (the phone needs Tailscale on):\n" + qr.Text(op.QR, appStdoutTerminal())
	}
	return text
}

func emitApp[T any](opts cli.Options, out io.Writer, resp appResponseEnvelope[T], textFn func(appResponseEnvelope[T]) string) error {
	if opts.JSON {
		return cli.WriteJSON(out, resp)
	}
	_, err := fmt.Fprintln(out, textFn(resp))
	return err
}

func runApp(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		return cli.UsageError("lmice app: choose list, inspect, status, plan, apply, update, open or remove")
	}
	sub := opts.Rest[0]
	rest := opts.Rest[1:]
	switch sub {
	case "list":
		if len(rest) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice app list: unexpected %q", rest[0]))
		}
		return emitApp(opts, out, appList(), textAppList)
	case "inspect":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return cli.UsageError("usage: lmice app inspect ID")
		}
		resp := appInspect(rest[0])
		if err := emitApp(opts, out, resp, textAppInspect); err != nil {
			return err
		}
		if resp.Error != nil {
			return cli.ErrFound
		}
		return nil
	case "status":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return cli.UsageError("usage: lmice app status ID")
		}
		resp := appStatus(rest[0])
		if err := emitApp(opts, out, resp, textAppStatus); err != nil {
			return err
		}
		if appStatusRequiresFailure(resp) {
			return cli.ErrFound
		}
		return nil
	case "plan":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return cli.UsageError("usage: lmice app plan ID")
		}
		resp := appPlan(rest[0])
		if err := emitApp(opts, out, resp, textAppPlan); err != nil {
			return err
		}
		if resp.Error != nil {
			return cli.ErrFound
		}
		return nil
	case "apply", "update", "open", "remove":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return cli.UsageError(fmt.Sprintf("usage: lmice app %s ID", sub))
		}
		return runAppOperation(opts, out, rest[0], sub)
	default:
		return cli.UsageError(fmt.Sprintf("lmice app: unknown subcommand %q (try: list, inspect, status, plan, apply, update, open, remove)", sub))
	}
}

func appAskTerminal(question string) bool {
	if !appStdinTerminal() || !appStderrTerminal() {
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	answer, _ := bufio.NewReader(appStdinReader()).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "j", "ja":
		return true
	}
	return false
}

func runAppOperation(opts cli.Options, out io.Writer, id, op string) error {
	if opts.DryRun {
		resp := appPlanFor(id, op)
		if err := emitApp(opts, out, resp, textAppPlan); err != nil {
			return err
		}
		if resp.Error != nil {
			return cli.ErrFound
		}
		return nil
	}
	approved := opts.Yes
	if !approved {
		var question string
		switch op {
		case "open":
			question = fmt.Sprintf("Make a 5-minute link that pairs one browser or phone with %s?", id)
		case "remove":
			question = fmt.Sprintf("Remove %s from this device (its data is kept)?", id)
		default:
			question = fmt.Sprintf("%s %s on this device?", op, id)
		}
		approved = appAskTerminal(question)
	}
	resp := appOperation(id, op, approved, false)
	if err := emitApp(opts, out, resp, textAppOperation); err != nil {
		return err
	}
	if appOperationRequiresFailure(resp) {
		if resp.Error != nil && resp.Error.Code == "application.approval-required" {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrFound
	}
	if resp.Data != nil {
		_ = changes.AppendRecord(changes.Path(), "application."+op, id, map[string]string{"state": resp.Data.State}, nil, time.Now())
	}
	return nil
}
