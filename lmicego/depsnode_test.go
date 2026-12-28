package main

import (
	"errors"
	"strings"
	"testing"
)

// nodeList is Node's release list as read on 2026-11-27: Node 27's
// pre-releases with npm 12, then the LTS releases with npm 11.20.0.
var nodeList = []nodeRelease{
	{Version: "v27.0.0-alpha.0.2.0", Npm: "12.2.3", LTS: false},
	{Version: "v26.13.1", Npm: "11.20.0", LTS: "Lithium"},
	{Version: "v26.13.0", Npm: "11.20.0", LTS: "Lithium"},
	{Version: "v26.12.1", Npm: "11.20.0", LTS: false},
}

func withNodeList(t *testing.T, list []nodeRelease, err error) {
	t.Helper()
	was := nodeReleases
	t.Cleanup(func() { nodeReleases = was })
	nodeReleases = func() ([]nodeRelease, error) { return list, err }
}

func nodeOwnDevice() *DepsDevice {
	return &DepsDevice{Device: "pc1", Findings: []DepsFinding{
		{Rule: "vulnerability", Severity: "warn", Package: "undici", Where: []string{`npm-global: C:\Program Files\nodejs\node_modules`}, Detail: "fixed in 6.29.1.", Fix: "the old advice"},
		{Rule: "vulnerability", Severity: "warn", Package: "left-pad", Where: []string{`npm-global: C:\Users\a\AppData\Roaming\npm\node_modules`}, Fix: "npm install -g"},
	}}
}

func TestNodesOwnNpmWaitsWhileNoLTSShipsANewerOne(t *testing.T) {
	withNodeList(t, nodeList, nil)
	d := nodeOwnDevice()
	waitOnNode(d, "11.20.0")
	f := d.Findings[0]
	if f.Severity != "info" || !strings.HasPrefix(f.Fix, "nothing to take yet") || !strings.Contains(f.Detail, "Node's newest LTS release (v26.13.1) still ships npm 11.20.0") {
		t.Errorf("waiting: %+v", f)
	}
	if strings.Contains(f.Fix, "alpha") || strings.Contains(f.Detail, "alpha") {
		t.Error("a pre-release is offered")
	}
	if g := d.Findings[1]; g.Severity != "warn" || g.Fix != "npm install -g" {
		t.Errorf("a package outside Node's folder was changed: %+v", g)
	}
}

func TestNodesOwnNpmNamesTheLTSThatBringsANewerOne(t *testing.T) {
	withNodeList(t, append([]nodeRelease{{Version: "v26.14.0", Npm: "11.21.0", LTS: "Lithium"}}, nodeList...), nil)
	d := nodeOwnDevice()
	waitOnNode(d, "11.20.0")
	f := d.Findings[0]
	if f.Severity != "warn" || !strings.HasPrefix(f.Fix, "update Node to v26.14.0, whose npm is 11.21.0 (winget upgrade --id OpenJS.NodeJS.LTS") {
		t.Errorf("update: %+v", f)
	}
}

func TestNodesOwnNpmKeepsItsAdviceWhenNodesListIsNotRead(t *testing.T) {
	withNodeList(t, nil, errors.New("offline"))
	d := nodeOwnDevice()
	waitOnNode(d, "11.20.0")
	if f := d.Findings[0]; f.Severity != "warn" || f.Fix != "the old advice" {
		t.Errorf("unread list changed the finding: %+v", f)
	}
	withNodeList(t, nodeList, nil)
	d = nodeOwnDevice()
	waitOnNode(d, "")
	if f := d.Findings[0]; f.Fix != "the old advice" {
		t.Errorf("an unknown npm version changed the finding: %+v", f)
	}
}
