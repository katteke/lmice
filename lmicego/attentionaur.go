// The AUR's own record of a foreign package, for its Attention item
// (ADR 0143): who maintains it, or that nobody does. One read of the AUR's
// RPC per package and day, through the cache eol.go keeps; when the AUR
// does not answer, the item just names the package.
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// aurInfo is the AUR RPC's answer for one package; a variable the tests
// replace, so they never reach the AUR.
var aurInfo = func(name string) ([]byte, error) {
	return cachedGet("aur-"+name+".json", "https://aur.archlinux.org/rpc/v5/info?arg[]="+url.QueryEscape(name), func(body []byte) bool {
		var answer aurAnswer
		return json.Unmarshal(body, &answer) == nil && answer.Type != "error"
	})
}

// aurAnswer is the part of the AUR RPC's info answer read here.
type aurAnswer struct {
	Type    string `json:"type"`
	Results []struct {
		Name         string  `json:"Name"`
		Maintainer   *string `json:"Maintainer"`
		OutOfDate    *int64  `json:"OutOfDate"`
		LastModified int64   `json:"LastModified"`
	} `json:"results"`
}

// aurState is what the AUR says of name, as "; in the AUR: ..." for an
// item's detail, or "" when that is not known.
func aurState(name string) string {
	body, err := aurInfo(name)
	if err != nil {
		return ""
	}
	var answer aurAnswer
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	for _, r := range answer.Results {
		if r.Name != name {
			continue
		}
		var parts []string
		if r.Maintainer == nil || *r.Maintainer == "" {
			parts = append(parts, "orphaned (no maintainer: anyone may ask to adopt it)")
		} else {
			parts = append(parts, "maintained by "+*r.Maintainer)
		}
		if r.LastModified > 0 {
			parts = append(parts, "last changed "+time.Unix(r.LastModified, 0).UTC().Format("2006-01-02"))
		}
		if r.OutOfDate != nil {
			parts = append(parts, "flagged out of date")
		}
		return "; in the AUR: " + strings.Join(parts, ", ")
	}
	return fmt.Sprintf("; not in the AUR under the name %s", name)
}
