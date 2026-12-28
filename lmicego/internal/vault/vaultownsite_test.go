package vault

import (
	"maps"
	"testing"
)

// A recognised key's own site: an OpenRouter key belongs to openrouter.ai
// and nothing else. This list is the only one since vault http moved from
// the Rust vault (whose KNOWN_KEYS held the same pairs).
func TestAKeysOwnSite(t *testing.T) {
	if !maps.Equal(vaultOwnSites, map[string]string{"sk-or-v1-": "openrouter.ai"}) {
		t.Errorf("own sites %v", vaultOwnSites)
	}
	if vaultOwnSite(" sk-or-v1-abc") != "openrouter.ai" || vaultOwnSite("sk-or-abc") != "" || vaultOwnSite("sk_test_abc") != "" || vaultOwnSite("plain") != "" {
		t.Error("vaultOwnSite")
	}
}

// curl's config strings cannot break out of their quotes (vault_use.rs's
// curl_config_strings_cannot_break_out).
func TestCurlConfigStringsCannotBreakOut(t *testing.T) {
	if got := curlQuoted("a\"b\\c\nd\re"); got != `"a\"b\\c\nd\re"` {
		t.Errorf("%s", got)
	}
}
