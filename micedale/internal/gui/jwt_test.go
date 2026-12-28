package gui

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOIDCWellKnownURLInsertsPathPerSpec(t *testing.T) {
	cases := map[string]string{
		"https://identity.example.test":               "https://identity.example.test/.well-known/openid-configuration",
		"https://identity.example.test/realms/main":   "https://identity.example.test/.well-known/openid-configuration/realms/main",
		"https://identity.example.test/realms/main/":  "https://identity.example.test/.well-known/openid-configuration/realms/main",
		"https://identity.example.test/?issue=1#frag": "https://identity.example.test/.well-known/openid-configuration",
	}
	for issuer, want := range cases {
		got, err := oidcWellKnownURL(issuer)
		if err != nil {
			t.Fatalf("issuer %q: %v", issuer, err)
		}
		if got != want {
			t.Fatalf("issuer %q: got %q want %q", issuer, got, want)
		}
	}
}

func signJWS(t *testing.T, header map[string]any, claims map[string]any, sign func([]byte) []byte) string {
	t.Helper()
	mustJSON := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	signed := mustJSON(header) + "." + mustJSON(claims)
	return signed + "." + base64.RawURLEncoding.EncodeToString(sign([]byte(signed)))
}

func rsaTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jwksForKeys(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func rsaJWK(t *testing.T, key *rsa.PrivateKey, kid string) map[string]any {
	t.Helper()
	return map[string]any{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}
}

func idTokenClaims(issuer string, extra map[string]any) map[string]any {
	claims := map[string]any{
		"iss": issuer, "sub": "owner", "aud": "example-app",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Add(-time.Minute).Unix(),
	}
	for key, value := range extra {
		claims[key] = value
	}
	return claims
}

func TestOIDCDiscoveryTokenExchangeAndIDTokenVerification(t *testing.T) {
	key := rsaTestKey(t)
	issuer := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                issuer,
				"authorization_endpoint":                issuer + "/auth",
				"token_endpoint":                        issuer + "/token",
				"jwks_uri":                              issuer + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
			})
		case "/jwks":
			w.Write(jwksForKeys(t, rsaJWK(t, key, "k1")))
		case "/token":
			if r.Header.Get("Authorization") != "" {
				// The provider only accepts client_secret_post; the client
				// must retry with credentials in the body.
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
				return
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.PostFormValue("client_id") != "example-app" ||
				r.PostFormValue("client_secret") != "secret" ||
				r.PostFormValue("code_verifier") != "the-verifier" ||
				r.PostFormValue("grant_type") != "authorization_code" {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{"error": "invalid_request"})
				return
			}
			idToken := signJWS(t,
				map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"},
				idTokenClaims(issuer, map[string]any{"nonce": "n-123"}),
				func(data []byte) []byte {
					digest := sha256.Sum256(data)
					sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
					if err != nil {
						t.Fatal(err)
					}
					return sig
				})
			json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at", "token_type": "Bearer", "id_token": idToken,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	issuer = server.URL

	provider, err := fetchOIDCDiscovery(context.Background(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	provider.keySet = &oidcKeySet{jwksURL: issuer + "/jwks"}
	config := &OIDCConfig{
		Issuer: issuer, ClientID: "example-app", ClientSecret: "secret",
		RedirectURL: "https://app.example.test/auth/oidc/callback",
	}
	authURL, err := provider.authCodeURL(config, "state-1", "n-123", "challenge-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(authURL, "response_type=code") || !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "nonce=n-123") {
		t.Fatalf("auth URL is missing expected parameters: %s", authURL)
	}
	token, err := provider.exchangeCode(context.Background(), config, "the-code", "the-verifier")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := provider.verifyIDToken(token.IDToken, "example-app")
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "owner" || claims.Nonce != "n-123" {
		t.Fatalf("unexpected claims: subject=%q nonce=%q", claims.Subject, claims.Nonce)
	}
}

func TestOIDCTokenExchangeFailsWhenBothAuthStylesRejected(t *testing.T) {
	issuer := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
	}))
	defer server.Close()
	issuer = server.URL
	provider := &oidcProvider{discovery: oidcDiscovery{TokenEndpoint: issuer}}
	config := &OIDCConfig{ClientID: "example-app", ClientSecret: "secret", RedirectURL: "https://cb.example.test/auth/oidc/callback"}
	if _, err := provider.exchangeCode(context.Background(), config, "code", "verifier"); err == nil {
		t.Fatal("expected both rejected auth styles to fail")
	}
}

// lmidentityd names client_secret_post only and answers a Basic request
// with a plain-text 422; the exchange uses what the provider names. Found
// by signing micedale in to lmidentityd end to end.
func TestTheTokenRequestUsesTheAuthenticationTheProviderNames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Header.Get("Authorization") != "" || r.PostFormValue("client_id") != "micedale" || r.PostFormValue("client_secret") != "secret" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte("Failed to deserialize form body: missing field `client_id`"))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": "x.y.z"})
	}))
	defer server.Close()
	provider := &oidcProvider{discovery: oidcDiscovery{TokenEndpoint: server.URL, AuthMethods: []string{"none", "client_secret_post"}}}
	config := &OIDCConfig{ClientID: "micedale", ClientSecret: "secret", RedirectURL: "https://cb.example.test/auth/oidc/callback"}
	token, err := provider.exchangeCode(context.Background(), config, "code", "verifier")
	if err != nil || token.IDToken != "x.y.z" {
		t.Fatalf("%v %+v", err, token)
	}
}

func TestVerifyIDTokenRejectsTamperedExpiredOrForeignTokens(t *testing.T) {
	key := rsaTestKey(t)
	issuer := "https://identity.example.test"
	provider := &oidcProvider{
		discovery: oidcDiscovery{Issuer: issuer},
		keySet: &oidcKeySet{keys: []jwksKey{{
			kid: "k1", alg: "RS256", key: &key.PublicKey,
		}}},
	}
	sign := func(data []byte) []byte {
		digest := sha256.Sum256(data)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	valid := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, nil), sign)
	if _, err := provider.verifyIDToken(valid, "example-app"); err != nil {
		t.Fatalf("expected valid token to verify: %v", err)
	}

	if _, err := provider.verifyIDToken(valid+"x", "example-app"); err == nil {
		t.Fatal("expected tampered signature to fail")
	}

	expired := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, map[string]any{
		"exp": time.Now().Add(-10 * time.Minute).Unix(),
	}), sign)
	if _, err := provider.verifyIDToken(expired, "example-app"); err == nil {
		t.Fatal("expected expired token to fail")
	}

	foreign := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims("https://other.example.test", nil), sign)
	if _, err := provider.verifyIDToken(foreign, "example-app"); err == nil {
		t.Fatal("expected foreign issuer to fail")
	}

	wrongAud := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, map[string]any{
		"aud": "someone-else",
	}), sign)
	if _, err := provider.verifyIDToken(wrongAud, "example-app"); err == nil {
		t.Fatal("expected wrong audience to fail")
	}

	multiAud := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, map[string]any{
		"aud": []string{"example-app", "other"},
	}), sign)
	if _, err := provider.verifyIDToken(multiAud, "example-app"); err != nil {
		t.Fatalf("expected multi-audience containing client to verify: %v", err)
	}

	multiAudBadAzp := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, map[string]any{
		"aud": []string{"example-app", "other"}, "azp": "other",
	}), sign)
	if _, err := provider.verifyIDToken(multiAudBadAzp, "example-app"); err == nil {
		t.Fatal("expected mismatched azp to fail")
	}

	future := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1"}, idTokenClaims(issuer, map[string]any{
		"iat": time.Now().Add(30 * time.Minute).Unix(),
	}), sign)
	if _, err := provider.verifyIDToken(future, "example-app"); err == nil {
		t.Fatal("expected future issued-at to fail")
	}

	unknownKid := signJWS(t, map[string]any{"alg": "RS256", "kid": "k2"}, idTokenClaims(issuer, nil), sign)
	if _, err := provider.verifyIDToken(unknownKid, "example-app"); err == nil {
		t.Fatal("expected unknown key id to fail")
	}

	// Rate-limited refetch must not hammer the (absent) JWKS endpoint forever,
	// but the cached key must keep working for known kids.
	if _, err := provider.verifyIDToken(valid, "example-app"); err != nil {
		t.Fatalf("expected cached key to keep verifying: %v", err)
	}
}

func TestVerifyIDTokenSupportsES256AndEdDSA(t *testing.T) {
	issuer := "https://identity.example.test"

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecProvider := &oidcProvider{
		discovery: oidcDiscovery{Issuer: issuer, SigningAlgs: []string{"ES256", "RS256"}},
		keySet: &oidcKeySet{keys: []jwksKey{{
			kid: "e1", alg: "ES256", key: &ecKey.PublicKey,
		}}},
	}
	ecToken := signJWS(t, map[string]any{"alg": "ES256", "kid": "e1"}, idTokenClaims(issuer, nil), func(data []byte) []byte {
		digest := sha256.Sum256(data)
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		size := 32
		sig := make([]byte, 2*size)
		r.FillBytes(sig[:size])
		s.FillBytes(sig[size:])
		return sig
	})
	if _, err := ecProvider.verifyIDToken(ecToken, "example-app"); err != nil {
		t.Fatalf("expected ES256 token to verify: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edProvider := &oidcProvider{
		discovery: oidcDiscovery{Issuer: issuer, SigningAlgs: []string{"EdDSA"}},
		keySet: &oidcKeySet{keys: []jwksKey{{
			kid: "o1", alg: "EdDSA", key: pub,
		}}},
	}
	edToken := signJWS(t, map[string]any{"alg": "EdDSA", "kid": "o1"}, idTokenClaims(issuer, nil), func(data []byte) []byte {
		return ed25519.Sign(priv, data)
	})
	if _, err := edProvider.verifyIDToken(edToken, "example-app"); err != nil {
		t.Fatalf("expected EdDSA token to verify: %v", err)
	}
}

func TestParseJWKSHandlesRSAMixedAndSkipsUnsupportedKeys(t *testing.T) {
	rsaKey := rsaTestKey(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	jwks := jwksForKeys(t,
		rsaJWK(t, rsaKey, "r1"),
		map[string]any{"kty": "EC", "kid": "e1", "crv": "P-256", "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(ecKey.PublicKey.X.Bytes()),
			"y": base64.RawURLEncoding.EncodeToString(ecKey.PublicKey.Y.Bytes())},
		map[string]any{"kty": "OKP", "kid": "o1", "crv": "Ed25519",
			"x": base64.RawURLEncoding.EncodeToString(edPub)},
		map[string]any{"kty": "oct", "kid": "symmetric"},
		map[string]any{"kty": "EC", "kid": "weird-curve", "crv": "secp256k1",
			"x": "AA", "y": "AA"},
	)
	keys, err := parseJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 {
		t.Fatalf("expected 3 usable keys, got %d", len(keys))
	}
	if _, ok := keys[0].key.(*rsa.PublicKey); !ok {
		t.Fatal("expected first key to be RSA")
	}
	if _, ok := keys[1].key.(*ecdsa.PublicKey); !ok {
		t.Fatal("expected second key to be ECDSA")
	}
	if _, ok := keys[2].key.(ed25519.PublicKey); !ok {
		t.Fatal("expected third key to be Ed25519")
	}

	if _, err := parseJWKS([]byte("not-json")); err == nil {
		t.Fatal("expected invalid JWKS JSON to fail")
	}
	if _, err := parseJWKS([]byte(`{"keys":[]}`)); err == nil {
		t.Fatal("expected empty JWKS to fail")
	}
}

func TestAudienceUnmarshalAcceptsStringAndList(t *testing.T) {
	var single audience
	if err := json.Unmarshal([]byte(`"example-app"`), &single); err != nil {
		t.Fatal(err)
	}
	if len(single) != 1 || single[0] != "example-app" {
		t.Fatalf("unexpected single audience: %v", single)
	}
	var many audience
	if err := json.Unmarshal([]byte(`["a","b"]`), &many); err != nil {
		t.Fatal(err)
	}
	if len(many) != 2 {
		t.Fatalf("unexpected multi audience: %v", many)
	}
}

// The specifications' own examples, through the same JWS path ID tokens
// take: RFC 7515 A.2 (RS256) and A.3 (ES256), RFC 8037 A.4 (EdDSA). The
// payloads are not ID tokens (A.2's and A.3's expired in 2011), so the
// claims check is not part of these.
const (
	rfc7515Payload = `{"iss":"joe",` + "\r\n" + ` "exp":1300819380,` + "\r\n" + ` "http://example.com/is_root":true}`
	rfc7515RSAN    = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
	rfc7515RSAJWK  = `{"kty":"RSA","e":"AQAB","n":"` + rfc7515RSAN + `"}`
	rfc7515RS256   = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
	rfc7515ECJWK   = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	rfc7515ES256   = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
	rfc8037JWK     = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
	rfc8037EdDSA   = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
)

// rfcKeySet: the keys of JWKS (one JSON key each), cached and fresh, so no
// test reaches a network.
func rfcKeySet(t *testing.T, jwks ...string) *oidcKeySet {
	t.Helper()
	keys, err := parseJWKS([]byte(`{"keys":[` + strings.Join(jwks, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return &oidcKeySet{keys: keys, fetched: time.Now(), refetch: time.Now()}
}

func TestJWSRFCVectorsVerify(t *testing.T) {
	all := []string{"RS256", "ES256", "EdDSA"}
	for _, c := range []struct{ name, jwk, token, payload string }{
		{"RFC 7515 A.2 RS256", rfc7515RSAJWK, rfc7515RS256, rfc7515Payload},
		{"RFC 7515 A.3 ES256", rfc7515ECJWK, rfc7515ES256, rfc7515Payload},
		{"RFC 8037 A.4 EdDSA", rfc8037JWK, rfc8037EdDSA, "Example of Ed25519 signing"},
	} {
		payload, err := verifyCompactJWS(c.token, all, rfcKeySet(t, c.jwk))
		if err != nil || string(payload) != c.payload {
			t.Errorf("%s: %q %v", c.name, payload, err)
			continue
		}
		// The same token with one bit of its signature flipped.
		dot := strings.LastIndex(c.token, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(c.token[dot+1:])
		sig[len(sig)/2] ^= 1
		if _, err := verifyCompactJWS(c.token[:dot+1]+base64.RawURLEncoding.EncodeToString(sig), all, rfcKeySet(t, c.jwk)); err == nil {
			t.Errorf("%s: a flipped signature verified", c.name)
		}
		// Its key advertised for another algorithm, and only that key there.
		other := strings.Replace(c.jwk, `{`, `{"alg":"ES384",`, 1)
		if _, err := verifyCompactJWS(c.token, all, rfcKeySet(t, other)); err == nil {
			t.Errorf("%s: verified with a key whose alg is ES384", c.name)
		}
	}
}

func TestJWSRefusals(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(rfc7515Payload))
	header := func(h string) string { return base64.RawURLEncoding.EncodeToString([]byte(h)) }
	every := []string{"none", "HS256", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"}

	// alg none, with and without a signature part.
	for _, token := range []string{header(`{"alg":"none"}`) + "." + payload + ".", header(`{"alg":"none"}`) + "." + payload + ".AA"} {
		if _, err := verifyCompactJWS(token, every, rfcKeySet(t, rfc7515RSAJWK)); err == nil {
			t.Error("alg none verified")
		}
	}
	// HS256 keyed with the RSA public key's bytes (RFC 8725 section 2.1),
	// once with the JWK's text and once with its modulus.
	n, _ := base64.RawURLEncoding.DecodeString(rfc7515RSAN)
	for _, secret := range [][]byte{[]byte(rfc7515RSAJWK), n} {
		signed := header(`{"alg":"HS256"}`) + "." + payload
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(signed))
		if _, err := verifyCompactJWS(signed+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), every, rfcKeySet(t, rfc7515RSAJWK)); err == nil {
			t.Error("HS256 with the RSA key as secret verified")
		}
	}
	// An algorithm the provider does not advertise.
	if _, err := verifyCompactJWS(rfc8037EdDSA, []string{"RS256"}, rfcKeySet(t, rfc8037JWK)); err == nil {
		t.Error("EdDSA verified though only RS256 is advertised")
	}
	// A signature from one key type checked against another's key: an
	// RS256 token where the only key is EC, an ES256 one where it is RSA.
	if _, err := verifyCompactJWS(rfc7515RS256, every, rfcKeySet(t, rfc7515ECJWK)); err == nil {
		t.Error("RS256 verified with an EC key")
	}
	if _, err := verifyCompactJWS(rfc7515ES256, every, rfcKeySet(t, rfc7515RSAJWK)); err == nil {
		t.Error("ES256 verified with an RSA key")
	}
	// A key whose alg names one algorithm but whose type is another's.
	if _, err := verifyCompactJWS(rfc8037EdDSA, every, rfcKeySet(t, strings.Replace(rfc8037JWK, `{`, `{"alg":"RS256",`, 1))); err == nil {
		t.Error("EdDSA verified with an OKP key marked RS256")
	}
	// crit: refused even when the extension is listed and the signature good.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	edJWK := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) + `"}`
	for _, h := range []string{`{"alg":"EdDSA","crit":["exp"],"exp":1}`, `{"alg":"EdDSA","crit":[]}`, `{"alg":"EdDSA","crit":null}`} {
		signed := header(h) + "." + payload
		token := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed)))
		if _, err := verifyCompactJWS(token, every, rfcKeySet(t, edJWK)); err == nil || !strings.Contains(err.Error(), "crit") {
			t.Errorf("%s: %v", h, err)
		}
	}
	signed := header(`{"alg":"EdDSA"}`) + "." + payload
	if _, err := verifyCompactJWS(signed+"."+base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed))), every, rfcKeySet(t, edJWK)); err != nil {
		t.Errorf("the same without crit: %v", err)
	}
}

// A JWKS key without alg serves exactly one algorithm (RFC 8725 section
// 3.1): RS256 for RSA, the curve's own for EC.
func TestJWKSKeyWithoutAlgServesOneAlgorithm(t *testing.T) {
	key := rsaTestKey(t)
	jwk := rsaJWK(t, key, "r1")
	delete(jwk, "alg")
	keys, err := parseJWKS(jwksForKeys(t, jwk))
	if err != nil {
		t.Fatal(err)
	}
	set := &oidcKeySet{keys: keys, fetched: time.Now(), refetch: time.Now()}
	every := []string{"RS256", "RS384", "RS512"}
	for _, c := range []struct {
		alg  string
		hash crypto.Hash
		ok   bool
	}{{"RS256", crypto.SHA256, true}, {"RS384", crypto.SHA384, false}, {"RS512", crypto.SHA512, false}} {
		token := signJWS(t, map[string]any{"alg": c.alg, "kid": "r1"}, map[string]any{"sub": "x"}, func(data []byte) []byte {
			h := c.hash.New()
			h.Write(data)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, c.hash, h.Sum(nil))
			if err != nil {
				t.Fatal(err)
			}
			return sig
		})
		if _, err := verifyCompactJWS(token, every, set); (err == nil) != c.ok {
			t.Errorf("%s with a key without alg: %v", c.alg, err)
		}
	}
	// The same key advertised as RS512 serves RS512 alone.
	jwk["alg"] = "RS512"
	keys, _ = parseJWKS(jwksForKeys(t, jwk))
	if keys[0].serves("RS256") || !keys[0].serves("RS512") {
		t.Error("a key marked RS512 serves another algorithm")
	}
	// An EC key without alg serves its curve's algorithm only.
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k := jwksKey{key: &ec.PublicKey}
	if !k.serves("ES384") || k.serves("ES256") || k.serves("ES512") {
		t.Error("a P-384 key without alg serves another algorithm")
	}
	if k = (jwksKey{alg: "ES256", key: &ec.PublicKey}); k.serves("ES256") {
		t.Error("a P-384 key marked ES256 serves ES256")
	}
}

func TestVerifyIDTokenRefusesNotYetValid(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	issuer := "https://identity.example.test"
	provider := &oidcProvider{
		discovery: oidcDiscovery{Issuer: issuer, SigningAlgs: []string{"EdDSA"}},
		keySet:    &oidcKeySet{keys: []jwksKey{{kid: "o1", key: pub}}, fetched: time.Now(), refetch: time.Now()},
	}
	sign := func(data []byte) []byte { return ed25519.Sign(priv, data) }
	h := map[string]any{"alg": "EdDSA", "kid": "o1"}
	if _, err := provider.verifyIDToken(signJWS(t, h, idTokenClaims(issuer, nil), sign), "example-app"); err != nil {
		t.Fatalf("a valid token: %v", err)
	}
	for name, extra := range map[string]map[string]any{
		"not yet valid": {"nbf": time.Now().Add(30 * time.Minute).Unix()},
		"no expiry":     {"exp": 0},
		"no subject":    {"sub": ""},
		"no audience":   {"aud": []string{}},
	} {
		if _, err := provider.verifyIDToken(signJWS(t, h, idTokenClaims(issuer, extra), sign), "example-app"); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
