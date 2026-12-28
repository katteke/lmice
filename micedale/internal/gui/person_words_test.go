package gui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// What the page and a refusal say follows the setting: with the password
// alone as a person (MICEDALE_OIDC_PASSWORD_PERSON), /v1/session says so
// and a refusal names the password only; without it, the password and the
// authenticator app.
func TestTheVaultsWordsFollowWhatMakesAPerson(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	useSignInService(server, newFakeSignInService(t))
	for _, on := range []bool{false, true} {
		server.oidc.config.PasswordIsPerson = on
		said := server.notPerson("the vault").Error()
		if strings.Contains(said, "authenticator app") == on || !strings.Contains(said, "signed in with your password") {
			t.Errorf("%v: %s", on, said)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", "127.0.0.1:4000"))
		if want := fmt.Sprintf(`"password_person": %v`, on); !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%v: /v1/session lacks %s: %s", on, want, rec.Body)
		}
	}
}
