package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceAccountOIDCBindingRequests(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		switch r.Method {
		case http.MethodGet:
			// Serwer serializuje bez tagów — nazwy pól Go.
			w.Write([]byte(`{"ID":"x","IssuerURL":"https://git.example/api/actions/oidc","AllowedAudiences":["sharqey-ci"],"SubjectPattern":"repo:o@1/r@2:ref:*"}`))
		default:
			w.Write([]byte(`{"ok":"true"}`))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "tok")
	b := OIDCBinding{IssuerURL: "https://git.example/api/actions/oidc", AllowedAudiences: []string{"sharqey-ci"}, SubjectPattern: "repo:o@1/r@2:ref:*"}

	if err := c.SetServiceAccountOIDCBinding("sa1", b); err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateServiceAccountOIDCBinding("sa1", b); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetServiceAccountOIDCBinding("sa1")
	if err != nil {
		t.Fatal(err)
	}
	if got.IssuerURL != b.IssuerURL || len(got.AllowedAudiences) != 1 || got.SubjectPattern != b.SubjectPattern {
		t.Fatalf("unexpected binding: %+v", got)
	}

	want := []string{"POST", "PATCH", "GET"}
	for i, m := range want {
		if calls[i].method != m || calls[i].path != "/service-accounts/sa1/oidc-binding" {
			t.Fatalf("call %d: %s %s", i, calls[i].method, calls[i].path)
		}
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(calls[0].body), &body); err != nil {
		t.Fatal(err)
	}
	// Żądania muszą używać snake_case (inaczej niż odpowiedź GET).
	for _, k := range []string{"issuer_url", "allowed_audiences", "subject_pattern"} {
		if _, ok := body[k]; !ok {
			t.Fatalf("brak %q w body: %s", k, calls[0].body)
		}
	}
}

func TestGetServiceAccountOIDCBindingNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"no oidc binding configured yet"}`))
	}))
	defer srv.Close()
	_, err := New(srv.URL, "tok").GetServiceAccountOIDCBinding("sa1")
	// resource_service_account.go rozpoznaje brak bindingu po tym fragmencie.
	if err == nil || !strings.Contains(err.Error(), "API error 404") {
		t.Fatalf("expected API error 404, got %v", err)
	}
}
