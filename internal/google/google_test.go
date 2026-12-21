package google

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"

	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
)

func testClient() *Client { return &Client{log: slog.New(slog.NewTextHandler(io.Discard, nil))} }

// Directory API collection attributes arrive as decoded JSON (interface{} of
// []interface{} / map[string]interface{}); the tests feed that exact shape.

func TestPickTitlePrimaryWins(t *testing.T) {
	orgs := []interface{}{
		map[string]interface{}{"title": "Engineer", "primary": false},
		map[string]interface{}{"title": "Manager", "primary": true},
	}
	if got := testClient().pickTitle(orgs); got != "Manager" {
		t.Fatalf("want Manager, got %q", got)
	}
}

func TestPickTitleFallsBackToFirstNonEmpty(t *testing.T) {
	orgs := []interface{}{
		map[string]interface{}{"title": "", "primary": true},
		map[string]interface{}{"title": "Engineer"},
	}
	if got := testClient().pickTitle(orgs); got != "Engineer" {
		t.Fatalf("want Engineer, got %q", got)
	}
}

func TestPickLanguagePreferred(t *testing.T) {
	langs := []interface{}{
		map[string]interface{}{"languageCode": "fr", "preference": "not_preferred"},
		map[string]interface{}{"languageCode": "en", "preference": "preferred"},
	}
	if got := testClient().pickLanguage(langs); got != "en" {
		t.Fatalf("want en, got %q", got)
	}
}

func TestPhoneNumbersParsedWithCustomTypeAndEmptyDropped(t *testing.T) {
	phones := []interface{}{
		map[string]interface{}{"value": "+1 555", "type": "work", "primary": true},
		map[string]interface{}{"value": "+1 777", "type": "custom", "customType": "satellite"},
		map[string]interface{}{"value": "", "type": "home"}, // dropped: empty value
	}
	got := testClient().phoneNumbers(phones)
	if len(got) != 2 {
		t.Fatalf("want 2 phones, got %d (%+v)", len(got), got)
	}
	if got[0].Type != "work" || !got[0].Primary {
		t.Fatalf("phone[0] wrong: %+v", got[0])
	}
	if got[1].Type != "satellite" { // custom type resolved
		t.Fatalf("custom type not resolved: %+v", got[1])
	}
}

func TestAddressesParsed(t *testing.T) {
	addrs := []interface{}{
		map[string]interface{}{"streetAddress": "1 Main", "locality": "Town", "country": "US", "primary": true},
	}
	got := testClient().addresses(addrs)
	if len(got) != 1 || got[0].StreetAddress != "1 Main" || got[0].Country != "US" || !got[0].Primary {
		t.Fatalf("address parse wrong: %+v", got)
	}
}

func TestNilCollectionsYieldEmpty(t *testing.T) {
	c := testClient()
	if c.phoneNumbers(nil) != nil || c.addresses(nil) != nil || c.pickTitle(nil) != "" || c.pickLanguage(nil) != "" {
		t.Fatal("nil interface should yield empty results")
	}
}

func TestUserStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch path.Base(r.URL.Path) {
		case "active@x.com":
			_, _ = w.Write([]byte(`{"primaryEmail":"active@x.com"}`))
		case "suspended@x.com":
			_, _ = w.Write([]byte(`{"primaryEmail":"suspended@x.com","suspended":true}`))
		case "archived@x.com":
			_, _ = w.Write([]byte(`{"primaryEmail":"archived@x.com","archived":true,"suspended":true}`))
		case "gone@x.com":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Resource Not Found: userKey"}}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":500,"message":"backend error"}}`))
		}
	}))
	defer srv.Close()

	svc, err := admin.NewService(context.Background(), option.WithHTTPClient(srv.Client()), option.WithEndpoint(srv.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	c := testClient()
	c.svc = svc

	for key, want := range map[string]model.UserStatus{
		"active@x.com":    model.StatusActive,
		"suspended@x.com": model.StatusSuspended,
		"archived@x.com":  model.StatusArchived,
		"gone@x.com":      model.StatusDeleted,
	} {
		got, err := c.UserStatus(context.Background(), key)
		if err != nil || got != want {
			t.Errorf("%s: want %s, got %s (%v)", key, want, got, err)
		}
	}
	if _, err := c.UserStatus(context.Background(), "broken@x.com"); err == nil {
		t.Error("a server error must not be reported as a status")
	}
}

func TestPhoto(t *testing.T) {
	c := testClient()
	if got := c.photo(&admin.User{}); got != (model.Photo{}) {
		t.Fatalf("no photo URL should yield no photo, got %+v", got)
	}
	got := c.photo(&admin.User{ThumbnailPhotoUrl: " https://lh3.example/p ", ThumbnailPhotoEtag: "\"e1\""})
	if got.URL != "https://lh3.example/p" || got.ETag != "\"e1\"" {
		t.Fatalf("unexpected photo %+v", got)
	}
	long := "https://lh3.example/" + string(make([]byte, MaxPhotoURL))
	if got := c.photo(&admin.User{ThumbnailPhotoUrl: long}); got.URL != "" {
		t.Fatal("a URL longer than Identity Center accepts should be skipped")
	}
}
