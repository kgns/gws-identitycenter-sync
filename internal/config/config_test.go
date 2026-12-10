package config

import (
	"testing"
	"time"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
)

func TestParseRevokeOn(t *testing.T) {
	got, err := parseRevokeOn(DefaultRevokeOn)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !got[model.StatusDeleted] || !got[model.StatusSuspended] || !got[model.StatusArchived] || got[model.StatusActive] {
		t.Fatalf("default: %v", got)
	}

	got, err = parseRevokeOn(" Deleted , removed,")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[model.StatusDeleted] || !got[model.StatusActive] {
		t.Fatalf("custom: %v", got)
	}

	for _, bad := range []string{"", " , ", "deleted,gone"} {
		if _, err := parseRevokeOn(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestRevocationNeedsStateBucket(t *testing.T) {
	t.Setenv("AWS_REGION", "eu-central-1")
	t.Setenv("GOOGLE_CREDENTIALS", "{}")
	t.Setenv("GOOGLE_ADMIN_EMAIL", "admin@x.com")
	t.Setenv("REVOKER_FUNCTION", "revoker")

	c, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.RevokeMaxPerRun != DefaultRevokeMaxPerRun || len(c.RevokeOn) != 3 {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if err := c.Validate(); err == nil {
		t.Fatal("REVOKER_FUNCTION without STATE_BUCKET must be rejected")
	}

	t.Setenv("STATE_BUCKET", "bucket")
	c, _ = LoadFromEnv()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("REVOKE_MAX_PER_RUN", "0")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("REVOKE_MAX_PER_RUN=0 must be rejected")
	}
}

func TestLoadRevokerFromEnv(t *testing.T) {
	t.Setenv("AWS_REGION", "eu-central-1")
	t.Setenv("REVOKE_SCP_ARN", "arn:aws:organizations::123456789012:policy/o-abc/service_control_policy/p-abc")

	c, err := LoadRevokerFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.Hold != 0 {
		t.Fatalf("default hold should be auto (0): %s", c.Hold)
	}

	t.Setenv("REVOKE_HOLD_HOURS", "AUTO")
	if c, err = LoadRevokerFromEnv(); err != nil || c.Hold != 0 {
		t.Fatalf("auto: %s %v", c.Hold, err)
	}

	t.Setenv("REVOKE_HOLD_HOURS", "6")
	if c, err = LoadRevokerFromEnv(); err != nil || c.Hold != 6*time.Hour {
		t.Fatalf("fixed: %s %v", c.Hold, err)
	}

	t.Setenv("REVOKE_HOLD_HOURS", "x")
	if _, err := LoadRevokerFromEnv(); err == nil {
		t.Fatal("a non-numeric REVOKE_HOLD_HOURS must be rejected")
	}
}
