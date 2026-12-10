// Package config loads runtime configuration from environment variables (Lambda)
// or the equivalent flags (CLI). Google credentials may be supplied inline, from a
// file, or — most commonly on Lambda — from a Secrets Manager secret resolved by the
// caller after the AWS config is available.
package config

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
)

type Config struct {
	// Google credential source (exactly one of JSON/File/Secret must yield content).
	GoogleCredentialsJSON   []byte
	GoogleCredentialsSecret string // Secrets Manager id; resolved by caller if JSON empty

	// Admin user to impersonate for domain-wide delegation.
	GoogleAdminEmail       string
	GoogleAdminEmailSecret string // optional Secrets Manager id

	GoogleGroupsQueries []string // Directory API group-search filters, OR-combined. Empty = all groups.
	GoogleCustomerID    string   // default "my_customer"

	IdentityStoreID string // d-xxxxxxxxxx; empty => auto-discover via sso:ListInstances
	Region          string // AWS region

	// Optional S3-backed state (join table googleId -> Identity Store id). Enables
	// rename-survival. Empty StateBucket => stateless natural-key matching.
	StateBucket string
	StateKey    string // default "state.json"

	// ManagedGroupPrefix scopes destructive operations: only IC groups whose
	// display name (case-folded) starts with this prefix are eligible for deletion,
	// and only their members are eligible for user pruning. Empty => never delete
	// groups or prune users (safe default). e.g. "iam-".
	ManagedGroupPrefix string

	DryRun     bool // log intended changes without applying
	PruneUsers bool // delete IC users no longer desired (only within managed groups; needs ManagedGroupPrefix)

	// Session revocation (optional). RevokerFunction is the revoker Lambda's name or ARN;
	// empty disables revocation. RevokeOn lists the directory states that trigger it.
	RevokerFunction string
	RevokeOn        map[model.UserStatus]bool
	RevokeMaxPerRun int
}

// DefaultRevokeOn is the REVOKE_ON default: users who were deleted, suspended or archived
// in Google. Users who only left the synced groups ("removed") are excluded, because that
// is usually a role change rather than offboarding.
const DefaultRevokeOn = "deleted,suspended,archived"

// DefaultRevokeMaxPerRun is the REVOKE_MAX_PER_RUN default.
const DefaultRevokeMaxPerRun = 10

// revokeOnValues maps REVOKE_ON values to directory states.
var revokeOnValues = map[string]model.UserStatus{
	"deleted":   model.StatusDeleted,
	"suspended": model.StatusSuspended,
	"archived":  model.StatusArchived,
	"removed":   model.StatusActive,
}

// parseRevokeOn parses a comma-separated REVOKE_ON value.
func parseRevokeOn(s string) (map[model.UserStatus]bool, error) {
	out := map[model.UserStatus]bool{}
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" {
			continue
		}
		st, ok := revokeOnValues[f]
		if !ok {
			valid := make([]string, 0, len(revokeOnValues))
			for k := range revokeOnValues {
				valid = append(valid, k)
			}
			sort.Strings(valid)
			return nil, fmt.Errorf("REVOKE_ON: unknown value %q (valid: %s)", f, strings.Join(valid, ", "))
		}
		out[st] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("REVOKE_ON is empty: list at least one of deleted, suspended, archived, removed")
	}
	return out, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string) bool {
	b, _ := strconv.ParseBool(os.Getenv(k))
	return b
}

// splitQueries parses GOOGLE_GROUPS_QUERY into individual Directory API group filters.
// Filters may be separated by newlines or commas; surrounding whitespace is trimmed and
// blanks dropped. An empty/blank value yields nil — meaning "all groups". (A single
// Google filter uses spaces, e.g. "name:iam-* email:iam-*", so comma/newline are safe
// separators between filters.)
func splitQueries(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' })
	var out []string
	for _, f := range fields {
		if t := strings.TrimSpace(f); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// LoadFromEnv reads configuration from the process environment. GoogleCredentialsJSON
// is populated from GOOGLE_CREDENTIALS (raw) or GOOGLE_CREDENTIALS_FILE; if only
// GOOGLE_CREDENTIALS_SECRET is set, GoogleCredentialsSecret is returned for the caller
// to resolve via Secrets Manager.
func LoadFromEnv() (Config, error) {
	c := Config{
		GoogleCredentialsSecret: os.Getenv("GOOGLE_CREDENTIALS_SECRET"),
		GoogleAdminEmail:        os.Getenv("GOOGLE_ADMIN_EMAIL"),
		GoogleAdminEmailSecret:  os.Getenv("GOOGLE_ADMIN_EMAIL_SECRET"),
		GoogleGroupsQueries:     splitQueries(os.Getenv("GOOGLE_GROUPS_QUERY")),
		GoogleCustomerID:        env("GOOGLE_CUSTOMER_ID", "my_customer"),
		IdentityStoreID:         os.Getenv("IDENTITY_STORE_ID"),
		Region:                  env("AWS_REGION", os.Getenv("AWS_DEFAULT_REGION")),
		StateBucket:             os.Getenv("STATE_BUCKET"),
		StateKey:                env("STATE_KEY", "state.json"),
		ManagedGroupPrefix:      os.Getenv("MANAGED_GROUP_PREFIX"),
		DryRun:                  envBool("DRY_RUN"),
		PruneUsers:              envBool("PRUNE_USERS"),
		RevokerFunction:         strings.TrimSpace(os.Getenv("REVOKER_FUNCTION")),
	}

	if c.RevokerFunction != "" {
		on, err := parseRevokeOn(env("REVOKE_ON", DefaultRevokeOn))
		if err != nil {
			return c, err
		}
		c.RevokeOn = on
		c.RevokeMaxPerRun = DefaultRevokeMaxPerRun
		if raw := strings.TrimSpace(os.Getenv("REVOKE_MAX_PER_RUN")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				return c, fmt.Errorf("REVOKE_MAX_PER_RUN must be a positive integer, got %q", raw)
			}
			c.RevokeMaxPerRun = n
		}
	}

	if raw := os.Getenv("GOOGLE_CREDENTIALS"); raw != "" {
		c.GoogleCredentialsJSON = []byte(raw)
	} else if path := os.Getenv("GOOGLE_CREDENTIALS_FILE"); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-supplied config path, not untrusted input
		if err != nil {
			return c, fmt.Errorf("reading GOOGLE_CREDENTIALS_FILE: %w", err)
		}
		c.GoogleCredentialsJSON = b
	}

	return c, nil
}

// Validate checks that the configuration is internally consistent. Call it after the
// caller has resolved any Secrets Manager references.
func (c Config) Validate() error {
	var missing []string
	if c.Region == "" {
		missing = append(missing, "AWS_REGION")
	}
	if len(c.GoogleCredentialsJSON) == 0 {
		missing = append(missing, "GOOGLE_CREDENTIALS / GOOGLE_CREDENTIALS_FILE / GOOGLE_CREDENTIALS_SECRET")
	}
	if c.GoogleAdminEmail == "" {
		missing = append(missing, "GOOGLE_ADMIN_EMAIL")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required configuration: %s", strings.Join(missing, ", "))
	}
	if c.RevokerFunction != "" && c.StateBucket == "" {
		return fmt.Errorf("REVOKER_FUNCTION needs STATE_BUCKET: failed revocations are kept in the state file for the next run")
	}
	return nil
}

// RevokerConfig is the revoker Lambda's configuration.
type RevokerConfig struct {
	Region           string
	SCPArn           string // REVOKE_SCP_ARN: deny-list service control policy (ARN or p-... id)
	ManagedPolicyARN string // REVOKE_MANAGED_POLICY_ARN: deny-list customer managed policy
	// Hold is REVOKE_HOLD_HOURS: how long a user stays denied. Zero ("auto", the
	// default) derives it from the longest permission set session duration.
	Hold            time.Duration
	IdentityStoreID string // IDENTITY_STORE_ID: picks the Identity Center instance in auto mode
	DryRun          bool
}

// LoadRevokerFromEnv reads the revoker configuration from the environment.
func LoadRevokerFromEnv() (RevokerConfig, error) {
	c := RevokerConfig{
		Region:           env("AWS_REGION", os.Getenv("AWS_DEFAULT_REGION")),
		SCPArn:           strings.TrimSpace(os.Getenv("REVOKE_SCP_ARN")),
		ManagedPolicyARN: strings.TrimSpace(os.Getenv("REVOKE_MANAGED_POLICY_ARN")),
		IdentityStoreID:  strings.TrimSpace(os.Getenv("IDENTITY_STORE_ID")),
		DryRun:           envBool("DRY_RUN"),
	}
	if raw := strings.TrimSpace(os.Getenv("REVOKE_HOLD_HOURS")); raw != "" && !strings.EqualFold(raw, "auto") {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return c, fmt.Errorf("REVOKE_HOLD_HOURS must be \"auto\" or a positive integer, got %q", raw)
		}
		c.Hold = time.Duration(n) * time.Hour
	}
	if c.Region == "" {
		return c, fmt.Errorf("missing required configuration: AWS_REGION")
	}
	return c, nil
}
