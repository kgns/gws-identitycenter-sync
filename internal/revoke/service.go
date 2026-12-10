package revoke

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
)

const (
	// scpMaxChars is the AWS Organizations size limit for a service control policy.
	scpMaxChars = 5120
	// managedPolicyMaxChars is the IAM size limit for a customer managed policy
	// (whitespace excluded; rendered documents contain none outside strings).
	managedPolicyMaxChars = 6144
	// maxPolicyVersions is how many versions IAM keeps for a managed policy.
	maxPolicyVersions = 5
)

// OrganizationsAPI is the subset of the Organizations client used.
type OrganizationsAPI interface {
	DescribePolicy(context.Context, *organizations.DescribePolicyInput, ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
	UpdatePolicy(context.Context, *organizations.UpdatePolicyInput, ...func(*organizations.Options)) (*organizations.UpdatePolicyOutput, error)
}

// IAMAPI is the subset of the IAM client used.
type IAMAPI interface {
	GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	ListPolicyVersions(context.Context, *iam.ListPolicyVersionsInput, ...func(*iam.Options)) (*iam.ListPolicyVersionsOutput, error)
	CreatePolicyVersion(context.Context, *iam.CreatePolicyVersionInput, ...func(*iam.Options)) (*iam.CreatePolicyVersionOutput, error)
	DeletePolicyVersion(context.Context, *iam.DeletePolicyVersionInput, ...func(*iam.Options)) (*iam.DeletePolicyVersionOutput, error)
}

// target is one policy that holds the deny list.
type target interface {
	name() string
	maxChars() int
	read(ctx context.Context) (string, error)
	write(ctx context.Context, doc string) error
}

// HoldSource derives the hold period, for example from the permission sets' session
// durations (SessionHold).
type HoldSource interface {
	Hold(ctx context.Context) (time.Duration, error)
}

// Service maintains the deny list in its targets.
type Service struct {
	targets    []target
	hold       time.Duration // fixed hold period; 0 = ask holdSource
	holdSource HoldSource
	dryRun     bool
	log        *slog.Logger
	now        func() time.Time
}

// Config selects the policies to maintain and how long each user stays denied.
type Config struct {
	SCPID            string // service control policy id (p-...) or ARN; empty = none
	ManagedPolicyARN string // customer managed IAM policy ARN; empty = none
	// Hold is how long a user stays on the list after it was last added. Zero derives it
	// on every call from HoldSource, falling back to FallbackHold when that fails.
	Hold       time.Duration
	HoldSource HoldSource
	DryRun     bool
}

// NewService builds the service. At least one policy must be configured, and a fixed
// hold period must be at least an hour, the shortest IAM role session.
func NewService(org OrganizationsAPI, iamAPI IAMAPI, cfg Config, log *slog.Logger) (*Service, error) {
	s := &Service{hold: cfg.Hold, holdSource: cfg.HoldSource, dryRun: cfg.DryRun, log: log, now: time.Now}
	if id := SCPIDFromARN(cfg.SCPID); id != "" {
		s.targets = append(s.targets, &scpTarget{api: org, id: id})
	}
	if cfg.ManagedPolicyARN != "" {
		s.targets = append(s.targets, &managedPolicyTarget{api: iamAPI, arn: cfg.ManagedPolicyARN})
	}
	if len(s.targets) == 0 {
		return nil, errors.New("no deny-list policy configured: set REVOKE_SCP_ARN and/or REVOKE_MANAGED_POLICY_ARN")
	}
	switch {
	case cfg.Hold == 0 && cfg.HoldSource == nil:
		return nil, errors.New("no hold period: set a fixed hold or a hold source")
	case cfg.Hold != 0 && cfg.Hold < time.Hour:
		return nil, fmt.Errorf("hold period %s is shorter than the shortest IAM role session (1h)", cfg.Hold)
	}
	return s, nil
}

// holdPeriod returns the fixed hold period, or the derived one. A failed derivation
// falls back to FallbackHold, which is never shorter than a role session: expiring an
// entry late only keeps the list longer, expiring it early restores access.
func (s *Service) holdPeriod(ctx context.Context) time.Duration {
	if s.hold != 0 {
		return s.hold
	}
	d, err := s.holdSource.Hold(ctx)
	if err != nil {
		s.log.Warn("could not derive the hold period from the permission sets: using the fallback",
			"err", err, "fallback", FallbackHold.String())
		return FallbackHold
	}
	return d
}

// SCPIDFromARN returns the policy id from an Organizations policy ARN
// (arn:aws:organizations::<account>:policy/<org-id>/service_control_policy/<policy-id>),
// or the input unchanged when it is already an id.
func SCPIDFromARN(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "arn:") {
		return s[strings.LastIndex(s, "/")+1:]
	}
	return s
}

// Revoke adds the requested users to the deny list (refreshing their hold period if
// they are already on it), drops users whose hold period has ended, and rewrites every
// policy whose content changed. Size limits are checked for every policy before any is
// written. The service control policy is written first, because it covers the member
// accounts. The call is idempotent: a retry after a partial failure converges.
func (s *Service) Revoke(ctx context.Context, req Request) (Response, error) {
	var resp Response
	for _, u := range req.Users {
		if err := ValidateUserID(u.UserID); err != nil {
			return resp, err
		}
	}

	now := s.now().UTC()
	hour := now.Truncate(time.Hour)
	hold := s.holdPeriod(ctx)
	resp.HoldHours = hold.Hours()

	docs := make([]document, len(s.targets))
	merged := entries{}
	for i, t := range s.targets {
		raw, err := t.read(ctx)
		if err != nil {
			return resp, fmt.Errorf("read %s: %w", t.name(), err)
		}
		d, err := parseDocument(raw)
		if err != nil {
			return resp, fmt.Errorf("%s: %w", t.name(), err)
		}
		docs[i] = d
		// The policies normally agree; after a partially failed update the union
		// keeps every user denied until the next write brings them back in line.
		for id, h := range d.entries {
			if prev, ok := merged[id]; !ok || h.After(prev) {
				merged[id] = h
			}
		}
	}

	for id, h := range merged {
		if now.After(h.Add(time.Hour + hold)) {
			delete(merged, id)
			resp.Expired++
			s.log.Info("hold period ended: removing user from deny list", "user_id", id, "added_hour", h.Format(time.RFC3339))
		}
	}
	for _, u := range req.Users {
		merged[u.UserID] = hour
		resp.Added++
		s.log.Info("denying live sessions", "user_id", u.UserID, "email", u.Email, "reason", u.Reason, "dryRun", s.dryRun)
	}
	resp.Denied = len(merged)

	next := make([]string, len(s.targets))
	changed := make([]bool, len(s.targets))
	for i, t := range s.targets {
		doc, err := render(merged, docs[i].foreign)
		if err != nil {
			return resp, fmt.Errorf("render %s: %w", t.name(), err)
		}
		if len(doc) > t.maxChars() {
			return resp, fmt.Errorf("%s would be %d characters, over the %d limit, with %d users denied: shorten the hold period or remove users by hand",
				t.name(), len(doc), t.maxChars(), len(merged))
		}
		cur, err := render(docs[i].entries, docs[i].foreign)
		if err != nil {
			return resp, fmt.Errorf("render %s: %w", t.name(), err)
		}
		next[i], changed[i] = doc, doc != cur
	}

	for i, t := range s.targets {
		if !changed[i] {
			continue
		}
		s.log.Info("update deny-list policy", "policy", t.name(), "denied", len(merged), "dryRun", s.dryRun)
		if s.dryRun {
			continue
		}
		if err := t.write(ctx, next[i]); err != nil {
			return resp, fmt.Errorf("write %s: %w", t.name(), err)
		}
		resp.Updated = true
	}
	return resp, nil
}

// --- service control policy --------------------------------------------------------

type scpTarget struct {
	api OrganizationsAPI
	id  string
}

func (t *scpTarget) name() string  { return "service control policy " + t.id }
func (t *scpTarget) maxChars() int { return scpMaxChars }

func (t *scpTarget) read(ctx context.Context) (string, error) {
	out, err := t.api.DescribePolicy(ctx, &organizations.DescribePolicyInput{PolicyId: &t.id})
	if err != nil {
		return "", err
	}
	if out.Policy == nil {
		return "", errors.New("DescribePolicy returned no policy")
	}
	return aws.ToString(out.Policy.Content), nil
}

func (t *scpTarget) write(ctx context.Context, doc string) error {
	_, err := t.api.UpdatePolicy(ctx, &organizations.UpdatePolicyInput{PolicyId: &t.id, Content: &doc})
	return err
}

// --- customer managed IAM policy ---------------------------------------------------

type managedPolicyTarget struct {
	api IAMAPI
	arn string
}

func (t *managedPolicyTarget) name() string  { return "managed policy " + t.arn }
func (t *managedPolicyTarget) maxChars() int { return managedPolicyMaxChars }

func (t *managedPolicyTarget) read(ctx context.Context) (string, error) {
	p, err := t.api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: &t.arn})
	if err != nil {
		return "", err
	}
	if p.Policy == nil || p.Policy.DefaultVersionId == nil {
		return "", errors.New("GetPolicy returned no default version")
	}
	v, err := t.api.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: &t.arn, VersionId: p.Policy.DefaultVersionId})
	if err != nil {
		return "", err
	}
	if v.PolicyVersion == nil {
		return "", errors.New("GetPolicyVersion returned no version")
	}
	// IAM returns the document URL-encoded (RFC 3986).
	doc, err := url.PathUnescape(aws.ToString(v.PolicyVersion.Document))
	if err != nil {
		return "", fmt.Errorf("decode policy document: %w", err)
	}
	return doc, nil
}

// write publishes doc as the new default version, first deleting the oldest
// non-default version when IAM's version limit is reached.
func (t *managedPolicyTarget) write(ctx context.Context, doc string) error {
	out, err := t.api.ListPolicyVersions(ctx, &iam.ListPolicyVersionsInput{PolicyArn: &t.arn})
	if err != nil {
		return err
	}
	if len(out.Versions) >= maxPolicyVersions {
		old := out.Versions[:0:0]
		for _, v := range out.Versions {
			if !v.IsDefaultVersion {
				old = append(old, v)
			}
		}
		sort.Slice(old, func(i, j int) bool { return aws.ToTime(old[i].CreateDate).Before(aws.ToTime(old[j].CreateDate)) })
		if len(old) > 0 {
			if _, err := t.api.DeletePolicyVersion(ctx, &iam.DeletePolicyVersionInput{PolicyArn: &t.arn, VersionId: old[0].VersionId}); err != nil {
				return fmt.Errorf("delete oldest version %s: %w", aws.ToString(old[0].VersionId), err)
			}
		}
	}
	_, err = t.api.CreatePolicyVersion(ctx, &iam.CreatePolicyVersionInput{
		PolicyArn:      &t.arn,
		PolicyDocument: &doc,
		SetAsDefault:   true,
	})
	return err
}
