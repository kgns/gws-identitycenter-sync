package revoke

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
)

const (
	// MaxSessionDuration is the longest session duration IAM Identity Center allows for
	// a permission set.
	MaxSessionDuration = 12 * time.Hour
	// HoldMargin is added to the longest permission set session duration in auto mode.
	HoldMargin = time.Hour
	// FallbackHold is used in auto mode when the session durations cannot be read: it
	// covers the longest session any permission set can have.
	FallbackHold = MaxSessionDuration + HoldMargin
)

// SSOAdminAPI is the subset of the SSO Admin client used to read permission set session
// durations.
type SSOAdminAPI interface {
	ListInstances(context.Context, *ssoadmin.ListInstancesInput, ...func(*ssoadmin.Options)) (*ssoadmin.ListInstancesOutput, error)
	ListPermissionSets(context.Context, *ssoadmin.ListPermissionSetsInput, ...func(*ssoadmin.Options)) (*ssoadmin.ListPermissionSetsOutput, error)
	DescribePermissionSet(context.Context, *ssoadmin.DescribePermissionSetInput, ...func(*ssoadmin.Options)) (*ssoadmin.DescribePermissionSetOutput, error)
}

// SessionHold derives the hold period from the permission sets: the longest session
// duration plus HoldMargin. A user removed from the deny list after that long can hold
// no role session created before they were added.
type SessionHold struct {
	api             SSOAdminAPI
	identityStoreID string // picks the instance when the account has more than one
	instanceARN     string // resolved on first use
}

func NewSessionHold(api SSOAdminAPI, identityStoreID string) *SessionHold {
	return &SessionHold{api: api, identityStoreID: identityStoreID}
}

// Hold returns the longest permission set session duration plus HoldMargin.
func (h *SessionHold) Hold(ctx context.Context) (time.Duration, error) {
	if h.instanceARN == "" {
		arn, err := h.resolveInstance(ctx)
		if err != nil {
			return 0, err
		}
		h.instanceARN = arn
	}

	var longest time.Duration
	count := 0
	p := ssoadmin.NewListPermissionSetsPaginator(h.api, &ssoadmin.ListPermissionSetsInput{InstanceArn: &h.instanceARN})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return 0, fmt.Errorf("ListPermissionSets: %w", err)
		}
		for _, psARN := range page.PermissionSets {
			out, err := h.api.DescribePermissionSet(ctx, &ssoadmin.DescribePermissionSetInput{
				InstanceArn:      &h.instanceARN,
				PermissionSetArn: aws.String(psARN),
			})
			if err != nil {
				return 0, fmt.Errorf("DescribePermissionSet %s: %w", psARN, err)
			}
			if out.PermissionSet == nil {
				return 0, fmt.Errorf("DescribePermissionSet %s returned no permission set", psARN)
			}
			// A permission set without a session duration uses the 1-hour default.
			d := time.Hour
			if raw := aws.ToString(out.PermissionSet.SessionDuration); raw != "" {
				if d, err = parseISODuration(raw); err != nil {
					return 0, fmt.Errorf("permission set %s: %w", psARN, err)
				}
			}
			longest = max(longest, d)
			count++
		}
	}
	if count == 0 {
		return 0, errors.New("no permission sets found")
	}
	return longest + HoldMargin, nil
}

func (h *SessionHold) resolveInstance(ctx context.Context) (string, error) {
	var arns []string
	p := ssoadmin.NewListInstancesPaginator(h.api, &ssoadmin.ListInstancesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return "", fmt.Errorf("ListInstances: %w", err)
		}
		for _, in := range page.Instances {
			if h.identityStoreID != "" && aws.ToString(in.IdentityStoreId) != h.identityStoreID {
				continue
			}
			arns = append(arns, aws.ToString(in.InstanceArn))
		}
	}
	switch len(arns) {
	case 0:
		return "", errors.New("no matching IAM Identity Center instance found")
	case 1:
		return arns[0], nil
	default:
		return "", fmt.Errorf("found %d Identity Center instances; set IDENTITY_STORE_ID to pick one", len(arns))
	}
}

// isoDuration matches the ISO 8601 time-only durations Identity Center uses (PT12H,
// PT1H30M). Day and longer designators are not valid session durations.
var isoDuration = regexp.MustCompile(`^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$`)

func parseISODuration(s string) (time.Duration, error) {
	m := isoDuration.FindStringSubmatch(s)
	if m == nil || s == "PT" {
		return 0, fmt.Errorf("unsupported session duration %q", s)
	}
	var d time.Duration
	for i, unit := range []time.Duration{time.Hour, time.Minute, time.Second} {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return 0, fmt.Errorf("unsupported session duration %q", s)
		}
		d += time.Duration(n) * unit
	}
	return d, nil
}
