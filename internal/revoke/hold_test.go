package revoke

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/ssoadmin/types"
)

type fakeSSO struct {
	instances   []ssotypes.InstanceMetadata
	durations   map[string]string // permission set ARN -> SessionDuration ("" = unset)
	pageSize    int
	describeErr error
	listCalls   int
}

func (f *fakeSSO) ListInstances(_ context.Context, _ *ssoadmin.ListInstancesInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListInstancesOutput, error) {
	return &ssoadmin.ListInstancesOutput{Instances: f.instances}, nil
}

// ListPermissionSets pages through the permission sets in sorted order, pageSize at a time.
func (f *fakeSSO) ListPermissionSets(_ context.Context, in *ssoadmin.ListPermissionSetsInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListPermissionSetsOutput, error) {
	f.listCalls++
	if aws.ToString(in.InstanceArn) != "arn:aws:sso:::instance/ssoins-main" {
		return nil, errors.New("wrong instance")
	}
	arns := []string{}
	for arn := range f.durations {
		arns = append(arns, arn)
	}
	sort.Strings(arns)
	start := 0
	if in.NextToken != nil {
		for i, a := range arns {
			if a == *in.NextToken {
				start = i
			}
		}
	}
	end := min(start+f.pageSize, len(arns))
	out := &ssoadmin.ListPermissionSetsOutput{PermissionSets: arns[start:end]}
	if end < len(arns) {
		out.NextToken = aws.String(arns[end])
	}
	return out, nil
}

func (f *fakeSSO) DescribePermissionSet(_ context.Context, in *ssoadmin.DescribePermissionSetInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.DescribePermissionSetOutput, error) {
	if f.describeErr != nil {
		return nil, f.describeErr
	}
	ps := &ssotypes.PermissionSet{PermissionSetArn: in.PermissionSetArn}
	if d := f.durations[aws.ToString(in.PermissionSetArn)]; d != "" {
		ps.SessionDuration = aws.String(d)
	}
	return &ssoadmin.DescribePermissionSetOutput{PermissionSet: ps}, nil
}

func mainInstance() []ssotypes.InstanceMetadata {
	return []ssotypes.InstanceMetadata{{InstanceArn: aws.String("arn:aws:sso:::instance/ssoins-main"), IdentityStoreId: aws.String("d-main")}}
}

func TestSessionHoldLongestPlusMargin(t *testing.T) {
	f := &fakeSSO{
		instances: mainInstance(),
		pageSize:  2,
		durations: map[string]string{"ps-a": "PT1H", "ps-b": "PT8H", "ps-c": "PT3H30M", "ps-d": ""},
	}
	h := NewSessionHold(f, "")
	got, err := h.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != 9*time.Hour {
		t.Fatalf("want PT8H + 1h margin across pages, got %s", got)
	}
	if f.listCalls != 2 {
		t.Fatalf("should page through all permission sets: %d calls", f.listCalls)
	}
}

func TestSessionHoldPicksInstanceByIdentityStore(t *testing.T) {
	f := &fakeSSO{
		instances: append(mainInstance(), ssotypes.InstanceMetadata{InstanceArn: aws.String("arn:aws:sso:::instance/ssoins-other"), IdentityStoreId: aws.String("d-other")}),
		pageSize:  10,
		durations: map[string]string{"ps-a": "PT12H"},
	}
	if _, err := NewSessionHold(f, "").Hold(context.Background()); err == nil {
		t.Fatal("two instances without an identity store id must be an error")
	}
	got, err := NewSessionHold(f, "d-main").Hold(context.Background())
	if err != nil || got != 13*time.Hour {
		t.Fatalf("want 13h from the d-main instance, got %s (%v)", got, err)
	}
}

func TestSessionHoldErrors(t *testing.T) {
	if _, err := NewSessionHold(&fakeSSO{instances: mainInstance(), pageSize: 10, durations: map[string]string{}}, "").Hold(context.Background()); err == nil {
		t.Error("no permission sets must be an error")
	}
	bad := &fakeSSO{instances: mainInstance(), pageSize: 10, durations: map[string]string{"ps-a": "P1D"}}
	if _, err := NewSessionHold(bad, "").Hold(context.Background()); err == nil {
		t.Error("an unparseable duration must be an error")
	}
	failing := &fakeSSO{instances: mainInstance(), pageSize: 10, durations: map[string]string{"ps-a": "PT1H"}, describeErr: errors.New("AccessDenied")}
	if _, err := NewSessionHold(failing, "").Hold(context.Background()); err == nil {
		t.Error("a failed describe must be an error")
	}
}

func TestParseISODuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"PT1H": time.Hour, "PT12H": 12 * time.Hour, "PT1H30M": 90 * time.Minute, "PT90M": 90 * time.Minute, "PT3600S": time.Hour,
	} {
		if got, err := parseISODuration(in); err != nil || got != want {
			t.Errorf("%s: want %s, got %s (%v)", in, want, got, err)
		}
	}
	for _, in := range []string{"", "PT", "P1D", "1H", "PT1.5H"} {
		if _, err := parseISODuration(in); err == nil {
			t.Errorf("%q should be rejected", in)
		}
	}
}

type fixedHold struct {
	d   time.Duration
	err error
}

func (f fixedHold) Hold(context.Context) (time.Duration, error) { return f.d, f.err }

func TestServiceUsesDerivedHold(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc, err := NewService(org, nil, Config{SCPID: "p-abc", HoldSource: fixedHold{d: 3 * time.Hour}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return now }

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	// Added in the 09:00 hour with a 3h hold: kept until 13:00, gone after.
	now = time.Date(2026, 12, 10, 13, 0, 0, 0, time.UTC)
	resp, err := svc.Revoke(context.Background(), Request{})
	if err != nil || resp.Expired != 0 || resp.HoldHours != 3 {
		t.Fatalf("alice must still be held at 13:00: %+v %v", resp, err)
	}
	now = now.Add(time.Minute)
	resp, err = svc.Revoke(context.Background(), Request{})
	if err != nil || resp.Expired != 1 {
		t.Fatalf("alice should expire after 13:00: %+v %v", resp, err)
	}
}

func TestServiceFallsBackWhenHoldUnknown(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc, err := NewService(org, nil, Config{SCPID: "p-abc", HoldSource: fixedHold{err: errors.New("AccessDenied")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return now }

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 12, 10, 23, 0, 0, 0, time.UTC) // 10:00 + 13h
	resp, err := svc.Revoke(context.Background(), Request{})
	if err != nil || resp.Expired != 0 || resp.HoldHours != FallbackHold.Hours() {
		t.Fatalf("the fallback must hold alice for 13h: %+v %v", resp, err)
	}
}

func TestNewServiceNeedsAHold(t *testing.T) {
	if _, err := NewService(&fakeOrg{}, nil, Config{SCPID: "p-abc"}, quietLogger()); err == nil {
		t.Fatal("no fixed hold and no hold source must be an error")
	}
}
