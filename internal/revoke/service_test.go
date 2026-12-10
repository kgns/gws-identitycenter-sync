package revoke

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
)

const (
	alice = "11111111-1111-1111-1111-111111111111"
	bob   = "9067a1b2c3-22222222-2222-2222-2222-222222222222"
	carol = "33333333-3333-3333-3333-333333333333"
)

// terraformPlaceholder is the placeholder as Terraform's jsonencode writes it: keys in
// alphabetical order, Action and Resource as plain strings.
const terraformPlaceholder = `{"Statement":[{"Action":"*","Condition":{"StringEquals":{"identitystore:userId":"none"}},"Effect":"Deny","Resource":"*","Sid":"GwsSyncRevokePlaceholder"}],"Version":"2012-10-17"}`

type fakeOrg struct {
	content string
	updates int
	failGet error
}

func (f *fakeOrg) DescribePolicy(_ context.Context, in *organizations.DescribePolicyInput, _ ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	if f.failGet != nil {
		return nil, f.failGet
	}
	return &organizations.DescribePolicyOutput{Policy: &orgtypes.Policy{Content: aws.String(f.content)}}, nil
}

func (f *fakeOrg) UpdatePolicy(_ context.Context, in *organizations.UpdatePolicyInput, _ ...func(*organizations.Options)) (*organizations.UpdatePolicyOutput, error) {
	f.content = aws.ToString(in.Content)
	f.updates++
	return &organizations.UpdatePolicyOutput{}, nil
}

type fakeVersion struct {
	id      string
	doc     string
	created time.Time
}

type fakeIAM struct {
	versions   []fakeVersion
	defaultID  string
	next       int
	deleted    []string
	createFail error
}

func newFakeIAM(doc string) *fakeIAM {
	f := &fakeIAM{}
	f.add(doc)
	return f
}

func (f *fakeIAM) add(doc string) {
	f.next++
	id := fmt.Sprintf("v%d", f.next)
	f.versions = append(f.versions, fakeVersion{id: id, doc: doc, created: time.Unix(int64(f.next), 0)})
	f.defaultID = id
}

func (f *fakeIAM) current() string {
	for _, v := range f.versions {
		if v.id == f.defaultID {
			return v.doc
		}
	}
	return ""
}

func (f *fakeIAM) GetPolicy(_ context.Context, _ *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	return &iam.GetPolicyOutput{Policy: &iamtypes.Policy{DefaultVersionId: aws.String(f.defaultID)}}, nil
}

func (f *fakeIAM) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	for _, v := range f.versions {
		if v.id == aws.ToString(in.VersionId) {
			// IAM returns the document URL-encoded.
			return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: aws.String(url.PathEscape(v.doc))}}, nil
		}
	}
	return nil, errors.New("no such version")
}

func (f *fakeIAM) ListPolicyVersions(_ context.Context, _ *iam.ListPolicyVersionsInput, _ ...func(*iam.Options)) (*iam.ListPolicyVersionsOutput, error) {
	out := &iam.ListPolicyVersionsOutput{}
	for _, v := range f.versions {
		out.Versions = append(out.Versions, iamtypes.PolicyVersion{
			VersionId: aws.String(v.id), IsDefaultVersion: v.id == f.defaultID, CreateDate: aws.Time(v.created),
		})
	}
	return out, nil
}

func (f *fakeIAM) CreatePolicyVersion(_ context.Context, in *iam.CreatePolicyVersionInput, _ ...func(*iam.Options)) (*iam.CreatePolicyVersionOutput, error) {
	if f.createFail != nil {
		return nil, f.createFail
	}
	if len(f.versions) >= maxPolicyVersions {
		return nil, errors.New("LimitExceeded: too many versions")
	}
	f.add(aws.ToString(in.PolicyDocument))
	return &iam.CreatePolicyVersionOutput{}, nil
}

func (f *fakeIAM) DeletePolicyVersion(_ context.Context, in *iam.DeletePolicyVersionInput, _ ...func(*iam.Options)) (*iam.DeletePolicyVersionOutput, error) {
	id := aws.ToString(in.VersionId)
	if id == f.defaultID {
		return nil, errors.New("cannot delete the default version")
	}
	for i, v := range f.versions {
		if v.id == id {
			f.versions = append(f.versions[:i], f.versions[i+1:]...)
			f.deleted = append(f.deleted, id)
			return &iam.DeletePolicyVersionOutput{}, nil
		}
	}
	return nil, errors.New("no such version")
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestService(t *testing.T, org *fakeOrg, iamAPI *fakeIAM, now *time.Time) *Service {
	t.Helper()
	cfg := Config{Hold: 13 * time.Hour}
	if org != nil {
		cfg.SCPID = "arn:aws:organizations::123456789012:policy/o-abc/service_control_policy/p-abc123"
	}
	if iamAPI != nil {
		cfg.ManagedPolicyARN = "arn:aws:iam::123456789012:policy/gws-sync-revoke"
	}
	svc, err := NewService(org, iamAPI, cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return *now }
	return svc
}

// denied returns the user ids a document denies, by statement Sid.
func denied(t *testing.T, doc string) map[string][]string {
	t.Helper()
	d, err := parseDocument(doc)
	if err != nil {
		t.Fatalf("parse %s: %v", doc, err)
	}
	out := map[string][]string{}
	for id, h := range d.entries {
		sid := SidPrefix + h.Format(hourLayout)
		out[sid] = append(out[sid], id)
	}
	return out
}

func TestPlaceholderAdoptedWithoutRewrite(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	pol := newFakeIAM(terraformPlaceholder)
	svc := newTestService(t, org, pol, &now)

	resp, err := svc.Revoke(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Updated || org.updates != 0 || len(pol.versions) != 1 {
		t.Fatalf("an empty request on the placeholder must not write: %+v org=%d iam=%d", resp, org.updates, len(pol.versions))
	}
	if PlaceholderDocument() == "" || !strings.Contains(PlaceholderDocument(), PlaceholderSid) {
		t.Fatalf("unexpected placeholder: %s", PlaceholderDocument())
	}
}

func TestAddWritesBothPolicies(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	pol := newFakeIAM(terraformPlaceholder)
	svc := newTestService(t, org, pol, &now)

	resp, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice, Email: "alice@x.com", Reason: "deleted"}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Added != 1 || resp.Denied != 1 || !resp.Updated {
		t.Fatalf("unexpected response: %+v", resp)
	}
	want := SidPrefix + "2026121009"
	for name, doc := range map[string]string{"scp": org.content, "iam": pol.current()} {
		got := denied(t, doc)
		if len(got) != 1 || len(got[want]) != 1 || got[want][0] != alice {
			t.Fatalf("%s: want alice under %s, got %v (%s)", name, want, got, doc)
		}
		if strings.Contains(doc, PlaceholderSid) {
			t.Fatalf("%s: placeholder must go once a user is denied: %s", name, doc)
		}
	}

	// The same request again changes nothing.
	org.updates = 0
	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	if org.updates != 0 || len(pol.versions) != 2 {
		t.Fatalf("repeat request in the same hour must not write: org=%d iam versions=%d", org.updates, len(pol.versions))
	}
}

func TestExpiryAfterHoldPeriod(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 59, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc := newTestService(t, org, nil, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: bob}}}); err != nil {
		t.Fatal(err)
	}

	// Alice was added in the 09:00 hour: held until 10:00 + 13h = 23:00.
	now = time.Date(2026, 12, 10, 23, 0, 0, 0, time.UTC)
	resp, err := svc.Revoke(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Expired != 0 || resp.Denied != 2 {
		t.Fatalf("nothing may expire at exactly the end of the hold: %+v", resp)
	}

	now = now.Add(time.Minute)
	resp, err = svc.Revoke(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Expired != 1 || resp.Denied != 1 || !resp.Updated {
		t.Fatalf("alice should expire: %+v", resp)
	}
	got := denied(t, org.content)
	if len(got) != 1 || got[SidPrefix+"2026121010"][0] != bob {
		t.Fatalf("only bob should remain: %v", got)
	}

	// Once bob expires too, the placeholder comes back.
	now = now.Add(2 * time.Hour)
	if _, err := svc.Revoke(context.Background(), Request{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(org.content, PlaceholderSid) {
		t.Fatalf("empty list must render the placeholder: %s", org.content)
	}
}

func TestReAddRefreshesHold(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc := newTestService(t, org, nil, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Hour)
	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	got := denied(t, org.content)
	if len(got) != 1 || got[SidPrefix+"2026121014"][0] != alice {
		t.Fatalf("alice should move to the 14:00 bucket: %v", got)
	}
}

func TestUnionOfDivergedPolicies(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	scpDoc, _ := render(entries{alice: now.Add(-time.Hour)}, nil)
	iamDoc, _ := render(entries{carol: now.Add(-2 * time.Hour)}, nil)
	org := &fakeOrg{content: scpDoc}
	pol := newFakeIAM(iamDoc)
	svc := newTestService(t, org, pol, &now)

	resp, err := svc.Revoke(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Denied != 2 {
		t.Fatalf("both policies should end up with both users: %+v", resp)
	}
	if org.content != pol.current() {
		t.Fatalf("policies should converge:\nscp %s\niam %s", org.content, pol.current())
	}
}

func TestForeignStatementsPreserved(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	doc := `{"Version":"2012-10-17","Statement":{"Sid":"Other","Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}}`
	org := &fakeOrg{content: doc}
	svc := newTestService(t, org, nil, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	var p struct {
		Statement []map[string]any `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(org.content), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Statement) != 2 || p.Statement[0]["Sid"] != "Other" || p.Statement[0]["Action"] != "s3:DeleteBucket" {
		t.Fatalf("foreign statement must be kept first and unchanged: %s", org.content)
	}
}

func TestMalformedOwnedStatementRejected(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: `{"Version":"2012-10-17","Statement":[{"Sid":"GwsSyncRevokeManual","Effect":"Deny","Action":"*","Resource":"*"}]}`}
	svc := newTestService(t, org, nil, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err == nil {
		t.Fatal("a statement under the owned Sid prefix that is not an hour bucket must be an error")
	}
	if org.updates != 0 {
		t.Fatal("nothing may be written after a parse error")
	}
}

func TestInvalidUserIDRejected(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc := newTestService(t, org, nil, &now)

	for _, id := range []string{"", "alice@x.com", `"*"`, alice + "x"} {
		if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: id}}}); err == nil {
			t.Fatalf("user id %q must be rejected", id)
		}
	}
	if org.updates != 0 {
		t.Fatal("nothing may be written for an invalid request")
	}
}

func TestSizeLimitCheckedBeforeAnyWrite(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	pol := newFakeIAM(terraformPlaceholder)
	svc := newTestService(t, org, pol, &now)

	var users []User
	for i := range 200 {
		users = append(users, User{UserID: fmt.Sprintf("%08x-0000-0000-0000-000000000000", i)})
	}
	_, err := svc.Revoke(context.Background(), Request{Users: users})
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected a size limit error, got %v", err)
	}
	if org.updates != 0 || len(pol.versions) != 1 {
		t.Fatal("no policy may be written when any would exceed its limit")
	}
}

func TestManagedPolicyVersionRotation(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	pol := newFakeIAM(terraformPlaceholder)
	for range maxPolicyVersions - 1 {
		pol.add(terraformPlaceholder)
	}
	svc := newTestService(t, nil, pol, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	if len(pol.deleted) != 1 || pol.deleted[0] != "v1" {
		t.Fatalf("the oldest non-default version should be deleted: %v", pol.deleted)
	}
	if got := denied(t, pol.current()); len(got) != 1 {
		t.Fatalf("new default version should deny alice: %s", pol.current())
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	svc := newTestService(t, org, nil, &now)
	svc.dryRun = true

	resp, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Updated || org.updates != 0 || resp.Added != 1 {
		t.Fatalf("dry run must report but not write: %+v updates=%d", resp, org.updates)
	}
}

func TestSCPWrittenBeforeManagedPolicyFailure(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	org := &fakeOrg{content: terraformPlaceholder}
	pol := newFakeIAM(terraformPlaceholder)
	pol.createFail = errors.New("throttled")
	svc := newTestService(t, org, pol, &now)

	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err == nil {
		t.Fatal("a failed managed policy write must fail the request")
	}
	if org.updates != 1 {
		t.Fatal("the SCP should already be written")
	}

	// The retry reads the SCP (alice denied) and the old managed policy, and converges.
	pol.createFail = nil
	if _, err := svc.Revoke(context.Background(), Request{Users: []User{{UserID: alice}}}); err != nil {
		t.Fatal(err)
	}
	if org.content != pol.current() {
		t.Fatalf("policies should converge after the retry")
	}
}

func TestNewServiceValidation(t *testing.T) {
	if _, err := NewService(&fakeOrg{}, nil, Config{Hold: 13 * time.Hour}, quietLogger()); err == nil {
		t.Fatal("no policy configured must be an error")
	}
	if _, err := NewService(&fakeOrg{}, nil, Config{SCPID: "p-abc", Hold: 30 * time.Minute}, quietLogger()); err == nil {
		t.Fatal("a hold under one hour must be an error")
	}
	if got := SCPIDFromARN("arn:aws:organizations::123456789012:policy/o-abc/service_control_policy/p-abc123"); got != "p-abc123" {
		t.Fatalf("SCPIDFromARN: %s", got)
	}
	if got := SCPIDFromARN("p-abc123"); got != "p-abc123" {
		t.Fatalf("SCPIDFromARN on an id: %s", got)
	}
}
