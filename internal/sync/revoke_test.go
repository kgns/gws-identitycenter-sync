package sync

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
	"github.com/kgns/gws-identitycenter-sync/internal/revoke"
	"github.com/kgns/gws-identitycenter-sync/internal/state"
)

type fakeRevoker struct {
	calls [][]revoke.User
	err   error
}

func (f *fakeRevoker) Revoke(_ context.Context, users []revoke.User) error {
	f.calls = append(f.calls, users)
	return f.err
}

func (f *fakeRevoker) revoked() []string {
	var out []string
	for _, c := range f.calls {
		for _, u := range c {
			out = append(out, u.UserID+"/"+u.Reason)
		}
	}
	return out
}

// fakeStatus answers directory lookups by Google id or email.
type fakeStatus struct {
	status  map[string]model.UserStatus
	err     map[string]error
	lookups []string
}

func (f *fakeStatus) UserStatus(_ context.Context, key string) (model.UserStatus, error) {
	f.lookups = append(f.lookups, key)
	if err := f.err[key]; err != nil {
		return "", err
	}
	if s, ok := f.status[key]; ok {
		return s, nil
	}
	return model.StatusActive, nil
}

var defaultOn = map[model.UserStatus]bool{model.StatusDeleted: true, model.StatusSuspended: true, model.StatusArchived: true}

// teamFixture: alice stays, bob and dave left iam-team in Google.
func teamFixture() (model.Directory, fakeDesired) {
	current := dirWith(
		[]model.User{
			{PrimaryEmail: "alice@x.com", ICUserID: "u-alice"},
			{PrimaryEmail: "bob@x.com", ICUserID: "u-bob"},
			{PrimaryEmail: "dave@x.com", ICUserID: "u-dave"},
			{PrimaryEmail: "erin@x.com", ICUserID: "u-erin"}, // in no synced group
		},
		[]model.Group{
			{DisplayName: "iam-team", ICGroupID: "g1", MemberKeys: []string{"alice@x.com", "bob@x.com", "dave@x.com"}},
			{DisplayName: "break-glass", ICGroupID: "g9", MemberKeys: []string{"erin@x.com"}},
		},
	)
	desired := fakeDesired{dir: dirWith(
		[]model.User{{PrimaryEmail: "alice@x.com"}},
		[]model.Group{{DisplayName: "iam-team", MemberKeys: []string{"alice@x.com"}}},
	)}
	return current, desired
}

func newRevokingEngine(desired DesiredSource, tgt Target, store state.Store, rev Revoker, status StatusSource, dryRun bool) *Engine {
	return NewEngine(desired, tgt, store, "iam-", true, dryRun, newLogger()).WithRevocation(Revocation{
		Revoker: rev, Status: status, On: defaultOn, MaxPerRun: 10,
	})
}

func TestRevokeDeletedUserThenPrune(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	store := &fakeStore{prev: state.New()}
	rev := &fakeRevoker{}
	status := &fakeStatus{status: map[string]model.UserStatus{"bob@x.com": model.StatusDeleted}} // dave is active

	st, err := newRevokingEngine(desired, tgt, store, rev, status, false).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := rev.revoked(); len(rev.calls) != 1 || len(got) != 1 || got[0] != "u-bob/deleted" {
		t.Fatalf("only bob should be revoked, in one call: %v", got)
	}
	if st.UsersRevoked != 1 {
		t.Fatalf("stats: %+v", st)
	}
	// Dave only left the group (active in Google): pruned as before, sessions untouched.
	// Erin is in no synced or managed group: never looked up.
	if strings.Join(status.lookups, ",") != "bob@x.com,dave@x.com" {
		t.Fatalf("unexpected lookups: %v", status.lookups)
	}
	if len(tgt.deletedUsers) != 2 {
		t.Fatalf("bob and dave should both be pruned: %v", tgt.deletedUsers)
	}
	if len(store.saved.Pending) != 0 {
		t.Fatalf("nothing should be pending: %v", store.saved.Pending)
	}
}

func TestRevokeUsesGoogleIDFromState(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	prev := state.New()
	prev.Users["G-BOB"] = state.UserRecord{ICUserID: "u-bob", Email: "bob@x.com"}
	store := &fakeStore{prev: prev}
	rev := &fakeRevoker{}
	status := &fakeStatus{status: map[string]model.UserStatus{"G-BOB": model.StatusSuspended}}

	if _, err := newRevokingEngine(desired, tgt, store, rev, status, false).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rev.revoked(); len(got) != 1 || got[0] != "u-bob/suspended" {
		t.Fatalf("bob should be looked up by Google id and revoked: %v (lookups %v)", got, status.lookups)
	}
}

func TestRevokeFailureDefersDeletionAndRetries(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	store := &fakeStore{prev: state.New()}
	rev := &fakeRevoker{err: errors.New("revoker throttled")}
	status := &fakeStatus{status: map[string]model.UserStatus{"bob@x.com": model.StatusDeleted}}

	st, err := newRevokingEngine(desired, tgt, store, rev, status, false).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Errors == 0 {
		t.Fatal("a failed revocation must count as an error")
	}
	for _, d := range tgt.deletedUsers {
		if d == "bob@x.com" {
			t.Fatal("bob must not be deleted before his sessions are revoked")
		}
	}
	if _, ok := store.saved.Pending["u-bob"]; !ok {
		t.Fatalf("bob must be kept pending: %v", store.saved.Pending)
	}
	// His membership still goes: it is what stops new role sessions.
	if !contains(tgt.removed, "iam-team/bob@x.com") {
		t.Fatalf("bob's membership should be removed: %v", tgt.removed)
	}

	// Next run: bob has no memberships any more and is found through the pending list.
	next := dirWith(
		[]model.User{{PrimaryEmail: "alice@x.com", ICUserID: "u-alice"}, {PrimaryEmail: "bob@x.com", ICUserID: "u-bob"}},
		[]model.Group{{DisplayName: "iam-team", ICGroupID: "g1", MemberKeys: []string{"alice@x.com"}}},
	)
	tgt2 := &fakeTarget{current: next}
	store2 := &fakeStore{prev: store.saved}
	rev2 := &fakeRevoker{}
	st, err = newRevokingEngine(desired, tgt2, store2, rev2, status, false).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := rev2.revoked(); len(got) != 1 || got[0] != "u-bob/deleted" {
		t.Fatalf("bob should be revoked on the retry: %v", got)
	}
	if !contains(tgt2.deletedUsers, "bob@x.com") {
		t.Fatalf("bob should be pruned once revoked: %v", tgt2.deletedUsers)
	}
	if len(store2.saved.Pending) != 0 || st.Errors != 0 {
		t.Fatalf("pending should be cleared: %v %+v", store2.saved.Pending, st)
	}
}

func TestLookupFailureDefersDeletion(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	store := &fakeStore{prev: state.New()}
	rev := &fakeRevoker{}
	status := &fakeStatus{err: map[string]error{"bob@x.com": errors.New("google 500")}}

	st, err := newRevokingEngine(desired, tgt, store, rev, status, false).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Errors == 0 || contains(tgt.deletedUsers, "bob@x.com") {
		t.Fatalf("bob's deletion must wait for a successful lookup: %+v %v", st, tgt.deletedUsers)
	}
	if _, ok := store.saved.Pending["u-bob"]; !ok {
		t.Fatalf("bob must be kept pending: %v", store.saved.Pending)
	}
	if !contains(tgt.deletedUsers, "dave@x.com") {
		t.Fatalf("dave's lookup worked; he is pruned as usual: %v", tgt.deletedUsers)
	}
}

func TestPendingKeepsDetectionTime(t *testing.T) {
	_, desired := teamFixture()
	detected := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	prev := state.New()
	prev.Pending["u-bob"] = state.PendingRecord{Email: "bob@x.com", DetectedAt: detected}
	tgt := &fakeTarget{current: dirWith([]model.User{{PrimaryEmail: "alice@x.com", ICUserID: "u-alice"}}, nil)}
	store := &fakeStore{prev: prev}
	status := &fakeStatus{err: map[string]error{"bob@x.com": errors.New("google 500")}}

	if _, err := newRevokingEngine(desired, tgt, store, &fakeRevoker{}, status, false).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := store.saved.Pending["u-bob"].DetectedAt; !got.Equal(detected) {
		t.Fatalf("detection time should be kept across retries: %v", got)
	}
}

func TestPendingDroppedWhenUserReturns(t *testing.T) {
	_, desired := teamFixture()
	prev := state.New()
	prev.Pending["u-alice"] = state.PendingRecord{Email: "alice@x.com"}
	tgt := &fakeTarget{current: dirWith(
		[]model.User{{PrimaryEmail: "alice@x.com", ICUserID: "u-alice"}},
		[]model.Group{{DisplayName: "iam-team", ICGroupID: "g1", MemberKeys: []string{"alice@x.com"}}},
	)}
	store := &fakeStore{prev: prev}
	rev := &fakeRevoker{}

	if _, err := newRevokingEngine(desired, tgt, store, rev, &fakeStatus{}, false).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rev.calls) != 0 || len(store.saved.Pending) != 0 {
		t.Fatalf("a returning user must not be revoked or kept pending: %v %v", rev.calls, store.saved.Pending)
	}
}

func TestMaxPerRunStopsBeforeMemberships(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	store := &fakeStore{prev: state.New()}
	rev := &fakeRevoker{}
	status := &fakeStatus{status: map[string]model.UserStatus{"bob@x.com": model.StatusDeleted, "dave@x.com": model.StatusDeleted}}

	eng := NewEngine(desired, tgt, store, "iam-", true, false, newLogger()).WithRevocation(Revocation{
		Revoker: rev, Status: status, On: defaultOn, MaxPerRun: 1,
	})
	_, err := eng.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "REVOKE_MAX_PER_RUN") {
		t.Fatalf("expected the limit error, got %v", err)
	}
	if len(rev.calls) != 0 || len(tgt.removed) != 0 || len(tgt.deletedUsers) != 0 {
		t.Fatalf("nothing may be revoked, removed or deleted: rev=%v removed=%v deleted=%v", rev.calls, tgt.removed, tgt.deletedUsers)
	}
}

func TestRevokeOnRemoved(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	rev := &fakeRevoker{}
	on := map[model.UserStatus]bool{model.StatusDeleted: true, model.StatusActive: true}

	eng := NewEngine(desired, tgt, &fakeStore{prev: state.New()}, "iam-", true, false, newLogger()).WithRevocation(Revocation{
		Revoker: rev, Status: &fakeStatus{}, On: on, MaxPerRun: 10,
	})
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rev.revoked(); len(got) != 2 || got[0] != "u-bob/removed" || got[1] != "u-dave/removed" {
		t.Fatalf("with removed in REVOKE_ON, users who only left the groups are revoked: %v", got)
	}
}

func TestRevokeDryRun(t *testing.T) {
	current, desired := teamFixture()
	tgt := &fakeTarget{current: current}
	rev := &fakeRevoker{}
	status := &fakeStatus{status: map[string]model.UserStatus{"bob@x.com": model.StatusDeleted}}

	st, err := newRevokingEngine(desired, tgt, &fakeStore{prev: state.New()}, rev, status, true).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rev.calls) != 0 || st.UsersRevoked != 0 {
		t.Fatalf("dry run must not call the revoker: %v %+v", rev.calls, st)
	}
}

func TestRevokeDeletedGroupMembers(t *testing.T) {
	// iam-old was deleted in Google: its members are candidates too.
	current := dirWith(
		[]model.User{{PrimaryEmail: "carol@x.com", ICUserID: "u-carol"}},
		[]model.Group{{DisplayName: "iam-old", ICGroupID: "g2", MemberKeys: []string{"carol@x.com"}}},
	)
	tgt := &fakeTarget{current: current}
	rev := &fakeRevoker{}
	status := &fakeStatus{status: map[string]model.UserStatus{"carol@x.com": model.StatusArchived}}

	if _, err := newRevokingEngine(fakeDesired{dir: model.NewDirectory()}, tgt, &fakeStore{prev: state.New()}, rev, status, false).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rev.revoked(); len(got) != 1 || got[0] != "u-carol/archived" {
		t.Fatalf("carol should be revoked: %v", got)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
