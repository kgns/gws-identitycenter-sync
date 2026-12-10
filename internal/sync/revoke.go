package sync

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
	"github.com/kgns/gws-identitycenter-sync/internal/revoke"
	"github.com/kgns/gws-identitycenter-sync/internal/state"
)

// Revoker denies the live AWS sessions of the given users. It must return an error
// unless every user is denied.
type Revoker interface {
	Revoke(ctx context.Context, users []revoke.User) error
}

// StatusSource reports a user's state in the source directory, by Google id or email.
type StatusSource interface {
	UserStatus(ctx context.Context, userKey string) (model.UserStatus, error)
}

// Revocation configures session revocation for users who leave the synced groups.
type Revocation struct {
	Revoker Revoker
	Status  StatusSource
	// On lists the directory states that trigger a revocation. model.StatusActive
	// means "left every synced group but still active in the directory".
	On map[model.UserStatus]bool
	// MaxPerRun stops the run, before any membership is removed, when more users than
	// this would be revoked at once: a sign of a bad directory read, not offboarding.
	MaxPerRun int
}

// WithRevocation enables session revocation. It needs a persistent state store, which
// keeps users whose revocation failed until a later run succeeds.
func (e *Engine) WithRevocation(r Revocation) *Engine {
	e.revocation = &r
	return e
}

// revocationPlan is what planRevocations decided for this run.
type revocationPlan struct {
	// held are users whose revocation is not done yet: their deletion waits.
	held map[string]bool
	// carried are users from earlier runs' pending list that are now revoked or need no
	// revocation, and can be pruned like any other departed managed user.
	carried map[string]bool
}

// planRevocations finds the Identity Center users who are members of a synced or managed
// group but are no longer desired, plus the users still pending from earlier runs. It
// checks each one against the directory and revokes those whose state is in
// Revocation.On, in one call. Users whose lookup or revocation fails go to next.Pending
// and their deletion is held back, so the next run retries them.
//
// It runs after users and groups are created or renamed and before memberships are
// reconciled, so desiredIDs is complete and the current memberships still show who is
// leaving. An error means the run must stop before removing memberships.
func (e *Engine) planRevocations(ctx context.Context, desired, current model.Directory, userID map[string]string, prev, next state.State, st *Stats, record func(error)) (revocationPlan, error) {
	plan := revocationPlan{held: map[string]bool{}, carried: map[string]bool{}}
	r := e.revocation

	desiredIDs := map[string]bool{}
	for _, id := range userID {
		if id != "" {
			desiredIDs[id] = true
		}
	}
	googleIDByIC := map[string]string{}
	for gid, rec := range prev.Users {
		googleIDByIC[rec.ICUserID] = gid
	}

	type candidate struct {
		state.PendingRecord
		fromPending bool
	}
	now := time.Now().UTC()
	candidates := map[string]candidate{}
	for key, cg := range current.Groups {
		_, synced := desired.Groups[key]
		if !synced && (e.prefix == "" || !e.managed(key)) {
			continue
		}
		for _, uk := range cg.MemberKeys {
			cu := current.Users[uk]
			if cu.ICUserID == "" || desiredIDs[cu.ICUserID] {
				continue
			}
			candidates[cu.ICUserID] = candidate{PendingRecord: state.PendingRecord{
				Email: cu.PrimaryEmail, GoogleID: googleIDByIC[cu.ICUserID], DetectedAt: now,
			}}
		}
	}
	for id, p := range prev.Pending {
		if desiredIDs[id] {
			e.log.Info("pending revocation dropped: user is back in a synced group", "user_id", id, "email", p.Email)
			continue
		}
		candidates[id] = candidate{PendingRecord: p, fromPending: true}
	}

	ids := make([]string, 0, len(candidates))
	for id := range candidates {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var toRevoke []revoke.User
	for _, id := range ids {
		c := candidates[id]
		ref := c.GoogleID
		if ref == "" {
			ref = c.Email
		}
		status, err := r.Status.UserStatus(ctx, ref)
		if err != nil {
			record(fmt.Errorf("directory lookup for %s: revocation and deletion deferred: %w", c.Email, err))
			plan.held[id] = true
			next.Pending[id] = c.PendingRecord
			continue
		}
		if !r.On[status] {
			e.log.Info("user left the synced groups: not revoking sessions for this directory state",
				"email", c.Email, "user_id", id, "status", status)
			if c.fromPending {
				plan.carried[id] = true
			}
			continue
		}
		toRevoke = append(toRevoke, revoke.User{UserID: id, Email: c.Email, Reason: status.RevokeReason()})
	}

	if len(toRevoke) == 0 {
		return plan, nil
	}
	if len(toRevoke) > r.MaxPerRun {
		return plan, fmt.Errorf("%d users would have their sessions revoked, more than REVOKE_MAX_PER_RUN=%d: stopping before any membership change; check the directory read, or raise the limit for a real mass offboarding",
			len(toRevoke), r.MaxPerRun)
	}

	if e.dryRun {
		for _, u := range toRevoke {
			e.log.Info("revoke sessions", "email", u.Email, "user_id", u.UserID, "reason", u.Reason, "dryRun", true)
		}
		return plan, nil
	}
	if err := r.Revoker.Revoke(ctx, toRevoke); err != nil {
		record(fmt.Errorf("revoke sessions of %d users: deletion deferred to the next run: %w", len(toRevoke), err))
		for _, u := range toRevoke {
			plan.held[u.UserID] = true
			next.Pending[u.UserID] = candidates[u.UserID].PendingRecord
		}
		return plan, nil
	}
	for _, u := range toRevoke {
		st.UsersRevoked++
		e.log.Info("revoked sessions", "email", u.Email, "user_id", u.UserID, "reason", u.Reason)
		if candidates[u.UserID].fromPending {
			plan.carried[u.UserID] = true
		}
	}
	return plan, nil
}
