// Package revoke blocks the live AWS sessions of deprovisioned Identity Center users.
//
// Deleting a user in IAM Identity Center stops new sign-ins, but IAM role sessions the
// user already holds stay valid until they expire (up to 12 hours). The only way to end
// them early is an explicit Deny on the user's Identity Store id
// (`identitystore:userId`). This package keeps such a deny list in a dedicated service
// control policy (member accounts) and, optionally, in a dedicated customer managed IAM
// policy attached to the permission sets used in the management account, which SCPs do
// not cover.
//
// Each user id is held for a period after it was last added, long enough for every role
// session the user could hold to expire, then removed so the policies stay within their
// size limits. The period is fixed, or derived from the longest permission set session
// duration (SessionHold). Entries are grouped into one statement per UTC hour,
// and the hour is encoded in the statement Sid, so the policies themselves are the
// complete state: there is no separate store to lose or keep in step.
//
// The sync Lambda calls the revoker Lambda synchronously (see Invoker) with the users it
// is about to deprovision; the revoker also runs on a schedule to expire old entries.
package revoke

import (
	"fmt"
	"regexp"
)

// User is one Identity Center user whose live sessions must be denied.
type User struct {
	UserID string `json:"user_id"`          // Identity Store UserId
	Email  string `json:"email,omitempty"`  // for logs only
	Reason string `json:"reason,omitempty"` // for logs only: deleted, suspended, archived or removed
}

// Request is the revoker Lambda's input. A request without users (such as the scheduled
// EventBridge event) only expires old entries.
type Request struct {
	Users []User `json:"users"`
}

// Response is the revoker Lambda's output.
type Response struct {
	Added   int  `json:"added"`   // users added (or refreshed) by this request
	Expired int  `json:"expired"` // users removed because their hold period ended
	Denied  int  `json:"denied"`  // users on the deny list after this request
	Updated bool `json:"updated"` // whether any policy was rewritten
	// HoldHours is the hold period this request used.
	HoldHours float64 `json:"hold_hours"`
}

// userIDPattern is the Identity Store UserId format documented in the Identity Store API
// reference (an optional 10-hex-digit prefix, then a UUID).
var userIDPattern = regexp.MustCompile(`^([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$`)

// ValidateUserID rejects anything that is not an Identity Store UserId, so a caller bug
// can never write arbitrary text into a policy.
func ValidateUserID(id string) error {
	if !userIDPattern.MatchString(id) {
		return fmt.Errorf("invalid Identity Store user id %q", id)
	}
	return nil
}
