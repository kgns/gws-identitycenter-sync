package revoke

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// SidPrefix marks the statements this package owns. Statements with any other Sid
	// are preserved verbatim.
	SidPrefix = "GwsSyncRevoke"
	// PlaceholderSid names the statement written when the deny list is empty, because a
	// policy needs at least one statement. Its condition matches no real user id.
	PlaceholderSid = SidPrefix + "Placeholder"
	// PlaceholderUserID is the value the placeholder statement matches on.
	PlaceholderUserID = "none"

	conditionKey = "identitystore:userId"
	hourLayout   = "2006010215" // UTC hour encoded in a bucket statement's Sid
)

// entries maps an Identity Store user id to the UTC hour it was last added in.
type entries map[string]time.Time

// document is a parsed deny-list policy: the entries from the statements this package
// owns, and every other statement exactly as it was.
type document struct {
	entries entries
	foreign []json.RawMessage
}

type rawPolicy struct {
	Version   string          `json:"Version"`
	Statement json.RawMessage `json:"Statement"`
}

type rawStatement struct {
	Sid       string                                `json:"Sid"`
	Condition map[string]map[string]json.RawMessage `json:"Condition"`
}

// parseDocument reads a policy document. A statement whose Sid starts with SidPrefix
// must be either the placeholder or an hour bucket; anything else under the prefix is
// an error, so a hand edit that the renderer would silently drop is caught instead.
func parseDocument(doc string) (document, error) {
	d := document{entries: entries{}}
	var p rawPolicy
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return d, fmt.Errorf("parse policy: %w", err)
	}

	var stmts []json.RawMessage
	trimmed := bytes.TrimSpace(p.Statement)
	switch {
	case len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")):
	case trimmed[0] == '[':
		if err := json.Unmarshal(trimmed, &stmts); err != nil {
			return d, fmt.Errorf("parse policy statements: %w", err)
		}
	default: // a single statement object
		stmts = []json.RawMessage{trimmed}
	}

	for _, raw := range stmts {
		var s rawStatement
		if err := json.Unmarshal(raw, &s); err != nil {
			return d, fmt.Errorf("parse policy statement: %w", err)
		}
		if !strings.HasPrefix(s.Sid, SidPrefix) {
			var compact bytes.Buffer
			if err := json.Compact(&compact, raw); err != nil {
				return d, fmt.Errorf("compact policy statement: %w", err)
			}
			d.foreign = append(d.foreign, compact.Bytes())
			continue
		}
		if s.Sid == PlaceholderSid {
			continue
		}
		hour, err := time.Parse(hourLayout, strings.TrimPrefix(s.Sid, SidPrefix))
		if err != nil {
			return d, fmt.Errorf("statement %q: Sid does not end in a UTC hour (YYYYMMDDHH)", s.Sid)
		}
		ids, err := conditionUserIDs(s)
		if err != nil {
			return d, err
		}
		for _, id := range ids {
			if prev, ok := d.entries[id]; !ok || hour.After(prev) {
				d.entries[id] = hour
			}
		}
	}
	return d, nil
}

func conditionUserIDs(s rawStatement) ([]string, error) {
	raw, ok := s.Condition["StringEquals"][conditionKey]
	if !ok {
		return nil, fmt.Errorf("statement %q: no StringEquals %s condition", s.Sid, conditionKey)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("statement %q: %s must be a string or a list of strings", s.Sid, conditionKey)
	}
	return []string{one}, nil
}

type denyStatement struct {
	Sid       string                         `json:"Sid"`
	Effect    string                         `json:"Effect"`
	Action    string                         `json:"Action"`
	Resource  string                         `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition"`
}

func newDeny(sid string, ids []string) denyStatement {
	return denyStatement{
		Sid:       sid,
		Effect:    "Deny",
		Action:    "*",
		Resource:  "*",
		Condition: map[string]map[string][]string{"StringEquals": {conditionKey: ids}},
	}
}

// render writes a compact policy document: the foreign statements first, then one Deny
// statement per hour bucket in time order, with sorted ids so equal content always
// renders identically. With no statements at all it writes the placeholder.
func render(e entries, foreign []json.RawMessage) (string, error) {
	byHour := map[time.Time][]string{}
	for id, hour := range e {
		byHour[hour] = append(byHour[hour], id)
	}
	hours := make([]time.Time, 0, len(byHour))
	for h := range byHour {
		hours = append(hours, h)
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i].Before(hours[j]) })

	stmts := make([]json.RawMessage, 0, len(foreign)+len(hours))
	stmts = append(stmts, foreign...)
	for _, h := range hours {
		ids := byHour[h]
		sort.Strings(ids)
		b, err := json.Marshal(newDeny(SidPrefix+h.UTC().Format(hourLayout), ids))
		if err != nil {
			return "", err
		}
		stmts = append(stmts, b)
	}
	if len(stmts) == 0 {
		b, err := json.Marshal(newDeny(PlaceholderSid, []string{PlaceholderUserID}))
		if err != nil {
			return "", err
		}
		stmts = append(stmts, b)
	}

	out, err := json.Marshal(struct {
		Version   string            `json:"Version"`
		Statement []json.RawMessage `json:"Statement"`
	}{Version: "2012-10-17", Statement: stmts})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// PlaceholderDocument is the policy content to create the dedicated policies with: the
// same document the revoker writes for an empty deny list, so it adopts it without a
// rewrite.
func PlaceholderDocument() string {
	doc, _ := render(entries{}, nil) // cannot fail: fixed input
	return doc
}
