package tools

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// decodeObject parses a middleware-shaped JSON object fixture.
func decodeObject(t *testing.T, raw string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	return m
}

// assertJSON compares a value against an expected JSON document by meaning.
func assertJSON(t *testing.T, got interface{}, want string) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var gotV, wantV interface{}
	if err := json.Unmarshal(gotJSON, &gotV); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &wantV); err != nil {
		t.Fatalf("bad expectation: %v", err)
	}
	if !reflect.DeepEqual(gotV, wantV) {
		t.Errorf("mismatch\n got: %s\nwant: %s", gotJSON, want)
	}
}

const aliceUser = `{
  "id": 71, "uid": 3000, "username": "alice", "full_name": "Alice Example",
  "unixhash": "$6$secret", "smbhash": "*", "sid": null, "api_keys": [4],
  "home": "/var/empty", "shell": "/usr/bin/zsh", "builtin": false, "immutable": false,
  "local": true, "smb": false, "locked": false, "password_disabled": true,
  "group": {"id": 90, "bsdgrp_gid": 3000, "bsdgrp_group": "alice", "bsdgrp_builtin": false},
  "groups": [45, 91, 999]
}`

func TestSimplifyUser(t *testing.T) {
	names := map[int]string{45: "media", 90: "alice", 91: "editors"}
	got := simplifyUser(decodeObject(t, aliceUser), names)
	// Hashes, SIDs and API key ids are dropped; unknown group ids are kept visibly.
	assertJSON(t, got, `{
  "username": "alice", "uid": 3000, "full_name": "Alice Example",
  "local": true, "builtin": false, "smb": false, "locked": false, "password_disabled": true,
  "home": "/var/empty", "shell": "/usr/bin/zsh",
  "primary_group": {"name": "alice", "gid": 3000},
  "groups": ["editors", "group id 999", "media"]
}`)
}

func TestCheckUserModifiable(t *testing.T) {
	tests := []struct {
		name    string
		user    string
		wantErr string
	}{
		{name: "ordinary local user", user: `{"username":"alice","local":true,"builtin":false,"immutable":false}`},
		{name: "builtin user", user: `{"username":"root","local":true,"builtin":true,"immutable":true}`, wantErr: "built-in"},
		{name: "admin uid is immutable", user: `{"username":"truenas_admin","local":true,"builtin":false,"immutable":true}`, wantErr: "built-in"},
		{name: "directory service user", user: `{"username":"CORP\\bob","local":false,"builtin":false,"immutable":false}`, wantErr: "directory service"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkUserModifiable(decodeObject(t, tt.user))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkUserModifiable() error = %v, want one mentioning %q", err, tt.wantErr)
			}
		})
	}
}

func TestComputeMembershipAdd(t *testing.T) {
	targets := []groupRef{{ID: 91, Name: "editors"}, {ID: 45, Name: "media"}, {ID: 90, Name: "alice"}}
	got, err := computeMembership([]int{45, 12}, 90, targets, "add")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Existing order is kept, new ids are appended, and the primary group is never added as supplementary.
	if !reflect.DeepEqual(got.Groups, []int{45, 12, 91}) {
		t.Errorf("Groups = %v, want [45 12 91]", got.Groups)
	}
	if !reflect.DeepEqual(got.Changed, []string{"editors"}) {
		t.Errorf("Changed = %v, want [editors]", got.Changed)
	}
	if !reflect.DeepEqual(got.Unchanged, []string{"media", "alice"}) {
		t.Errorf("Unchanged = %v, want [media alice]", got.Unchanged)
	}
}

func TestComputeMembershipRemove(t *testing.T) {
	targets := []groupRef{{ID: 45, Name: "media"}, {ID: 77, Name: "finance"}}
	got, err := computeMembership([]int{45, 12, 91}, 90, targets, "remove")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got.Groups, []int{12, 91}) {
		t.Errorf("Groups = %v, want [12 91]", got.Groups)
	}
	if !reflect.DeepEqual(got.Changed, []string{"media"}) {
		t.Errorf("Changed = %v, want [media]", got.Changed)
	}
	if !reflect.DeepEqual(got.Unchanged, []string{"finance"}) {
		t.Errorf("Unchanged = %v, want [finance]", got.Unchanged)
	}
}

func TestComputeMembershipDoesNotMutateCurrent(t *testing.T) {
	current := []int{45, 12, 91}
	if _, err := computeMembership(current, 90, []groupRef{{ID: 45, Name: "media"}}, "remove"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(current, []int{45, 12, 91}) {
		t.Errorf("current was modified to %v", current)
	}

	// Spare capacity lets an aliased append write past len(current) into the caller's array.
	backing := []int{45, 12, 0, 0}
	if _, err := computeMembership(backing[:2], 90, []groupRef{{ID: 91, Name: "editors"}}, "add"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(backing, []int{45, 12, 0, 0}) {
		t.Errorf("caller's backing array was modified to %v", backing)
	}
}

func TestComputeMembershipErrors(t *testing.T) {
	tests := []struct {
		name    string
		targets []groupRef
		action  string
		wantErr string
	}{
		{name: "builtin group on add", targets: []groupRef{{ID: 2, Name: "builtin_administrators", Builtin: true}}, action: "add", wantErr: "built-in"},
		{name: "builtin group on remove", targets: []groupRef{{ID: 3, Name: "builtin_users", Builtin: true}}, action: "remove", wantErr: "built-in"},
		{name: "directory service group", targets: []groupRef{{ID: 8, Name: "CORP\\staff", Remote: true}}, action: "add", wantErr: "directory service"},
		{name: "removing primary group", targets: []groupRef{{ID: 90, Name: "alice"}}, action: "remove", wantErr: "primary"},
		{name: "no groups", targets: nil, action: "add", wantErr: "at least one"},
		{name: "unknown action", targets: []groupRef{{ID: 45, Name: "media"}}, action: "replace", wantErr: "action"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := computeMembership([]int{45}, 90, tt.targets, tt.action)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("computeMembership() error = %v, want one mentioning %q", err, tt.wantErr)
			}
		})
	}
}

func TestSimplifyGroup(t *testing.T) {
	group := decodeObject(t, `{
  "id": 91, "gid": 3001, "name": "editors", "group": "editors", "builtin": false, "immutable": false,
  "local": true, "smb": true, "sid": "S-1-5-21-1-2-3-20091", "roles": [], "sudo_commands": [],
  "users": [71, 72, 500]
}`)
	got := simplifyGroup(group, map[int]string{71: "alice", 72: "bob"})
	// SIDs and roles are dropped; unknown user ids are kept visibly.
	assertJSON(t, got, `{
  "name": "editors", "gid": 3001, "local": true, "builtin": false, "smb": true,
  "members": ["alice", "bob", "user id 500"]
}`)
}

func TestAccountQueryFilters(t *testing.T) {
	tests := []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{name: "defaults are local and not built-in", args: map[string]interface{}{}, want: `[["local","=",true],["builtin","=",false]]`},
		{name: "include directory accounts", args: map[string]interface{}{"local_only": false}, want: `[["builtin","=",false]]`},
		{name: "include built-in accounts", args: map[string]interface{}{"include_builtin": true}, want: `[["local","=",true]]`},
		{name: "everything", args: map[string]interface{}{"local_only": false, "include_builtin": true}, want: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertJSON(t, accountQueryFilters(tt.args), tt.want)
		})
	}
}

func TestFilterByName(t *testing.T) {
	var rows []map[string]interface{}
	if err := json.Unmarshal([]byte(`[{"username":"alice"},{"username":"Malice"},{"username":"bob"},{"username":"ALICIA"}]`), &rows); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	tests := []struct {
		name          string
		needle        string
		limit         int
		want          string
		wantTruncated bool
	}{
		{name: "case-insensitive substring, no limit", needle: "ali", limit: 0, want: `[{"username":"alice"},{"username":"Malice"},{"username":"ALICIA"}]`},
		{name: "limit cuts matches", needle: "ali", limit: 2, want: `[{"username":"alice"},{"username":"Malice"}]`, wantTruncated: true},
		{name: "limit exactly fits", needle: "ali", limit: 3, want: `[{"username":"alice"},{"username":"Malice"},{"username":"ALICIA"}]`},
		{name: "empty needle matches all", needle: "", limit: 3, want: `[{"username":"alice"},{"username":"Malice"},{"username":"bob"}]`, wantTruncated: true},
		{name: "no match", needle: "zed", limit: 0, want: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated := filterByName(rows, "username", tt.needle, tt.limit)
			assertJSON(t, got, tt.want)
			if truncated != tt.wantTruncated {
				t.Errorf("truncated = %v, want %v", truncated, tt.wantTruncated)
			}
		})
	}
}

func TestStringArgList(t *testing.T) {
	tests := []struct {
		name    string
		args    map[string]interface{}
		want    []string
		wantErr bool
	}{
		{name: "missing", args: map[string]interface{}{}, want: nil},
		{name: "trims, drops blanks and duplicates", args: map[string]interface{}{"groups": []interface{}{"media", " editors ", "media", ""}}, want: []string{"media", "editors"}},
		{name: "single string instead of array", args: map[string]interface{}{"groups": "media"}, wantErr: true},
		{name: "number in array", args: map[string]interface{}{"groups": []interface{}{"media", float64(3000)}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := stringArgList(tt.args, "groups")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("stringArgList() = %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("stringArgList() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestPreferLocal(t *testing.T) {
	var mixed []map[string]interface{}
	if err := json.Unmarshal([]byte(`[{"id":1,"local":false},{"id":2,"local":true},{"id":3,"local":true}]`), &mixed); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	if got := preferLocal(mixed); got == nil || got["id"] != float64(2) {
		t.Errorf("preferLocal(mixed) = %v, want the first local row (id 2)", got)
	}
	if got := preferLocal(mixed[:1]); got == nil || got["id"] != float64(1) {
		t.Errorf("preferLocal(remote only) = %v, want id 1", got)
	}
	if got := preferLocal(nil); got != nil {
		t.Errorf("preferLocal(nil) = %v, want nil", got)
	}
}
