package tools

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// decodeACL parses a getacl-shaped entry list, so fixtures carry the float64
// ids that real middleware responses decode to.
func decodeACL(t *testing.T, raw string) []map[string]interface{} {
	t.Helper()
	var acl []map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &acl); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	return acl
}

// assertACL compares entry lists by their JSON meaning, ignoring int/float64 differences.
func assertACL(t *testing.T, got []map[string]interface{}, want string) {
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
		t.Errorf("ACL mismatch\n got: %s\nwant: %s", gotJSON, want)
	}
}

const nfs4Base = `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"group@","id":-1,"type":"ALLOW","perms":{"BASIC":"MODIFY"},"flags":{"BASIC":"INHERIT"}}
]`

func TestApplyACLChangeNFS4AddAppendsAllowEntry(t *testing.T) {
	got, err := applyACLChange("NFS4", decodeACL(t, nfs4Base), "add", aclPrincipal{Tag: "USER", ID: 3000}, "MODIFY")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertACL(t, got, `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"group@","id":-1,"type":"ALLOW","perms":{"BASIC":"MODIFY"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3000,"type":"ALLOW","perms":{"BASIC":"MODIFY"},"flags":{"BASIC":"INHERIT"}}
]`)
}

func TestApplyACLChangeNFS4AddReplacesExistingEntriesForPrincipal(t *testing.T) {
	acl := decodeACL(t, `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"GROUP","id":3000,"type":"DENY","perms":{"BASIC":"MODIFY"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3000,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"NOINHERIT"}},
  {"tag":"GROUP","id":3000,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"INHERIT"}}
]`)
	got, err := applyACLChange("NFS4", acl, "add", aclPrincipal{Tag: "GROUP", ID: 3000}, "FULL_CONTROL")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// The USER entry with the same numeric id is a different principal and must survive.
	assertACL(t, got, `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3000,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"NOINHERIT"}},
  {"tag":"GROUP","id":3000,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}}
]`)
}

func TestApplyACLChangeNFS4RemoveDropsOnlyThatPrincipal(t *testing.T) {
	acl := decodeACL(t, `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3000,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3001,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3000,"type":"DENY","perms":{"WRITE_DATA":true},"flags":{"BASIC":"INHERIT"}}
]`)
	got, err := applyACLChange("NFS4", acl, "remove", aclPrincipal{Tag: "USER", ID: 3000}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertACL(t, got, `[
  {"tag":"owner@","id":-1,"type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
  {"tag":"USER","id":3001,"type":"ALLOW","perms":{"BASIC":"READ"},"flags":{"BASIC":"INHERIT"}}
]`)
}

const posixTrivial = `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}}
]`

func TestApplyACLChangePOSIXAddToTrivialACLBuildsMasksAndDefaults(t *testing.T) {
	got, err := applyACLChange("POSIX1E", decodeACL(t, posixTrivial), "add", aclPrincipal{Tag: "GROUP", ID: 3000}, "MODIFY")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Defaults copy the access UGO entries; each mask is the union of its group class.
	assertACL(t, got, `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":true,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"GROUP","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}}
]`)
}

func TestApplyACLChangePOSIXAddReplacesEntryAndRecomputesExistingMasks(t *testing.T) {
	acl := decodeACL(t, `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}}
]`)
	got, err := applyACLChange("POSIX1E", acl, "add", aclPrincipal{Tag: "USER", ID: 3000}, "READ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Downgrading the only named entry to r-x must shrink both masks to r-x.
	assertACL(t, got, `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":true,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":false,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}},
  {"default":true,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":false,"EXECUTE":true}}
]`)
}

func TestApplyACLChangePOSIXRemoveDropsAccessAndDefaultEntries(t *testing.T) {
	acl := decodeACL(t, `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":true}},
  {"default":true,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"USER","id":3000,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}}
]`)
	got, err := applyACLChange("POSIX1E", acl, "remove", aclPrincipal{Tag: "USER", ID: 3000}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// With no named entries left, each mask falls back to its own GROUP_OBJ perms.
	assertACL(t, got, `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":true,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":true,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":true}},
  {"default":true,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":true,"tag":"MASK","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":true}}
]`)
}

func TestApplyACLChangePOSIXAccessMapping(t *testing.T) {
	tests := []struct {
		access string
		want   string
	}{
		{access: "READ", want: `{"READ":true,"WRITE":false,"EXECUTE":true}`},
		{access: "MODIFY", want: `{"READ":true,"WRITE":true,"EXECUTE":true}`},
		{access: "FULL_CONTROL", want: `{"READ":true,"WRITE":true,"EXECUTE":true}`},
		{access: "TRAVERSE", want: `{"READ":false,"WRITE":false,"EXECUTE":true}`},
	}
	for _, tt := range tests {
		t.Run(tt.access, func(t *testing.T) {
			got, err := applyACLChange("POSIX1E", decodeACL(t, posixTrivial), "add", aclPrincipal{Tag: "USER", ID: 42}, tt.access)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			matched := 0
			for _, ace := range got {
				if ace["tag"] == "USER" {
					matched++
					assertACL(t, []map[string]interface{}{ace["perms"].(map[string]interface{})}, "["+tt.want+"]")
				}
			}
			if matched != 2 {
				t.Errorf("got %d USER entries, want 2 (access and default)", matched)
			}
		})
	}
}

func TestApplyACLChangeDoesNotMutateInput(t *testing.T) {
	// The masked fixture has MASK entries that recomputation must rewrite on a copy, not in place.
	posixMasked := `[
  {"default":false,"tag":"USER_OBJ","id":-1,"perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
  {"default":false,"tag":"GROUP_OBJ","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"OTHER","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}},
  {"default":false,"tag":"MASK","id":-1,"perms":{"READ":false,"WRITE":false,"EXECUTE":false}}
]`
	for _, tc := range []struct{ acltype, fixture string }{{"NFS4", nfs4Base}, {"POSIX1E", posixTrivial}, {"POSIX1E", posixMasked}} {
		acl := decodeACL(t, tc.fixture)
		if _, err := applyACLChange(tc.acltype, acl, "add", aclPrincipal{Tag: "USER", ID: 7}, "READ"); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.acltype, err)
		}
		assertACL(t, acl, tc.fixture)
	}
}

func TestApplyACLChangeErrors(t *testing.T) {
	tests := []struct {
		name    string
		acltype string
		fixture string
		action  string
		access  string
		wantErr string
	}{
		{name: "ACLs disabled", acltype: "DISABLED", fixture: `[]`, action: "add", access: "READ", wantErr: "set_dataset_owner"},
		{name: "unknown acl type", acltype: "WEIRD", fixture: `[]`, action: "add", access: "READ", wantErr: "WEIRD"},
		{name: "NFS4 invalid access", acltype: "NFS4", fixture: nfs4Base, action: "add", access: "WRITE", wantErr: "access"},
		{name: "POSIX invalid access", acltype: "POSIX1E", fixture: posixTrivial, action: "add", access: "", wantErr: "access"},
		{name: "remove absent NFS4 principal", acltype: "NFS4", fixture: nfs4Base, action: "remove", wantErr: "no ACL entry"},
		{name: "remove absent POSIX principal", acltype: "POSIX1E", fixture: posixTrivial, action: "remove", wantErr: "no ACL entry"},
		{name: "unknown action", acltype: "NFS4", fixture: nfs4Base, action: "toggle", wantErr: "action"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := applyACLChange(tt.acltype, decodeACL(t, tt.fixture), tt.action, aclPrincipal{Tag: "USER", ID: 3000}, tt.access)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestDatasetMountpoint(t *testing.T) {
	tests := []struct {
		name    string
		ds      string
		want    string
		wantErr string
	}{
		{name: "mounted filesystem", ds: `{"type":"FILESYSTEM","locked":false,"mountpoint":"/mnt/tank/docs"}`, want: "/mnt/tank/docs"},
		{name: "zvol", ds: `{"type":"VOLUME","locked":false,"mountpoint":null}`, wantErr: "VOLUME"},
		{name: "locked dataset", ds: `{"type":"FILESYSTEM","locked":true,"mountpoint":null}`, wantErr: "locked"},
		{name: "unmounted filesystem", ds: `{"type":"FILESYSTEM","locked":false,"mountpoint":null}`, wantErr: "not mounted"},
		{name: "empty mountpoint", ds: `{"type":"FILESYSTEM","locked":false,"mountpoint":""}`, wantErr: "not mounted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ds map[string]interface{}
			if err := json.Unmarshal([]byte(tt.ds), &ds); err != nil {
				t.Fatalf("bad fixture: %v", err)
			}
			got, err := datasetMountpoint("tank/docs", ds)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("datasetMountpoint() error = %v, want one mentioning %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("datasetMountpoint() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPermissionOptions(t *testing.T) {
	tests := []struct {
		name          string
		args          map[string]interface{}
		wantRecursive bool
		wantTraverse  bool
		wantErr       bool
	}{
		{name: "defaults off", args: map[string]interface{}{}},
		{name: "recursive only", args: map[string]interface{}{"recursive": true}, wantRecursive: true},
		{name: "recursive and traverse", args: map[string]interface{}{"recursive": true, "traverse": true}, wantRecursive: true, wantTraverse: true},
		{name: "traverse without recursive", args: map[string]interface{}{"traverse": true}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := permissionOptions(tt.args)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("permissionOptions() = %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got["recursive"] != tt.wantRecursive || got["traverse"] != tt.wantTraverse {
				t.Errorf("permissionOptions() = %v, want recursive=%v traverse=%v", got, tt.wantRecursive, tt.wantTraverse)
			}
		})
	}
}

func TestPrincipalFromArgs(t *testing.T) {
	tests := []struct {
		name     string
		args     map[string]interface{}
		wantTag  string
		wantName string
		wantErr  bool
	}{
		{name: "user", args: map[string]interface{}{"principal_type": "USER", "principal": "alice"}, wantTag: "USER", wantName: "alice"},
		{name: "lowercase group", args: map[string]interface{}{"principal_type": "group", "principal": "media"}, wantTag: "GROUP", wantName: "media"},
		{name: "missing type", args: map[string]interface{}{"principal": "alice"}, wantErr: true},
		{name: "special tag rejected", args: map[string]interface{}{"principal_type": "everyone@", "principal": "x"}, wantErr: true},
		{name: "missing name", args: map[string]interface{}{"principal_type": "USER"}, wantErr: true},
		{name: "blank name", args: map[string]interface{}{"principal_type": "USER", "principal": "  "}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tag, name, err := principalFromArgs(tt.args)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("principalFromArgs() = %q, %q, want an error", tag, name)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tag != tt.wantTag || name != tt.wantName {
				t.Errorf("principalFromArgs() = %q, %q, want %q, %q", tag, name, tt.wantTag, tt.wantName)
			}
		})
	}
}

func TestSimplifyACLNFS4(t *testing.T) {
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(`{
  "path":"/mnt/tank/docs","user":"root","group":"media","uid":0,"gid":3001,
  "acltype":"NFS4","trivial":false,"aclflags":{"autoinherit":false,"protected":false,"defaulted":false},
  "acl":[
    {"tag":"owner@","id":-1,"who":"root","type":"ALLOW","perms":{"BASIC":"FULL_CONTROL"},"flags":{"BASIC":"INHERIT"}},
    {"tag":"USER","id":3000,"who":"alice","type":"DENY",
     "perms":{"READ_DATA":false,"WRITE_DATA":true,"APPEND_DATA":true,"DELETE":false},
     "flags":{"FILE_INHERIT":true,"DIRECTORY_INHERIT":false,"INHERIT_ONLY":false}}
  ]}`), &raw); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	got := simplifyACL(raw)
	gotJSON, _ := json.Marshal(got)
	var gotV, wantV interface{}
	_ = json.Unmarshal(gotJSON, &gotV)
	_ = json.Unmarshal([]byte(`{
  "path":"/mnt/tank/docs","acltype":"NFS4","trivial":false,
  "owner":{"user":"root","uid":0},"group":{"group":"media","gid":3001},
  "entries":[
    {"tag":"owner@","who":"root","type":"ALLOW","access":"FULL_CONTROL","inheritance":"INHERIT"},
    {"tag":"USER","who":"alice","id":3000,"type":"DENY","access":"ADVANCED",
     "permissions":["APPEND_DATA","WRITE_DATA"],"inheritance":["FILE_INHERIT"]}
  ]}`), &wantV)
	if !reflect.DeepEqual(gotV, wantV) {
		t.Errorf("simplifyACL mismatch\n got: %s", gotJSON)
	}
}

func TestSimplifyACLPOSIX(t *testing.T) {
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(`{
  "path":"/mnt/tank/nfs","user":"root","group":"root","uid":0,"gid":0,
  "acltype":"POSIX1E","trivial":false,
  "acl":[
    {"default":false,"tag":"USER_OBJ","id":-1,"who":"root","perms":{"READ":true,"WRITE":true,"EXECUTE":true}},
    {"default":true,"tag":"GROUP","id":3001,"who":"media","perms":{"READ":true,"WRITE":false,"EXECUTE":true}}
  ]}`), &raw); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	gotJSON, _ := json.Marshal(simplifyACL(raw))
	var gotV, wantV interface{}
	_ = json.Unmarshal(gotJSON, &gotV)
	_ = json.Unmarshal([]byte(`{
  "path":"/mnt/tank/nfs","acltype":"POSIX1E","trivial":false,
  "owner":{"user":"root","uid":0},"group":{"group":"root","gid":0},
  "entries":[
    {"tag":"USER_OBJ","who":"root","default":false,"perms":"rwx"},
    {"tag":"GROUP","who":"media","id":3001,"default":true,"perms":"r-x"}
  ]}`), &wantV)
	if !reflect.DeepEqual(gotV, wantV) {
		t.Errorf("simplifyACL mismatch\n got: %s", gotJSON)
	}
}

func TestParseJobID(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    int
		wantErr bool
	}{
		{name: "bare integer", raw: `42`, want: 42},
		{name: "single-element array", raw: `[17]`, want: 17},
		{name: "empty array", raw: `[]`, wantErr: true},
		{name: "object", raw: `{"id":3}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseJobID([]byte(tt.raw), "filesystem.setacl")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseJobID(%s) = %d, want an error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("parseJobID(%s) = %d, want %d", tt.raw, got, tt.want)
			}
		})
	}
}
