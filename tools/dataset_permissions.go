package tools

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/truenas/truenas-mcp/truenas"
)

// handleGetDatasetPermissions reports a dataset's owner, group and ACL entries.
func handleGetDatasetPermissions(client *truenas.Client, args map[string]interface{}) (string, error) {
	name, path, err := resolveDatasetPath(client, args)
	if err != nil {
		return "", err
	}

	result, err := client.Call("filesystem.getacl", path, true, true)
	if err != nil {
		return "", fmt.Errorf("failed to read permissions for %s: %w", name, err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(result, &raw); err != nil {
		return "", fmt.Errorf("failed to parse permissions for %s: %w", name, err)
	}

	summary := simplifyACL(raw)
	summary["dataset"] = name
	return marshalJSON(summary)
}

// handleSetDatasetOwner changes a dataset's owning user and/or group.
func (r *Registry) handleSetDatasetOwner(client *truenas.Client, args map[string]interface{}) (string, error) {
	name, path, err := resolveDatasetPath(client, args)
	if err != nil {
		return "", err
	}
	user, _ := args["user"].(string)
	user = strings.TrimSpace(user)
	group, _ := args["group"].(string)
	group = strings.TrimSpace(group)
	if user == "" && group == "" {
		return "", fmt.Errorf("supply user, group, or both")
	}
	options, err := permissionOptions(args)
	if err != nil {
		return "", err
	}

	statResult, err := client.Call("filesystem.stat", path)
	if err != nil {
		return "", fmt.Errorf("failed to read current owner of %s: %w", name, err)
	}
	var st map[string]interface{}
	if err := json.Unmarshal(statResult, &st); err != nil {
		return "", fmt.Errorf("failed to parse current owner of %s: %w", name, err)
	}

	payload := map[string]interface{}{"path": path, "options": options}
	changes := map[string]interface{}{}
	if user != "" {
		if _, err := resolvePrincipalID(client, "USER", user); err != nil {
			return "", err
		}
		payload["user"] = user
		changes["user"] = map[string]interface{}{"from": st["user"], "to": user}
	}
	if group != "" {
		if _, err := resolvePrincipalID(client, "GROUP", group); err != nil {
			return "", err
		}
		payload["group"] = group
		changes["group"] = map[string]interface{}{"from": st["group"], "to": group}
	}

	var warnings []string
	if options["recursive"] == true {
		warnings = append(warnings, fmt.Sprintf("recursive: ownership of every file and directory under %s will change", path))
	}
	if options["traverse"] == true {
		warnings = append(warnings, fmt.Sprintf("traverse: child datasets mounted under %s are changed too", path))
	}

	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		preview := map[string]interface{}{
			"dry_run":   true,
			"operation": "filesystem.chown",
			"dataset":   name,
			"path":      path,
			"payload":   payload,
			"changes":   changes,
			"note":      "This is a preview. Nothing has been changed.",
			"next_step": "Remove dry_run or set it to false to execute",
		}
		if len(warnings) > 0 {
			preview["warnings"] = warnings
		}
		return marshalJSON(preview)
	}

	result, err := client.Call("filesystem.chown", payload)
	if err != nil {
		return "", fmt.Errorf("failed to change owner of %s: %w", name, err)
	}
	jobID, err := parseJobID(result, "filesystem.chown")
	if err != nil {
		return "", err
	}
	task, err := r.taskManager.CreateJobTask("set_dataset_owner", args, jobID, 1*time.Hour)
	if err != nil {
		return "", fmt.Errorf("failed to create task: %w", err)
	}

	response := map[string]interface{}{
		"dataset":       name,
		"path":          path,
		"requested":     changes,
		"task_id":       task.TaskID,
		"task_status":   task.Status,
		"poll_interval": task.PollInterval,
		"job_id":        jobID,
		"message":       fmt.Sprintf("Ownership change started. Track progress with tasks_get using task_id: %s", task.TaskID),
	}
	if len(warnings) > 0 {
		response["warnings"] = warnings
	}
	return marshalJSON(response)
}

// handleUpdateDatasetACL adds or removes one user's or group's ACL entries on a dataset.
func (r *Registry) handleUpdateDatasetACL(client *truenas.Client, args map[string]interface{}) (string, error) {
	name, path, err := resolveDatasetPath(client, args)
	if err != nil {
		return "", err
	}
	action, _ := args["action"].(string)
	action = strings.ToLower(strings.TrimSpace(action))
	tag, principal, err := principalFromArgs(args)
	if err != nil {
		return "", err
	}
	access, _, err := enumArg(args, "access", aclAccessLevels...)
	if err != nil {
		return "", err
	}
	if action == "add" && access == "" {
		return "", fmt.Errorf("access is required for action=add (%s)", strings.Join(aclAccessLevels, ", "))
	}
	options, err := permissionOptions(args)
	if err != nil {
		return "", err
	}
	id, err := resolvePrincipalID(client, tag, principal)
	if err != nil {
		return "", err
	}

	result, err := client.Call("filesystem.getacl", path, true, false)
	if err != nil {
		return "", fmt.Errorf("failed to read ACL for %s: %w", name, err)
	}
	var current map[string]interface{}
	if err := json.Unmarshal(result, &current); err != nil {
		return "", fmt.Errorf("failed to parse ACL for %s: %w", name, err)
	}
	acltype, _ := current["acltype"].(string)
	rawEntries, _ := current["acl"].([]interface{})
	entries := make([]map[string]interface{}, 0, len(rawEntries))
	for _, e := range rawEntries {
		if m, ok := e.(map[string]interface{}); ok {
			entries = append(entries, m)
		}
	}

	p := aclPrincipal{Tag: tag, ID: id}
	newACL, err := applyACLChange(acltype, entries, action, p, access)
	if err != nil {
		return "", fmt.Errorf("cannot %s %s %q on %s: %w", action, strings.ToLower(tag), principal, name, err)
	}
	removed := entriesFor(entries, p)
	added := entriesFor(newACL, p)

	payload := map[string]interface{}{
		"path":    path,
		"dacl":    newACL,
		"acltype": acltype,
		"options": options,
	}
	if flags, ok := current["aclflags"].(map[string]interface{}); ok && acltype == "NFS4" {
		payload["nfs41_flags"] = flags
	}

	var warnings []string
	if options["recursive"] == true {
		warnings = append(warnings, fmt.Sprintf("recursive: every file and directory under %s gets this ACL in inherited form, replacing its current ACL", path))
	} else {
		warnings = append(warnings, fmt.Sprintf("not recursive: only %s itself changes; existing files and folders keep their current ACL and only newly created items inherit the change", path))
	}
	if options["traverse"] == true {
		warnings = append(warnings, fmt.Sprintf("traverse: child datasets mounted under %s are changed too", path))
	}
	if action == "add" {
		for _, e := range removed {
			if e["type"] == "DENY" {
				warnings = append(warnings, fmt.Sprintf("an existing DENY entry for %s %q is replaced", strings.ToLower(tag), principal))
				break
			}
		}
	}

	principalInfo := map[string]interface{}{"type": tag, "name": principal, "id": id}
	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		preview := map[string]interface{}{
			"dry_run":         true,
			"operation":       "filesystem.setacl",
			"dataset":         name,
			"path":            path,
			"acltype":         acltype,
			"action":          action,
			"principal":       principalInfo,
			"entries_removed": summarizeEntries(acltype, removed),
			"entries_added":   summarizeEntries(acltype, added),
			"resulting_acl":   summarizeEntries(acltype, newACL),
			"options":         options,
			"warnings":        warnings,
			"note":            "This is a preview. Nothing has been changed. When the job runs, TrueNAS also checks that each named user or group can traverse the parent directories, so the task can still fail; check it with tasks_get.",
			"next_step":       "Remove dry_run or set it to false to execute",
		}
		return marshalJSON(preview)
	}

	result, err = client.Call("filesystem.setacl", payload)
	if err != nil {
		return "", fmt.Errorf("failed to update ACL for %s: %w", name, err)
	}
	jobID, err := parseJobID(result, "filesystem.setacl")
	if err != nil {
		return "", err
	}
	task, err := r.taskManager.CreateJobTask("update_dataset_acl", args, jobID, 1*time.Hour)
	if err != nil {
		return "", fmt.Errorf("failed to create task: %w", err)
	}

	response := map[string]interface{}{
		"dataset":         name,
		"path":            path,
		"acltype":         acltype,
		"action":          action,
		"principal":       principalInfo,
		"entries_removed": summarizeEntries(acltype, removed),
		"entries_added":   summarizeEntries(acltype, added),
		"warnings":        warnings,
		"task_id":         task.TaskID,
		"task_status":     task.Status,
		"poll_interval":   task.PollInterval,
		"job_id":          jobID,
		"message":         fmt.Sprintf("ACL update started. Track progress with tasks_get using task_id: %s", task.TaskID),
	}
	return marshalJSON(response)
}

// resolveDatasetPath validates the dataset name argument and returns the name and mountpoint.
func resolveDatasetPath(client *truenas.Client, args map[string]interface{}) (string, string, error) {
	name, _ := args["name"].(string)
	if name == "" {
		return "", "", fmt.Errorf("name is required")
	}
	if err := validateDatasetName(name); err != nil {
		return "", "", err
	}
	ds, err := fetchDataset(client, name)
	if err != nil {
		return "", "", err
	}
	path, err := datasetMountpoint(name, ds)
	if err != nil {
		return "", "", err
	}
	return name, path, nil
}

// resolvePrincipalID looks up the uid or gid for a user or group name.
func resolvePrincipalID(client *truenas.Client, tag, name string) (int, error) {
	method, field, idKey := "user.query", "username", "uid"
	if tag == "GROUP" {
		method, field, idKey = "group.query", "group", "gid"
	}
	kind := strings.ToLower(tag)

	result, err := client.Call(method, []interface{}{[]interface{}{field, "=", name}})
	if err != nil {
		return 0, fmt.Errorf("failed to look up %s %q: %w", kind, name, err)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(result, &rows); err != nil {
		return 0, fmt.Errorf("failed to parse %s lookup for %q: %w", kind, name, err)
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("%s %q does not exist on this TrueNAS", kind, name)
	}
	id, ok := rows[0][idKey].(float64)
	if !ok {
		return 0, fmt.Errorf("%s %q lookup returned no %s", kind, name, idKey)
	}
	return int(id), nil
}

// parseJobID reads the id a middleware job method returns, as a bare integer or one-element array.
func parseJobID(result []byte, method string) (int, error) {
	var id int
	if err := json.Unmarshal(result, &id); err == nil {
		return id, nil
	}
	var ids []int
	if err := json.Unmarshal(result, &ids); err != nil {
		return 0, fmt.Errorf("failed to parse job ID from %s: %w", method, err)
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("%s returned an empty job ID array", method)
	}
	return ids[0], nil
}

// entriesFor returns the entries in acl that belong to p.
func entriesFor(acl []map[string]interface{}, p aclPrincipal) []map[string]interface{} {
	var out []map[string]interface{}
	for _, ace := range acl {
		if p.owns(ace) {
			out = append(out, ace)
		}
	}
	return out
}

// summarizeEntries renders raw ACL entries in the simplified form get_dataset_permissions uses.
func summarizeEntries(acltype string, acl []map[string]interface{}) interface{} {
	items := make([]interface{}, len(acl))
	for i, ace := range acl {
		items[i] = ace
	}
	return simplifyACL(map[string]interface{}{"acltype": acltype, "acl": items})["entries"]
}

// datasetMountpoint returns the path permission calls operate on, rejecting
// datasets that have no mounted filesystem.
func datasetMountpoint(name string, ds map[string]interface{}) (string, error) {
	if dsType, _ := ds["type"].(string); dsType == "VOLUME" {
		return "", fmt.Errorf("%s is a VOLUME (zvol); ownership and ACLs apply to filesystem datasets only", name)
	}
	if locked, _ := ds["locked"].(bool); locked {
		return "", fmt.Errorf("%s is locked; unlock it before reading or changing permissions", name)
	}
	mountpoint, _ := ds["mountpoint"].(string)
	if mountpoint == "" {
		return "", fmt.Errorf("%s is not mounted, so its permissions cannot be read or changed", name)
	}
	return mountpoint, nil
}

// permissionOptions builds the recursion options shared by filesystem.chown and filesystem.setacl.
func permissionOptions(args map[string]interface{}) (map[string]interface{}, error) {
	recursive, _ := args["recursive"].(bool)
	traverse, _ := args["traverse"].(bool)
	if traverse && !recursive {
		return nil, fmt.Errorf("traverse requires recursive=true")
	}
	return map[string]interface{}{"recursive": recursive, "traverse": traverse}, nil
}

// principalFromArgs reads the principal_type (USER or GROUP) and principal name.
func principalFromArgs(args map[string]interface{}) (string, string, error) {
	tag, set, err := enumArg(args, "principal_type", "USER", "GROUP")
	if err != nil {
		return "", "", err
	}
	if !set {
		return "", "", fmt.Errorf("principal_type is required (USER or GROUP)")
	}
	name, _ := args["principal"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("principal is required: the user or group name")
	}
	return tag, name, nil
}

// trueKeys lists, sorted, the keys of a flag map whose value is true.
func trueKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if b, _ := v.(bool); b {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// simplifyACL flattens a filesystem.getacl response into owner, group and one
// summary per entry.
func simplifyACL(raw map[string]interface{}) map[string]interface{} {
	acltype, _ := raw["acltype"].(string)
	entries := make([]map[string]interface{}, 0)
	acl, _ := raw["acl"].([]interface{})
	for _, item := range acl {
		ace, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := ace["tag"].(string)
		entry := map[string]interface{}{"tag": tag}
		if who, ok := ace["who"].(string); ok && who != "" {
			entry["who"] = who
		}
		if tag == "USER" || tag == "GROUP" {
			entry["id"] = aceID(ace)
		}

		perms, _ := ace["perms"].(map[string]interface{})
		if acltype == "POSIX1E" {
			entry["default"] = ace["default"]
			rwx := []byte("---")
			for i, bit := range []string{"READ", "WRITE", "EXECUTE"} {
				if v, _ := perms[bit].(bool); v {
					rwx[i] = "rwx"[i]
				}
			}
			entry["perms"] = string(rwx)
		} else {
			entry["type"] = ace["type"]
			if basic, ok := perms["BASIC"].(string); ok {
				entry["access"] = basic
			} else {
				entry["access"] = "ADVANCED"
				entry["permissions"] = trueKeys(perms)
			}
			flags, _ := ace["flags"].(map[string]interface{})
			if basic, ok := flags["BASIC"].(string); ok {
				entry["inheritance"] = basic
			} else {
				entry["inheritance"] = trueKeys(flags)
			}
		}
		entries = append(entries, entry)
	}

	return map[string]interface{}{
		"path":    raw["path"],
		"acltype": acltype,
		"trivial": raw["trivial"],
		"owner":   map[string]interface{}{"user": raw["user"], "uid": raw["uid"]},
		"group":   map[string]interface{}{"group": raw["group"], "gid": raw["gid"]},
		"entries": entries,
	}
}

// aclPrincipal identifies a named ACL subject: Tag is USER or GROUP, ID the uid or gid.
type aclPrincipal struct {
	Tag string
	ID  int
}

// aclAccessLevels are the simplified access levels callers may grant.
var aclAccessLevels = []string{"READ", "MODIFY", "FULL_CONTROL", "TRAVERSE"}

// posixAccessPerms maps a simplified access level to POSIX1e rwx bits.
var posixAccessPerms = map[string][3]bool{
	"READ":         {true, false, true},
	"MODIFY":       {true, true, true},
	"FULL_CONTROL": {true, true, true},
	"TRAVERSE":     {false, false, true},
}

func posixPerms(read, write, execute bool) map[string]interface{} {
	return map[string]interface{}{"READ": read, "WRITE": write, "EXECUTE": execute}
}

// owns reports whether an ACL entry names this principal.
func (p aclPrincipal) owns(ace map[string]interface{}) bool {
	return ace["tag"] == p.Tag && aceID(ace) == p.ID
}

// aceID reads an entry's numeric id, which decodes from JSON as float64.
func aceID(ace map[string]interface{}) int {
	switch v := ace["id"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return -1
}

// applyACLChange returns a copy of acl with the principal's entries added or removed,
// in the entry format filesystem.getacl returns and filesystem.setacl accepts.
func applyACLChange(acltype string, acl []map[string]interface{}, action string, p aclPrincipal, access string) ([]map[string]interface{}, error) {
	if action != "add" && action != "remove" {
		return nil, fmt.Errorf("action must be add or remove, got: %q", action)
	}
	switch acltype {
	case "NFS4", "POSIX1E":
	case "DISABLED":
		return nil, fmt.Errorf("ACLs are disabled on this dataset (acltype OFF); use set_dataset_owner to change ownership instead")
	default:
		return nil, fmt.Errorf("unsupported ACL type %q", acltype)
	}
	if action == "add" {
		if _, ok := posixAccessPerms[access]; !ok {
			return nil, fmt.Errorf("access must be one of %s, got: %q", strings.Join(aclAccessLevels, ", "), access)
		}
	}

	result := make([]map[string]interface{}, 0, len(acl)+4)
	removed := 0
	for _, ace := range acl {
		if p.owns(ace) {
			removed++
			continue
		}
		entry := make(map[string]interface{}, len(ace))
		for k, v := range ace {
			entry[k] = v
		}
		result = append(result, entry)
	}
	if action == "remove" && removed == 0 {
		return nil, fmt.Errorf("no ACL entry for %s id %d", p.Tag, p.ID)
	}

	if acltype == "NFS4" {
		if action == "add" {
			result = append(result, map[string]interface{}{
				"tag":   p.Tag,
				"id":    p.ID,
				"type":  "ALLOW",
				"perms": map[string]interface{}{"BASIC": access},
				"flags": map[string]interface{}{"BASIC": "INHERIT"},
			})
		}
		return result, nil
	}

	if action == "add" {
		result = ensurePOSIXDefaults(result)
		bits := posixAccessPerms[access]
		for _, def := range []bool{false, true} {
			result = append(result, map[string]interface{}{
				"default": def,
				"tag":     p.Tag,
				"id":      p.ID,
				"perms":   posixPerms(bits[0], bits[1], bits[2]),
			})
		}
	}
	return recomputePOSIXMasks(result), nil
}

// ensurePOSIXDefaults copies any missing default USER_OBJ, GROUP_OBJ and OTHER
// entries from their access counterparts, so the ACL can be applied recursively.
func ensurePOSIXDefaults(acl []map[string]interface{}) []map[string]interface{} {
	for _, tag := range []string{"USER_OBJ", "GROUP_OBJ", "OTHER"} {
		var access map[string]interface{}
		hasDefault := false
		for _, ace := range acl {
			if ace["tag"] != tag {
				continue
			}
			if isDefault, _ := ace["default"].(bool); isDefault {
				hasDefault = true
			} else {
				access = ace
			}
		}
		if hasDefault || access == nil {
			continue
		}
		perms, _ := access["perms"].(map[string]interface{})
		r, _ := perms["READ"].(bool)
		w, _ := perms["WRITE"].(bool)
		x, _ := perms["EXECUTE"].(bool)
		acl = append(acl, map[string]interface{}{
			"default": true,
			"tag":     tag,
			"id":      -1,
			"perms":   posixPerms(r, w, x),
		})
	}
	return acl
}

// recomputePOSIXMasks sets each MASK to the union of its group class (named
// entries plus GROUP_OBJ), adding one where named entries need it, as setfacl does.
func recomputePOSIXMasks(acl []map[string]interface{}) []map[string]interface{} {
	for _, def := range []bool{false, true} {
		var r, w, x, hasNamed bool
		maskIdx := -1
		for i, ace := range acl {
			if isDefault, _ := ace["default"].(bool); isDefault != def {
				continue
			}
			switch ace["tag"] {
			case "MASK":
				maskIdx = i
				continue
			case "USER", "GROUP":
				hasNamed = true
			case "GROUP_OBJ":
			default:
				continue
			}
			perms, _ := ace["perms"].(map[string]interface{})
			if v, _ := perms["READ"].(bool); v {
				r = true
			}
			if v, _ := perms["WRITE"].(bool); v {
				w = true
			}
			if v, _ := perms["EXECUTE"].(bool); v {
				x = true
			}
		}
		switch {
		case maskIdx >= 0:
			acl[maskIdx]["perms"] = posixPerms(r, w, x)
		case hasNamed:
			acl = append(acl, map[string]interface{}{
				"default": def,
				"tag":     "MASK",
				"id":      -1,
				"perms":   posixPerms(r, w, x),
			})
		}
	}
	return acl
}
