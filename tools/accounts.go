package tools

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/truenas/truenas-mcp/truenas"
)

const defaultAccountLimit = 100

// handleQueryUsers lists user accounts with group names resolved.
func handleQueryUsers(client *truenas.Client, args map[string]interface{}) (string, error) {
	users, err := queryRows(client, "user.query", accountQueryFilters(args))
	if err != nil {
		return "", fmt.Errorf("failed to query users: %w", err)
	}
	name, _ := args["name"].(string)
	users, truncated := filterByName(users, "username", name, accountLimit(args))

	var groupIDs []interface{}
	for _, u := range users {
		ids, _ := u["groups"].([]interface{})
		groupIDs = append(groupIDs, ids...)
	}
	groupNames, err := namesByID(client, "group.query", "name", groupIDs)
	if err != nil {
		return "", fmt.Errorf("failed to resolve group names: %w", err)
	}

	summaries := make([]map[string]interface{}, 0, len(users))
	for _, u := range users {
		summaries = append(summaries, simplifyUser(u, groupNames))
	}
	return marshalJSON(map[string]interface{}{"count": len(summaries), "truncated": truncated, "users": summaries})
}

// handleQueryGroups lists groups with member usernames resolved.
func handleQueryGroups(client *truenas.Client, args map[string]interface{}) (string, error) {
	groups, err := queryRows(client, "group.query", accountQueryFilters(args))
	if err != nil {
		return "", fmt.Errorf("failed to query groups: %w", err)
	}
	name, _ := args["name"].(string)
	groups, truncated := filterByName(groups, "name", name, accountLimit(args))

	var userIDs []interface{}
	for _, g := range groups {
		ids, _ := g["users"].([]interface{})
		userIDs = append(userIDs, ids...)
	}
	userNames, err := namesByID(client, "user.query", "username", userIDs)
	if err != nil {
		return "", fmt.Errorf("failed to resolve member names: %w", err)
	}

	summaries := make([]map[string]interface{}, 0, len(groups))
	for _, g := range groups {
		summaries = append(summaries, simplifyGroup(g, userNames))
	}
	return marshalJSON(map[string]interface{}{"count": len(summaries), "truncated": truncated, "groups": summaries})
}

// handleCreateGroup creates a local group.
func handleCreateGroup(client *truenas.Client, args map[string]interface{}) (string, error) {
	name, _ := args["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("name is required")
	}
	existing, err := queryRows(client, "group.query", []interface{}{[]interface{}{"group", "=", name}})
	if err != nil {
		return "", fmt.Errorf("failed to check for group %q: %w", name, err)
	}
	if len(existing) > 0 {
		return "", fmt.Errorf("group %q already exists", name)
	}

	smb := true
	if v, ok := args["smb"].(bool); ok {
		smb = v
	}
	payload := map[string]interface{}{"name": name, "smb": smb}
	if gid, ok := toInt(args["gid"]); ok && gid > 0 {
		payload["gid"] = gid
	}

	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		return marshalJSON(map[string]interface{}{
			"dry_run":   true,
			"operation": "group.create",
			"payload":   payload,
			"note":      "This is a preview. Nothing has been changed.",
			"next_step": "Remove dry_run or set it to false to execute",
		})
	}

	result, err := client.Call("group.create", payload)
	if err != nil {
		return "", fmt.Errorf("failed to create group %q: %w", name, err)
	}
	var id int
	if err := json.Unmarshal(result, &id); err != nil {
		return "", fmt.Errorf("failed to parse group.create response: %w", err)
	}
	created, err := queryRows(client, "group.query", []interface{}{[]interface{}{"id", "=", id}})
	if err != nil {
		return "", fmt.Errorf("group %q was created (id %d) but could not be read back: %w", name, id, err)
	}
	if len(created) == 0 {
		return "", fmt.Errorf("group %q was created (id %d) but was not found when read back", name, id)
	}
	return marshalJSON(map[string]interface{}{"success": true, "group": simplifyGroup(created[0], nil)})
}

// handleCreateUser creates a local user with password login disabled.
func handleCreateUser(client *truenas.Client, args map[string]interface{}) (string, error) {
	username, _ := args["username"].(string)
	username = strings.TrimSpace(username)
	fullName, _ := args["full_name"].(string)
	fullName = strings.TrimSpace(fullName)
	if username == "" || fullName == "" {
		return "", fmt.Errorf("username and full_name are required")
	}
	primaryName := ""
	if raw, present := args["group"]; present && raw != nil {
		s, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("group must be a group name, got %v", raw)
		}
		primaryName = strings.TrimSpace(s)
	}
	supplementaryNames, err := stringArgList(args, "groups")
	if err != nil {
		return "", err
	}

	existing, err := queryRows(client, "user.query", []interface{}{[]interface{}{"username", "=", username}})
	if err != nil {
		return "", fmt.Errorf("failed to check for user %q: %w", username, err)
	}
	if len(existing) > 0 {
		return "", fmt.Errorf("user %q already exists", username)
	}

	payload := map[string]interface{}{
		"username":          username,
		"full_name":         fullName,
		"password_disabled": true,
		"smb":               false,
	}
	if uid, ok := toInt(args["uid"]); ok && uid > 0 {
		payload["uid"] = uid
	}

	var warnings []string
	primaryID := -1
	groupNames := map[int]string{}
	if primaryName != "" {
		refs, err := resolveGroups(client, []string{primaryName})
		if err != nil {
			return "", err
		}
		ref := refs[0]
		if ref.Remote || ref.Builtin {
			return "", fmt.Errorf("%s cannot be a primary group: only local, non-built-in groups are allowed", ref.Name)
		}
		primaryID = ref.ID
		groupNames[ref.ID] = ref.Name
		payload["group"] = ref.ID
	} else {
		payload["group_create"] = true
		same, err := queryRows(client, "group.query", []interface{}{
			[]interface{}{"group", "=", username}, []interface{}{"local", "=", true},
		})
		if err != nil {
			return "", fmt.Errorf("failed to check for group %q: %w", username, err)
		}
		if len(same) > 0 {
			if builtin, _ := same[0]["builtin"].(bool); builtin {
				return "", fmt.Errorf("a built-in group named %q exists; pass group to choose a primary group explicitly", username)
			}
			warnings = append(warnings, fmt.Sprintf("a group named %q already exists and will be used as the primary group", username))
		}
	}

	supplementary := []int{}
	if len(supplementaryNames) > 0 {
		refs, err := resolveGroups(client, supplementaryNames)
		if err != nil {
			return "", err
		}
		change, err := computeMembership(nil, primaryID, refs, "add")
		if err != nil {
			return "", err
		}
		supplementary = change.Groups
		for _, ref := range refs {
			groupNames[ref.ID] = ref.Name
		}
	}
	payload["groups"] = supplementary

	notes := []string{"Password login is disabled: the account cannot log in over SMB, SSH or the web UI until a password is set in the TrueNAS web UI (Credentials → Users → Edit)."}

	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		preview := map[string]interface{}{
			"dry_run":   true,
			"operation": "user.create",
			"payload":   payload,
			"notes":     notes,
			"note":      "This is a preview. Nothing has been changed.",
			"next_step": "Remove dry_run or set it to false to execute",
		}
		if len(warnings) > 0 {
			preview["warnings"] = warnings
		}
		return marshalJSON(preview)
	}

	result, err := client.Call("user.create", payload)
	if err != nil {
		return "", fmt.Errorf("failed to create user %q: %w", username, err)
	}
	var created map[string]interface{}
	if err := json.Unmarshal(result, &created); err != nil {
		return "", fmt.Errorf("failed to parse user.create response: %w", err)
	}
	response := map[string]interface{}{
		"success": true,
		"user":    simplifyUser(created, groupNames),
		"notes":   notes,
	}
	if len(warnings) > 0 {
		response["warnings"] = warnings
	}
	return marshalJSON(response)
}

// handleUpdateGroupMembership adds a local user to, or removes them from, local groups.
func handleUpdateGroupMembership(client *truenas.Client, args map[string]interface{}) (string, error) {
	username, _ := args["username"].(string)
	username = strings.TrimSpace(username)
	if username == "" {
		return "", fmt.Errorf("username is required")
	}
	action, _ := args["action"].(string)
	action = strings.ToLower(strings.TrimSpace(action))
	names, err := stringArgList(args, "groups")
	if err != nil {
		return "", err
	}

	users, err := queryRows(client, "user.query", []interface{}{[]interface{}{"username", "=", username}})
	if err != nil {
		return "", fmt.Errorf("failed to look up user %q: %w", username, err)
	}
	user := preferLocal(users)
	if user == nil {
		return "", fmt.Errorf("user %q does not exist on this TrueNAS", username)
	}
	if err := checkUserModifiable(user); err != nil {
		return "", err
	}
	userID, ok := toInt(user["id"])
	if !ok {
		return "", fmt.Errorf("user %q lookup returned no id", username)
	}
	primaryID := -1
	if pg, ok := user["group"].(map[string]interface{}); ok {
		if id, ok := toInt(pg["id"]); ok {
			primaryID = id
		}
	}
	currentRaw, _ := user["groups"].([]interface{})
	current := make([]int, 0, len(currentRaw))
	for _, v := range currentRaw {
		if id, ok := toInt(v); ok {
			current = append(current, id)
		}
	}

	refs, err := resolveGroups(client, names)
	if err != nil {
		return "", err
	}
	change, err := computeMembership(current, primaryID, refs, action)
	if err != nil {
		return "", err
	}

	allIDs := make([]interface{}, 0, len(current)+len(change.Groups))
	for _, id := range append(append([]int(nil), current...), change.Groups...) {
		allIDs = append(allIDs, id)
	}
	groupNames, err := namesByID(client, "group.query", "name", allIDs)
	if err != nil {
		return "", fmt.Errorf("failed to resolve group names: %w", err)
	}
	before := namesForIDs(intsToInterfaces(current), groupNames, "group")
	after := namesForIDs(intsToInterfaces(change.Groups), groupNames, "group")

	response := map[string]interface{}{
		"username":      username,
		"action":        action,
		"changed":       change.Changed,
		"unchanged":     change.Unchanged,
		"groups_before": before,
		"groups_after":  after,
	}
	if len(change.Changed) == 0 {
		response["message"] = "No change: the user's membership already matches the request."
		return marshalJSON(response)
	}

	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		response["dry_run"] = true
		response["operation"] = "user.update"
		response["note"] = "This is a preview. Nothing has been changed."
		response["next_step"] = "Remove dry_run or set it to false to execute"
		return marshalJSON(response)
	}

	result, err := client.Call("user.update", userID, map[string]interface{}{"groups": change.Groups})
	if err != nil {
		return "", fmt.Errorf("failed to update groups for %q: %w", username, err)
	}
	var updated map[string]interface{}
	if err := json.Unmarshal(result, &updated); err != nil {
		return "", fmt.Errorf("failed to parse user.update response: %w", err)
	}
	// Report the membership the middleware returned rather than the one requested.
	appliedRaw, _ := updated["groups"].([]interface{})
	response["groups_after"] = namesForIDs(appliedRaw, groupNames, "group")
	response["success"] = true
	return marshalJSON(response)
}

// accountQueryFilters builds user.query/group.query filters from local_only and include_builtin.
func accountQueryFilters(args map[string]interface{}) []interface{} {
	filters := []interface{}{}
	if localOnly, ok := args["local_only"].(bool); !ok || localOnly {
		filters = append(filters, []interface{}{"local", "=", true})
	}
	if includeBuiltin, _ := args["include_builtin"].(bool); !includeBuiltin {
		filters = append(filters, []interface{}{"builtin", "=", false})
	}
	return filters
}

// filterByName keeps rows whose field contains needle, case-insensitively, up to limit (0 = no limit),
// and reports whether matches beyond the limit were dropped.
func filterByName(rows []map[string]interface{}, field, needle string, limit int) ([]map[string]interface{}, bool) {
	needle = strings.ToLower(strings.TrimSpace(needle))
	out := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		value, _ := row[field].(string)
		if needle != "" && !strings.Contains(strings.ToLower(value), needle) {
			continue
		}
		if limit > 0 && len(out) >= limit {
			return out, true
		}
		out = append(out, row)
	}
	return out, false
}

// accountLimit reads the limit argument, defaulting to defaultAccountLimit.
func accountLimit(args map[string]interface{}) int {
	if n, ok := toInt(args["limit"]); ok && n > 0 {
		return n
	}
	return defaultAccountLimit
}

// queryRows calls a middleware query method and decodes its rows.
func queryRows(client *truenas.Client, method string, filters []interface{}) ([]map[string]interface{}, error) {
	result, err := client.Call(method, filters)
	if err != nil {
		return nil, err
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(result, &rows); err != nil {
		return nil, fmt.Errorf("failed to parse %s response: %w", method, err)
	}
	return rows, nil
}

// namesByID resolves record ids to names with a single query.
func namesByID(client *truenas.Client, method, nameField string, ids []interface{}) (map[int]string, error) {
	names := map[int]string{}
	if len(ids) == 0 {
		return names, nil
	}
	rows, err := queryRows(client, method, []interface{}{[]interface{}{"id", "in", ids}})
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, ok := toInt(row["id"])
		name, _ := row[nameField].(string)
		if ok && name != "" {
			names[id] = name
		}
	}
	return names, nil
}

// resolveGroups looks up each group name, preferring a local group, and fails on any that do not exist.
func resolveGroups(client *truenas.Client, names []string) ([]groupRef, error) {
	refs := make([]groupRef, 0, len(names))
	for _, name := range names {
		rows, err := queryRows(client, "group.query", []interface{}{[]interface{}{"group", "=", name}})
		if err != nil {
			return nil, fmt.Errorf("failed to look up group %q: %w", name, err)
		}
		row := preferLocal(rows)
		if row == nil {
			return nil, fmt.Errorf("group %q does not exist on this TrueNAS", name)
		}
		id, ok := toInt(row["id"])
		if !ok {
			return nil, fmt.Errorf("group %q lookup returned no id", name)
		}
		builtin, _ := row["builtin"].(bool)
		local, _ := row["local"].(bool)
		refs = append(refs, groupRef{ID: id, Name: name, Builtin: builtin, Remote: !local})
	}
	return refs, nil
}

// preferLocal returns the first local row, falling back to the first row, or nil when there are none.
func preferLocal(rows []map[string]interface{}) map[string]interface{} {
	for _, row := range rows {
		if local, _ := row["local"].(bool); local {
			return row
		}
	}
	if len(rows) > 0 {
		return rows[0]
	}
	return nil
}

// stringArgList reads an array-of-names argument, trimming and dropping blanks and duplicates.
func stringArgList(args map[string]interface{}, key string) ([]string, error) {
	raw, present := args[key]
	if !present || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an array of names", key)
	}
	var out []string
	seen := map[string]bool{}
	for i, v := range items {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a name, got %v", key, i, v)
		}
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

func intsToInterfaces(ids []int) []interface{} {
	out := make([]interface{}, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

// groupRef is a resolved group that a membership change targets.
type groupRef struct {
	ID      int
	Name    string
	Builtin bool
	Remote  bool
}

// membershipChange is a user's supplementary group ids after an add or remove,
// with the requested group names split by whether they changed.
type membershipChange struct {
	Groups    []int
	Changed   []string
	Unchanged []string
}

// toInt converts a JSON-decoded number to int.
func toInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	}
	return 0, false
}

// namesForIDs maps record ids to names, sorted, keeping unknown ids visible.
func namesForIDs(ids []interface{}, names map[int]string, kind string) []string {
	out := make([]string, 0, len(ids))
	for _, v := range ids {
		id, ok := toInt(v)
		if !ok {
			continue
		}
		if name, ok := names[id]; ok {
			out = append(out, name)
		} else {
			out = append(out, fmt.Sprintf("%s id %d", kind, id))
		}
	}
	sort.Strings(out)
	return out
}

// simplifyUser summarizes a user.query entry without hashes, SIDs or API key ids.
func simplifyUser(u map[string]interface{}, groupNames map[int]string) map[string]interface{} {
	out := map[string]interface{}{
		"username":          u["username"],
		"uid":               u["uid"],
		"full_name":         u["full_name"],
		"local":             u["local"],
		"builtin":           u["builtin"],
		"smb":               u["smb"],
		"locked":            u["locked"],
		"password_disabled": u["password_disabled"],
		"home":              u["home"],
		"shell":             u["shell"],
	}
	if pg, ok := u["group"].(map[string]interface{}); ok {
		out["primary_group"] = map[string]interface{}{"name": pg["bsdgrp_group"], "gid": pg["bsdgrp_gid"]}
	}
	ids, _ := u["groups"].([]interface{})
	out["groups"] = namesForIDs(ids, groupNames, "group")
	return out
}

// simplifyGroup summarizes a group.query entry with member usernames.
func simplifyGroup(g map[string]interface{}, userNames map[int]string) map[string]interface{} {
	ids, _ := g["users"].([]interface{})
	return map[string]interface{}{
		"name":    g["name"],
		"gid":     g["gid"],
		"local":   g["local"],
		"builtin": g["builtin"],
		"smb":     g["smb"],
		"members": namesForIDs(ids, userNames, "user"),
	}
}

// checkUserModifiable rejects directory-service and built-in accounts.
func checkUserModifiable(u map[string]interface{}) error {
	username, _ := u["username"].(string)
	if local, _ := u["local"].(bool); !local {
		return fmt.Errorf("%s is a directory service account; manage it in the directory, not on TrueNAS", username)
	}
	builtin, _ := u["builtin"].(bool)
	immutable, _ := u["immutable"].(bool)
	if builtin || immutable {
		return fmt.Errorf("%s is a built-in account and cannot be changed with these tools", username)
	}
	return nil
}

// computeMembership applies an add or remove of targets to a user's supplementary groups.
func computeMembership(current []int, primaryID int, targets []groupRef, action string) (membershipChange, error) {
	if action != "add" && action != "remove" {
		return membershipChange{}, fmt.Errorf("action must be add or remove, got: %q", action)
	}
	if len(targets) == 0 {
		return membershipChange{}, fmt.Errorf("supply at least one group")
	}
	for _, t := range targets {
		switch {
		case t.Remote:
			return membershipChange{}, fmt.Errorf("%s is a directory service group; local users cannot be members of it", t.Name)
		case t.Builtin:
			return membershipChange{}, fmt.Errorf("%s is a built-in group; change its membership in the TrueNAS web UI", t.Name)
		case action == "remove" && t.ID == primaryID:
			return membershipChange{}, fmt.Errorf("%s is the user's primary group and cannot be removed as a membership", t.Name)
		}
	}

	member := make(map[int]bool, len(current))
	for _, id := range current {
		member[id] = true
	}
	change := membershipChange{Changed: []string{}, Unchanged: []string{}}

	if action == "add" {
		change.Groups = append([]int(nil), current...)
		for _, t := range targets {
			if t.ID == primaryID || member[t.ID] {
				change.Unchanged = append(change.Unchanged, t.Name)
				continue
			}
			member[t.ID] = true
			change.Groups = append(change.Groups, t.ID)
			change.Changed = append(change.Changed, t.Name)
		}
		return change, nil
	}

	drop := make(map[int]bool, len(targets))
	for _, t := range targets {
		if member[t.ID] {
			drop[t.ID] = true
			change.Changed = append(change.Changed, t.Name)
		} else {
			change.Unchanged = append(change.Unchanged, t.Name)
		}
	}
	change.Groups = make([]int, 0, len(current))
	for _, id := range current {
		if !drop[id] {
			change.Groups = append(change.Groups, id)
		}
	}
	return change, nil
}
