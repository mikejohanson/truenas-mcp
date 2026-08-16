package tools

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/truenas/truenas-mcp/truenas"
)

// zfsBlockSizes are the values ZFS accepts for recordsize and
// special_small_blocks, mapped to their size in bytes.
var zfsBlockSizes = map[string]int64{
	"512":  512,
	"1K":   1024,
	"2K":   2048,
	"4K":   4096,
	"8K":   8192,
	"16K":  16384,
	"32K":  32768,
	"64K":  65536,
	"128K": 131072,
	"256K": 262144,
	"512K": 524288,
	"1M":   1048576,
}

// blockSizeNames lists the accepted size strings smallest-first, for messages.
func blockSizeNames() string {
	names := make([]string, 0, len(zfsBlockSizes))
	for n := range zfsBlockSizes {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return zfsBlockSizes[names[i]] < zfsBlockSizes[names[j]] })
	return strings.Join(names, ", ")
}

// parseBlockSize normalises a ZFS size ("16K", "1M", "0", or a raw byte count)
// to bytes. Zero is valid for special_small_blocks, meaning "disabled".
func parseBlockSize(v string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(v))
	if s == "0" {
		return 0, nil
	}
	if b, ok := zfsBlockSizes[s]; ok {
		return b, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		for _, b := range zfsBlockSizes {
			if b == n {
				return n, nil
			}
		}
	}
	return 0, fmt.Errorf("invalid block size %q (valid: 0, %s)", v, blockSizeNames())
}

// sizeName renders a byte count back as a ZFS size string.
func sizeName(b int64) string {
	if b == 0 {
		return "0"
	}
	for name, v := range zfsBlockSizes {
		if v == b {
			return name
		}
	}
	return strconv.FormatInt(b, 10)
}

// propValue pulls the display value out of a middleware property, which arrives
// as {"parsed": ..., "rawvalue": ..., "value": ..., "source": ...}.
func propValue(p interface{}) string {
	m, ok := p.(map[string]interface{})
	if !ok {
		return ""
	}
	for _, key := range []string{"value", "rawvalue"} {
		if v, ok := m[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// propBytes pulls the parsed byte count out of a middleware size property.
func propBytes(p interface{}) int64 {
	m, ok := p.(map[string]interface{})
	if !ok {
		return 0
	}
	switch v := m["parsed"].(type) {
	case float64:
		return int64(v)
	case string:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return 0
}

// fetchDataset reads a single dataset so an update can be validated against its
// current type and property values.
func fetchDataset(client *truenas.Client, name string) (map[string]interface{}, error) {
	filters := []interface{}{[]interface{}{"name", "=", name}}
	result, err := client.Call("pool.dataset.query", filters)
	if err != nil {
		return nil, fmt.Errorf("failed to look up dataset %s: %w", name, err)
	}

	var datasets []map[string]interface{}
	if err := json.Unmarshal(result, &datasets); err != nil {
		return nil, fmt.Errorf("failed to parse dataset lookup for %s: %w", name, err)
	}
	if len(datasets) == 0 {
		return nil, fmt.Errorf("dataset %s not found", name)
	}
	return datasets[0], nil
}

// enumArg validates a string argument against an allowed set, upper-casing it.
func enumArg(args map[string]interface{}, key string, allowed ...string) (string, bool, error) {
	raw, ok := args[key].(string)
	if !ok || raw == "" {
		return "", false, nil
	}
	v := strings.ToUpper(strings.TrimSpace(raw))
	for _, a := range allowed {
		if v == a {
			return v, true, nil
		}
	}
	return "", false, fmt.Errorf("%s must be one of %s, got: %s", key, strings.Join(allowed, ", "), raw)
}

// handleUpdateDataset changes properties on an existing ZFS dataset.
func handleUpdateDataset(client *truenas.Client, args map[string]interface{}) (string, error) {
	name, ok := args["name"].(string)
	if !ok || name == "" {
		return "", fmt.Errorf("name is required")
	}
	if err := validateDatasetName(name); err != nil {
		return "", err
	}

	// Read current state first: we need the type to reject properties that do
	// not apply, and the existing values to show a before/after.
	current, err := fetchDataset(client, name)
	if err != nil {
		return "", err
	}
	dsType, _ := current["type"].(string)

	payload := map[string]interface{}{}
	changes := map[string]interface{}{}

	record := func(prop string, from, to interface{}) {
		changes[prop] = map[string]interface{}{"from": from, "to": to}
	}

	// recordsize applies to filesystems only. A zvol's volblocksize is fixed at
	// creation and cannot be changed by an update.
	effectiveRecordsize := propBytes(current["recordsize"])
	if rs, ok := args["recordsize"].(string); ok && rs != "" {
		if dsType == "VOLUME" {
			return "", fmt.Errorf("recordsize does not apply to %s: it is a VOLUME, and volblocksize is fixed at creation", name)
		}
		b, err := parseBlockSize(rs)
		if err != nil {
			return "", fmt.Errorf("recordsize: %w", err)
		}
		if b == 0 {
			return "", fmt.Errorf("recordsize cannot be 0")
		}
		effectiveRecordsize = b
		payload["recordsize"] = sizeName(b)
		record("recordsize", propValue(current["recordsize"]), sizeName(b))
	}

	// special_small_blocks is exposed to callers under its ZFS name; the
	// middleware calls the same property special_small_block_size.
	if ssb, ok := args["special_small_blocks"].(string); ok && ssb != "" {
		b, err := parseBlockSize(ssb)
		if err != nil {
			return "", fmt.Errorf("special_small_blocks: %w", err)
		}
		// ZFS requires the threshold to be no larger than the record size that
		// will be in effect once this update lands.
		if effectiveRecordsize > 0 && b > effectiveRecordsize {
			return "", fmt.Errorf(
				"special_small_blocks (%s) cannot exceed recordsize (%s); set a larger recordsize in the same call or lower the threshold",
				sizeName(b), sizeName(effectiveRecordsize))
		}
		payload["special_small_block_size"] = b
		record("special_small_blocks", propValue(current["special_small_block_size"]), sizeName(b))
	}

	if v, set, err := enumArg(args, "atime", "ON", "OFF", "INHERIT"); err != nil {
		return "", err
	} else if set {
		payload["atime"] = v
		record("atime", propValue(current["atime"]), strings.ToLower(v))
	}

	if v, set, err := enumArg(args, "sync", "STANDARD", "ALWAYS", "DISABLED", "INHERIT"); err != nil {
		return "", err
	} else if set {
		payload["sync"] = v
		record("sync", propValue(current["sync"]), strings.ToLower(v))
	}

	if v, set, err := enumArg(args, "compression",
		"LZ4", "ZSTD", "ZSTD-FAST", "GZIP", "GZIP-1", "GZIP-9", "LZJB", "ZLE", "OFF", "INHERIT"); err != nil {
		return "", err
	} else if set {
		payload["compression"] = v
		record("compression", propValue(current["compression"]), strings.ToLower(v))
	}

	if v, set, err := enumArg(args, "readonly", "ON", "OFF", "INHERIT"); err != nil {
		return "", err
	} else if set {
		payload["readonly"] = v
		record("readonly", propValue(current["readonly"]), strings.ToLower(v))
	}

	if len(payload) == 0 {
		return "", fmt.Errorf("no properties to update: supply at least one of recordsize, special_small_blocks, atime, sync, compression, readonly")
	}

	// Block-size changes are not retroactive, so say so on every response that
	// touches one rather than leaving the caller to assume a rewrite happened.
	var notes []string
	if _, ok := payload["recordsize"]; ok {
		notes = append(notes, "recordsize applies to newly written blocks only; existing data keeps its current block size until rewritten")
	}
	if _, ok := payload["special_small_block_size"]; ok {
		notes = append(notes, "special_small_blocks applies to newly written blocks only; existing blocks are not migrated to the special vdev")
	}

	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		preview := map[string]interface{}{
			"dry_run":   true,
			"operation": "pool.dataset.update",
			"dataset":   name,
			"type":      dsType,
			"payload":   payload,
			"changes":   changes,
			"note":      "This is a preview. Nothing has been changed.",
			"next_step": "Remove dry_run or set it to false to execute",
		}
		if len(notes) > 0 {
			preview["warnings"] = notes
		}
		formatted, err := json.MarshalIndent(preview, "", "  ")
		if err != nil {
			return "", err
		}
		return string(formatted), nil
	}

	result, err := client.Call("pool.dataset.update", name, payload)
	if err != nil {
		return "", fmt.Errorf("failed to update dataset %s: %w", name, err)
	}

	var updated map[string]interface{}
	if err := json.Unmarshal(result, &updated); err != nil {
		return "", fmt.Errorf("failed to parse update response for %s: %w", name, err)
	}

	// Report the values the middleware actually returned, so a silently
	// coerced value shows up instead of being echoed back from the request.
	applied := map[string]interface{}{}
	for prop, apiName := range map[string]string{
		"recordsize":           "recordsize",
		"special_small_blocks": "special_small_block_size",
		"atime":                "atime",
		"sync":                 "sync",
		"compression":          "compression",
		"readonly":             "readonly",
	} {
		if _, requested := changes[prop]; !requested {
			continue
		}
		if v := propValue(updated[apiName]); v != "" {
			applied[prop] = v
		}
	}

	response := map[string]interface{}{
		"success":   true,
		"dataset":   name,
		"type":      dsType,
		"requested": changes,
		"applied":   applied,
	}
	if len(notes) > 0 {
		response["warnings"] = notes
	}

	formatted, err := json.MarshalIndent(response, "", "  ")
	if err != nil {
		return "", err
	}
	return string(formatted), nil
}
