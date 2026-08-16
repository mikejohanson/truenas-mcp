package tools

import (
	"testing"
)

func TestValidateDatasetName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
		errMsg  string
	}{
		// Valid cases
		{
			name:    "valid dataset name",
			input:   "tank/shares/data",
			wantErr: false,
		},
		{
			name:    "valid with underscores",
			input:   "pool/my_dataset",
			wantErr: false,
		},
		{
			name:    "valid with hyphens",
			input:   "pool/my-dataset",
			wantErr: false,
		},
		{
			name:    "valid with dots",
			input:   "pool/my.dataset",
			wantErr: false,
		},
		{
			name:    "valid nested dataset",
			input:   "tank/shares/documents/2024",
			wantErr: false,
		},

		// Invalid cases - empty
		{
			name:    "empty name",
			input:   "",
			wantErr: true,
			errMsg:  "dataset name cannot be empty",
		},

		// Invalid cases - missing pool
		{
			name:    "missing pool separator",
			input:   "justpool",
			wantErr: true,
			errMsg:  "dataset name must include pool name (e.g., 'pool/dataset')",
		},

		// Invalid cases - leading/trailing slashes
		{
			name:    "leading slash",
			input:   "/tank/shares",
			wantErr: true,
			errMsg:  "dataset name cannot start or end with /",
		},
		{
			name:    "trailing slash",
			input:   "tank/shares/",
			wantErr: true,
			errMsg:  "dataset name cannot start or end with /",
		},

		// Invalid cases - consecutive slashes
		{
			name:    "consecutive slashes",
			input:   "tank//shares",
			wantErr: true,
			errMsg:  "dataset name cannot contain consecutive slashes",
		},

		// Invalid cases - invalid characters
		{
			name:    "space in name",
			input:   "tank/my dataset",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},
		{
			name:    "special character @",
			input:   "tank/shares@snapshot",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},
		{
			name:    "special character #",
			input:   "tank/shares#test",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDatasetName(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("validateDatasetName() expected error, got nil")
					return
				}
				if tt.errMsg != "" && err.Error() != tt.errMsg {
					t.Errorf("validateDatasetName() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateDatasetName() unexpected error = %v", err)
				}
			}
		})
	}
}

func TestValidateEncryptionOptions(t *testing.T) {
	tests := []struct {
		name    string
		input   map[string]interface{}
		wantErr bool
		errMsg  string
	}{
		// Valid cases
		{
			name: "valid with generate_key",
			input: map[string]interface{}{
				"generate_key": true,
			},
			wantErr: false,
		},
		{
			name: "valid with passphrase",
			input: map[string]interface{}{
				"passphrase": "mysecurepassword123",
			},
			wantErr: false,
		},
		{
			name: "valid with passphrase and algorithm",
			input: map[string]interface{}{
				"passphrase": "mysecurepassword123",
				"algorithm":  "AES-256-GCM",
			},
			wantErr: false,
		},
		{
			name: "valid with generate_key and algorithm",
			input: map[string]interface{}{
				"generate_key": true,
				"algorithm":    "AES-128-CCM",
			},
			wantErr: false,
		},

		// Invalid cases - both methods specified
		{
			name: "both generate_key and passphrase",
			input: map[string]interface{}{
				"generate_key": true,
				"passphrase":   "password123",
			},
			wantErr: true,
			errMsg:  "cannot specify both generate_key and passphrase - choose one encryption method",
		},

		// Invalid cases - no method specified
		{
			name:    "empty options",
			input:   map[string]interface{}{},
			wantErr: true,
			errMsg:  "encryption_options requires either generate_key=true or passphrase",
		},
		{
			name: "only algorithm specified",
			input: map[string]interface{}{
				"algorithm": "AES-256-GCM",
			},
			wantErr: true,
			errMsg:  "encryption_options requires either generate_key=true or passphrase",
		},

		// Invalid cases - passphrase too short
		{
			name: "passphrase too short",
			input: map[string]interface{}{
				"passphrase": "short",
			},
			wantErr: true,
			errMsg:  "passphrase must be at least 8 characters",
		},
		{
			name: "passphrase exactly 7 chars",
			input: map[string]interface{}{
				"passphrase": "1234567",
			},
			wantErr: true,
			errMsg:  "passphrase must be at least 8 characters",
		},

		// Invalid cases - invalid algorithm
		{
			name: "invalid algorithm",
			input: map[string]interface{}{
				"generate_key": true,
				"algorithm":    "AES-512-XXX",
			},
			wantErr: true,
			errMsg:  "invalid encryption algorithm: AES-512-XXX",
		},
		{
			name: "algorithm wrong case",
			input: map[string]interface{}{
				"generate_key": true,
				"algorithm":    "aes-256-gcm",
			},
			wantErr: true,
			errMsg:  "invalid encryption algorithm: aes-256-gcm",
		},

		// Edge cases
		{
			name: "passphrase exactly 8 chars",
			input: map[string]interface{}{
				"passphrase": "12345678",
			},
			wantErr: false,
		},
		{
			name: "generate_key false with passphrase",
			input: map[string]interface{}{
				"generate_key": false,
				"passphrase":   "mysecurepass",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateEncryptionOptions(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("validateEncryptionOptions() expected error, got nil")
					return
				}
				if tt.errMsg != "" && err.Error() != tt.errMsg {
					t.Errorf("validateEncryptionOptions() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateEncryptionOptions() unexpected error = %v", err)
				}
			}
		})
	}
}

// prop builds a raw property object in the shape pool.dataset.query returns
func prop(parsed interface{}, rawvalue, value string) map[string]interface{} {
	return map[string]interface{}{
		"parsed":      parsed,
		"rawvalue":    rawvalue,
		"value":       value,
		"source":      "LOCAL",
		"source_info": nil,
	}
}

func TestSimplifyDatasetFilesystemTuningProperties(t *testing.T) {
	// Property shapes captured from TrueNAS 25.10 pool.dataset.query
	ds := map[string]interface{}{
		"name":                     "Volume2/Movies",
		"type":                     "FILESYSTEM",
		"pool":                     "Volume2",
		"recordsize":               prop(float64(131072), "131072", "128K"),
		"special_small_block_size": prop("32768", "32768", "32K"),
		"atime":                    prop(false, "off", "OFF"),
		"sync":                     prop("standard", "standard", "STANDARD"),
	}

	summary := simplifyDataset(ds)

	expected := map[string]interface{}{
		"recordsize":                 "128K",
		"recordsize_bytes":           float64(131072),
		"special_small_blocks":       "32K",
		"special_small_blocks_bytes": float64(32768),
		"atime":                      "off",
		"sync":                       "standard",
	}
	for key, want := range expected {
		if got := summary[key]; got != want {
			t.Errorf("%s = %v (%T), want %v", key, got, got, want)
		}
	}

	// Filesystems have no volblocksize - it must not appear as a null field
	if _, ok := summary["volblocksize"]; ok {
		t.Errorf("volblocksize should be absent for a FILESYSTEM, got %v", summary["volblocksize"])
	}
}

func TestSimplifyDatasetVolumeTuningProperties(t *testing.T) {
	ds := map[string]interface{}{
		"name":         "Volume1/Test",
		"type":         "VOLUME",
		"pool":         "Volume1",
		"volblocksize": prop(float64(32768), "32768", "32K"),
		"atime":        prop(true, "on", "ON"),
		"sync":         prop("always", "always", "ALWAYS"),
	}

	summary := simplifyDataset(ds)

	if got := summary["volblocksize"]; got != "32K" {
		t.Errorf("volblocksize = %v, want 32K", got)
	}
	if got := summary["volblocksize_bytes"]; got != float64(32768) {
		t.Errorf("volblocksize_bytes = %v, want 32768", got)
	}
	if got := summary["atime"]; got != "on" {
		t.Errorf("atime = %v, want on", got)
	}
	if got := summary["sync"]; got != "always" {
		t.Errorf("sync = %v, want always", got)
	}
}

func TestSimplifyDatasetSpecialSmallBlocksDisabled(t *testing.T) {
	// The default is reported as the string "0", not a number
	summary := simplifyDataset(map[string]interface{}{
		"name":                     "Volume1",
		"type":                     "FILESYSTEM",
		"pool":                     "Volume1",
		"special_small_block_size": prop("0", "0", "0"),
	})

	if got := summary["special_small_blocks"]; got != "0" {
		t.Errorf("special_small_blocks = %v, want 0", got)
	}
	if got := summary["special_small_blocks_bytes"]; got != float64(0) {
		t.Errorf("special_small_blocks_bytes = %v (%T), want 0", got, got)
	}
}

func TestSimplifyDatasetOmitsMissingTuningProperties(t *testing.T) {
	summary := simplifyDataset(map[string]interface{}{
		"name": "Volume2",
		"type": "FILESYSTEM",
		"pool": "Volume2",
	})

	for _, key := range []string{
		"recordsize", "recordsize_bytes", "volblocksize", "volblocksize_bytes",
		"special_small_blocks", "special_small_blocks_bytes", "atime", "sync",
	} {
		if _, ok := summary[key]; ok {
			t.Errorf("%s should be absent when the API omits it, got %v", key, summary[key])
		}
	}
}
