package tools

import (
	"strings"
	"testing"
)

func TestParseBlockSize(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int64
		wantErr bool
	}{
		{name: "kilobyte suffix", input: "16K", want: 16384},
		{name: "megabyte suffix", input: "1M", want: 1048576},
		{name: "lowercase is accepted", input: "128k", want: 131072},
		{name: "surrounding space is trimmed", input: "  64K  ", want: 65536},
		{name: "bare 512 bytes", input: "512", want: 512},
		{name: "zero disables the threshold", input: "0", want: 0},
		{name: "raw byte count matching a valid size", input: "65536", want: 65536},
		{name: "raw byte count that is not a valid size", input: "65537", wantErr: true},
		{name: "not a power of two", input: "3K", wantErr: true},
		{name: "above the maximum", input: "2M", wantErr: true},
		{name: "nonsense", input: "banana", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseBlockSize(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseBlockSize(%q) = %d, want an error", tt.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseBlockSize(%q) returned unexpected error: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("parseBlockSize(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestSizeNameRoundTrips(t *testing.T) {
	for name, bytes := range zfsBlockSizes {
		got := sizeName(bytes)
		back, err := parseBlockSize(got)
		if err != nil {
			t.Errorf("sizeName(%d) = %q which does not parse: %v", bytes, got, err)
			continue
		}
		if back != bytes {
			t.Errorf("round trip for %s: sizeName(%d) = %q parsed back to %d", name, bytes, got, back)
		}
	}

	if got := sizeName(0); got != "0" {
		t.Errorf("sizeName(0) = %q, want \"0\"", got)
	}
}

func TestPropValue(t *testing.T) {
	tests := []struct {
		name  string
		input interface{}
		want  string
	}{
		{
			name:  "prefers value",
			input: map[string]interface{}{"value": "128K", "rawvalue": "131072"},
			want:  "128K",
		},
		{
			name:  "falls back to rawvalue",
			input: map[string]interface{}{"rawvalue": "131072"},
			want:  "131072",
		},
		{
			name:  "empty value falls through",
			input: map[string]interface{}{"value": "", "rawvalue": "65536"},
			want:  "65536",
		},
		{name: "missing property", input: nil, want: ""},
		{name: "wrong shape", input: "128K", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := propValue(tt.input); got != tt.want {
				t.Errorf("propValue() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPropBytes(t *testing.T) {
	tests := []struct {
		name  string
		input interface{}
		want  int64
	}{
		{
			name:  "numeric parsed value",
			input: map[string]interface{}{"parsed": float64(131072)},
			want:  131072,
		},
		{
			name:  "string parsed value, as special_small_block_size reports it",
			input: map[string]interface{}{"parsed": "65536"},
			want:  65536,
		},
		{
			name:  "non-numeric parsed value",
			input: map[string]interface{}{"parsed": "off"},
			want:  0,
		},
		{name: "missing property", input: nil, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := propBytes(tt.input); got != tt.want {
				t.Errorf("propBytes() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEnumArg(t *testing.T) {
	t.Run("upper-cases a valid value", func(t *testing.T) {
		v, set, err := enumArg(map[string]interface{}{"atime": "off"}, "atime", "ON", "OFF", "INHERIT")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !set || v != "OFF" {
			t.Errorf("got (%q, %v), want (\"OFF\", true)", v, set)
		}
	})

	t.Run("absent argument is not set", func(t *testing.T) {
		_, set, err := enumArg(map[string]interface{}{}, "atime", "ON", "OFF")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if set {
			t.Error("expected set=false for an absent argument")
		}
	})

	t.Run("empty string is not set", func(t *testing.T) {
		_, set, err := enumArg(map[string]interface{}{"atime": ""}, "atime", "ON", "OFF")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if set {
			t.Error("expected set=false for an empty argument")
		}
	})

	t.Run("rejects a value outside the set", func(t *testing.T) {
		_, _, err := enumArg(map[string]interface{}{"sync": "MAYBE"}, "sync", "STANDARD", "ALWAYS", "DISABLED")
		if err == nil {
			t.Fatal("expected an error for an out-of-set value")
		}
		if !strings.Contains(err.Error(), "STANDARD") {
			t.Errorf("error should list the allowed values, got: %v", err)
		}
	})
}

// The block-size names quoted in error messages must be the same strings
// parseBlockSize accepts, or the message sends the caller in a circle.
func TestBlockSizeNamesAreAllParseable(t *testing.T) {
	names := blockSizeNames()
	if !strings.Contains(names, "16K") || !strings.Contains(names, "1M") {
		t.Fatalf("blockSizeNames() looks wrong: %q", names)
	}
	for _, n := range strings.Split(names, ", ") {
		if _, err := parseBlockSize(n); err != nil {
			t.Errorf("blockSizeNames() advertises %q which does not parse: %v", n, err)
		}
	}
}
