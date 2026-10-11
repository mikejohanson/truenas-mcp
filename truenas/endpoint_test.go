package truenas

import (
	"testing"
)

func TestBuildConnectionURLs(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     []string
	}{
		{
			name:     "bare hostname defaults to port 443",
			endpoint: "truenas.local",
			want:     []string{"wss://truenas.local:443/websocket"},
		},
		{
			name:     "explicit port is preserved",
			endpoint: "192.168.10.6:444",
			want:     []string{"wss://192.168.10.6:444/websocket"},
		},
		{
			name:     "full URL is used verbatim",
			endpoint: "wss://192.168.10.6:444/websocket",
			want:     []string{"wss://192.168.10.6:444/websocket"},
		},
		{
			name:     "full URL keeps a non-default path",
			endpoint: "wss://truenas.local/api/current",
			want:     []string{"wss://truenas.local/api/current"},
		},
		{
			name:     "bare IPv6 literal is bracketed and defaulted to 443",
			endpoint: "::1",
			want:     []string{"wss://[::1]:443/websocket"},
		},
		{
			name:     "IPv6 literal with explicit port is preserved",
			endpoint: "[fd00::1]:444",
			want:     []string{"wss://[fd00::1]:444/websocket"},
		},
		{
			name:     "bracketed IPv6 literal without a port defaults to 443",
			endpoint: "[fd00::1]",
			want:     []string{"wss://[fd00::1]:443/websocket"},
		},
		{
			name:     "trailing colon is treated as no port",
			endpoint: "truenas.local:",
			want:     []string{"wss://truenas.local:443/websocket"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{endpoint: tt.endpoint}
			got, err := c.buildConnectionURLs()
			if err != nil {
				t.Fatalf("buildConnectionURLs() returned unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d URLs %v, want %d %v", len(got), got, len(tt.want), tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("URL %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// A port supplied by the caller must survive. The previous implementation
// truncated the endpoint at the last colon and appended :443 unconditionally,
// so a middleware listening anywhere other than 443 was unreachable.
func TestBuildConnectionURLsDoesNotOverrideExplicitPort(t *testing.T) {
	c := &Client{endpoint: "nas.example.com:8443"}
	got, err := c.buildConnectionURLs()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "wss://nas.example.com:8443/websocket"
	if len(got) != 1 || got[0] != want {
		t.Errorf("got %v, want [%q]", got, want)
	}
}

func TestBuildConnectionURLsRejectsInsecure(t *testing.T) {
	c := &Client{endpoint: "ws://192.168.10.6/websocket"}
	if _, err := c.buildConnectionURLs(); err == nil {
		t.Fatal("expected ws:// to be rejected, got nil error")
	}
}
