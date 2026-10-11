package tools

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/truenas/truenas-mcp/tasks"
	"github.com/truenas/truenas-mcp/truenas"
)

const traefikCompose = `{
  "services": {
    "traefik": {"image": "traefik:v3.5", "restart": "unless-stopped", "ports": ["443:443"]}
  },
  "networks": {"traefik_proxy": {"external": true}}
}`

const jellyfinValues = `{"TZ": "America/Chicago", "network": {"web_port": {"port_number": 8096}}}`

// fakeAppNAS is a TLS WebSocket server holding one installed app. It records every
// app.update body and, like the middleware, rejects a custom app update without a compose.
type fakeAppNAS struct {
	app    map[string]interface{}
	config map[string]interface{}

	mu      sync.Mutex
	updates []interface{}
}

// sentUpdates returns the app.update bodies received so far.
func (f *fakeAppNAS) sentUpdates() []interface{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]interface{}{}, f.updates...)
}

func (f *fakeAppNAS) serve(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	var connectReq map[string]interface{}
	if err := conn.ReadJSON(&connectReq); err != nil {
		return
	}
	conn.WriteJSON(map[string]string{"msg": "connected", "session": "test"})

	reply := func(id string, result interface{}) {
		conn.WriteJSON(map[string]interface{}{"id": id, "msg": "result", "result": result})
	}
	fail := func(id, message string) {
		conn.WriteJSON(map[string]interface{}{
			"id": id, "msg": "failed",
			"error": map[string]interface{}{"code": 22, "message": message},
		})
	}

	for {
		var req truenas.APIRequest
		if err := conn.ReadJSON(&req); err != nil {
			return
		}
		switch req.Method {
		case "auth.login_with_api_key":
			reply(req.ID, true)
		case "app.query":
			apps := []interface{}{}
			filters, _ := req.Params[0].([]interface{})
			if len(filters) == 1 {
				if filter, _ := filters[0].([]interface{}); len(filter) == 3 && filter[2] == f.app["name"] {
					apps = append(apps, f.app)
				}
			}
			reply(req.ID, apps)
		case "app.config":
			reply(req.ID, f.config)
		case "app.update":
			body, _ := req.Params[1].(map[string]interface{})
			f.mu.Lock()
			f.updates = append(f.updates, body)
			f.mu.Unlock()

			compose, _ := body["custom_compose_config"].(map[string]interface{})
			if f.app["custom_app"] == true && len(compose) == 0 {
				fail(req.ID, "[EINVAL] app_update.custom_compose_config: This field is required")
				continue
			}
			reply(req.ID, 4242)
		default:
			fail(req.ID, "unexpected method "+req.Method)
		}
	}
}

// startFakeAppNAS serves one app named name and returns a registry connected to it.
func startFakeAppNAS(t *testing.T, name string, customApp bool, config string) (*fakeAppNAS, *Registry) {
	t.Helper()
	nas := &fakeAppNAS{
		app:    map[string]interface{}{"name": name, "id": name, "state": "RUNNING", "custom_app": customApp},
		config: decodeObject(t, config),
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(nas.serve))
	t.Cleanup(srv.Close)

	endpoint := "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/websocket"
	client, err := truenas.NewClient(endpoint, "test-api-key", &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	manager := tasks.NewManager(client, tasks.PollerConfig{})
	t.Cleanup(manager.Shutdown)
	return nas, NewRegistry(client, manager)
}

func TestUpdateAppSendsCustomAppComposeAtTopLevel(t *testing.T) {
	nas, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)

	out, err := registry.CallTool("update_app", map[string]interface{}{
		"app_name":              "traefik",
		"custom_compose_config": decodeObject(t, traefikCompose),
	})
	if err != nil {
		t.Fatalf("update_app: %v", err)
	}

	assertJSON(t, nas.sentUpdates(), `[{"custom_compose_config": `+traefikCompose+`}]`)
	if job := decodeObject(t, out)["job_id"]; job != float64(4242) {
		t.Errorf("job_id = %v, want 4242", job)
	}
}

func TestUpdateAppRejectsValuesForCustomAppWithoutCallingUpdate(t *testing.T) {
	nas, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)

	_, err := registry.CallTool("update_app", map[string]interface{}{
		"app_name": "traefik",
		"values":   decodeObject(t, traefikCompose),
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"traefik", "custom compose app", "custom_compose_config"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	assertJSON(t, nas.sentUpdates(), `[]`)
}

func TestUpdateAppSendsCatalogAppValues(t *testing.T) {
	nas, registry := startFakeAppNAS(t, "jellyfin", false, jellyfinValues)

	if _, err := registry.CallTool("update_app", map[string]interface{}{
		"app_name": "jellyfin",
		"values":   map[string]interface{}{"TZ": "UTC"},
	}); err != nil {
		t.Fatalf("update_app: %v", err)
	}

	assertJSON(t, nas.sentUpdates(), `[{"values": {"TZ": "UTC"}}]`)
}

func TestUpdateAppDryRunPlansComposeWithoutCallingUpdate(t *testing.T) {
	nas, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)
	replacement := `{"services": {"traefik": {"image": "traefik:v3.6"}}}`

	out, err := registry.CallTool("update_app", map[string]interface{}{
		"app_name":              "traefik",
		"custom_compose_config": decodeObject(t, replacement),
		"dry_run":               true,
	})
	if err != nil {
		t.Fatalf("update_app dry run: %v", err)
	}

	preview := decodeObject(t, out)
	assertJSON(t, preview["current_state"], `{"app_name": "traefik", "current_config": `+traefikCompose+`}`)
	action := preview["planned_actions"].([]interface{})[0].(map[string]interface{})
	assertJSON(t, action["details"], `{"app_name": "traefik", "new_compose_config": `+replacement+`}`)
	if !strings.Contains(out, "replaces the whole compose") {
		t.Errorf("dry run does not warn that the compose is replaced:\n%s", out)
	}
	assertJSON(t, nas.sentUpdates(), `[]`)
}

func TestUpdateAppUnknownApp(t *testing.T) {
	nas, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)

	_, err := registry.CallTool("update_app", map[string]interface{}{
		"app_name":              "missing",
		"custom_compose_config": decodeObject(t, traefikCompose),
	})
	if err == nil || !strings.Contains(err.Error(), "app missing not found") {
		t.Errorf("error = %v, want app missing not found", err)
	}
	assertJSON(t, nas.sentUpdates(), `[]`)
}

func TestUpdateAppSchemaRequiresOnlyAppName(t *testing.T) {
	_, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)

	for _, tool := range registry.ListTools() {
		if tool.Name != "update_app" {
			continue
		}
		assertJSON(t, tool.InputSchema["required"], `["app_name"]`)
		properties := tool.InputSchema["properties"].(map[string]interface{})
		for _, key := range []string{"values", "custom_compose_config"} {
			if _, ok := properties[key]; !ok {
				t.Errorf("update_app schema has no %s property", key)
			}
		}
		return
	}
	t.Fatal("update_app is not registered")
}

func TestQueryAppsReportsCustomApp(t *testing.T) {
	_, registry := startFakeAppNAS(t, "traefik", true, traefikCompose)

	out, err := registry.CallTool("query_apps", map[string]interface{}{"app_name": "traefik"})
	if err != nil {
		t.Fatalf("query_apps: %v", err)
	}
	if !strings.Contains(out, `"custom_app": true`) {
		t.Errorf("query_apps does not report custom_app:\n%s", out)
	}
}

func TestAppUpdatePayload(t *testing.T) {
	customApp := map[string]interface{}{"name": "traefik", "custom_app": true}
	catalogApp := map[string]interface{}{"name": "jellyfin", "custom_app": false}
	compose := decodeObject(t, traefikCompose)
	ixVolume := decodeObject(t, `{"storage": {"config": {"type": "ix_volume"}}}`)

	tests := []struct {
		name    string
		app     map[string]interface{}
		args    map[string]interface{}
		want    string
		wantErr string
	}{
		{
			name: "custom app takes its compose",
			app:  customApp,
			args: map[string]interface{}{"custom_compose_config": compose},
			want: `{"custom_compose_config": ` + traefikCompose + `}`,
		},
		{
			name: "custom app ignores empty values",
			app:  customApp,
			args: map[string]interface{}{"custom_compose_config": compose, "values": map[string]interface{}{}},
			want: `{"custom_compose_config": ` + traefikCompose + `}`,
		},
		{
			name:    "custom app rejects values",
			app:     customApp,
			args:    map[string]interface{}{"values": compose},
			wantErr: "traefik is a custom compose app",
		},
		{
			name:    "custom app needs a compose",
			app:     customApp,
			args:    map[string]interface{}{},
			wantErr: "custom_compose_config is required",
		},
		{
			name:    "custom app rejects an empty compose",
			app:     customApp,
			args:    map[string]interface{}{"custom_compose_config": map[string]interface{}{}},
			wantErr: "custom_compose_config is required",
		},
		{
			name: "catalog app takes values",
			app:  catalogApp,
			args: map[string]interface{}{"values": map[string]interface{}{"TZ": "UTC"}},
			want: `{"values": {"TZ": "UTC"}}`,
		},
		{
			name: "catalog app accepts empty values",
			app:  catalogApp,
			args: map[string]interface{}{"values": map[string]interface{}{}},
			want: `{"values": {}}`,
		},
		{
			name:    "catalog app rejects a compose",
			app:     catalogApp,
			args:    map[string]interface{}{"custom_compose_config": compose},
			wantErr: "jellyfin is a catalog app",
		},
		{
			name:    "catalog app needs values",
			app:     catalogApp,
			args:    map[string]interface{}{},
			wantErr: "values is required",
		},
		{
			name:    "catalog app values must be an object",
			app:     catalogApp,
			args:    map[string]interface{}{"values": "TZ=UTC"},
			wantErr: "values is required and must be an object",
		},
		{
			name:    "catalog app values keep the host path guard",
			app:     catalogApp,
			args:    map[string]interface{}{"values": ixVolume},
			wantErr: "ix_volume not allowed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := appUpdatePayload(tt.app, tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assertJSON(t, got, tt.want)
		})
	}
}
