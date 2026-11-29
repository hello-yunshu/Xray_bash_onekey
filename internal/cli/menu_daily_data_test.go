package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestReadMenuDailyDataReportsNodeObjectsWithoutCredentials(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
				{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}},
			{"tag":"metrics","port":10085,"protocol":"dokodemo-door","settings":{"clients":[]}},
			{"tag":"second","port":8443,"protocol":"vless","settings":{"clients":[
				{"id":"33333333-3333-4333-8333-333333333333","email":"carol"}
			]},"streamSettings":{"network":"ws","security":"none"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	configPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	configBefore, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	metadataPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	metadataBefore, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}

	data := readMenuDailyData(context.Background(), root, "en")
	if data.Installation.State != menuDataKnown || !data.Installation.Value {
		t.Fatalf("installation = %#v", data.Installation)
	}
	if data.Role.State != menuDataKnown || data.Role.Value != "node" {
		t.Fatalf("role = %#v", data.Role)
	}
	if data.PublicPort.State != menuDataKnown || data.PublicPort.Value != "443" {
		t.Fatalf("public port = %#v", data.PublicPort)
	}
	if data.XrayService.State != menuDataUnknown || data.NginxService.State != menuDataUnknown {
		t.Fatalf("sandbox services must remain unknown: xray=%#v nginx=%#v", data.XrayService, data.NginxService)
	}
	if data.Inbounds.State != menuDataKnown || len(data.Inbounds.Value) != 3 {
		t.Fatalf("inbounds = %#v", data.Inbounds)
	}
	first := data.Inbounds.Value[0]
	if first.Index != 0 || first.Tag != "front" || first.UserCount.State != menuDataKnown || first.UserCount.Value != 2 {
		t.Fatalf("first inbound = %#v", first)
	}
	if len(first.Users.Value) != 2 || first.Users.Value[0].DisplayName != "alice" || first.Users.Value[1].DisplayName != "bob" {
		t.Fatalf("first users = %#v", first.Users)
	}
	if first.Users.Value[0].Primary != true || first.Users.Value[1].Primary {
		t.Fatalf("primary flags = %#v", first.Users.Value)
	}
	if data.Inbounds.Value[1].Users.State != menuDataNotApplicable || data.Inbounds.Value[1].UserCount.State != menuDataNotApplicable {
		t.Fatalf("non-VLESS user applicability = %#v", data.Inbounds.Value[1])
	}
	if task := menuDailyTaskByID(data, menuTaskUsersRemove); task.State != menuDataAmbiguous || task.CandidateCount != 2 {
		t.Fatalf("multiple candidate inbound task = %#v", task)
	}
	if task := menuDailyTaskByID(data, menuTaskShare); task.State != menuDataAmbiguous {
		t.Fatalf("share must require explicit inbound selection: %#v", task)
	}

	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
	} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("menu snapshot leaked a UUID: %s", encoded)
		}
	}
	configAfter, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	metadataAfter, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) != string(configBefore) || string(metadataAfter) != string(metadataBefore) {
		t.Fatal("read-only snapshot modified runtime config or ownership metadata")
	}
}

func TestReadMenuDailyDataRelayMarksXrayTasksNotApplicable(t *testing.T) {
	root := t.TempDir()
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", []byte(`{"schemaVersion":1,"activeEngine":"xray","role":"relay","tls":"None","transport":"None","runtimeConfigPath":"","runtimeSha256":"","ownedResources":["etc/idleleo/conf/nginx/relay-stream.conf"],"updatedAt":"2026-11-29T00:00:00Z"}`), 0o600)

	data := readMenuDailyData(context.Background(), root, "en")
	if data.Installation.State != menuDataKnown || data.Role.Value != "relay" {
		t.Fatalf("relay identity = %#v/%#v", data.Installation, data.Role)
	}
	if data.XrayService.State != menuDataNotApplicable || data.Inbounds.State != menuDataNotApplicable {
		t.Fatalf("relay Xray applicability = service:%#v inbounds:%#v", data.XrayService, data.Inbounds)
	}
	if data.NginxService.State != menuDataUnknown {
		t.Fatalf("sandbox Nginx service must be unknown, got %#v", data.NginxService)
	}
	if data.PublicPort.State != menuDataUnknown {
		t.Fatalf("relay port is not recorded in typed status and must be unknown, got %#v", data.PublicPort)
	}
	for _, id := range []string{menuTaskShare, menuTaskUsersList, menuTaskUsersAdd, menuTaskUsersRemove, menuTaskUsersUUID} {
		if task := menuDailyTaskByID(data, id); task.State != menuDataNotApplicable {
			t.Errorf("relay task %s = %#v", id, task)
		}
	}
	if task := menuDailyTaskByID(data, menuTaskPublicPort); task.State != menuDataUnknown {
		t.Errorf("relay public port task = %#v", task)
	}
}

func TestReadMenuDailyDataNotInstalledAndBrokenRuntimeAreExplicit(t *testing.T) {
	t.Run("not installed", func(t *testing.T) {
		data := readMenuDailyData(context.Background(), t.TempDir(), "en")
		if data.Installation.State != menuDataNotInstalled || data.Inbounds.State != menuDataNotApplicable {
			t.Fatalf("missing installation = %#v", data)
		}
		if menuDailyTaskByID(data, menuTaskUsersAdd).State != menuDataNotInstalled {
			t.Fatalf("missing install task state = %#v", menuDailyTaskByID(data, menuTaskUsersAdd))
		}
	})
	t.Run("runtime config missing", func(t *testing.T) {
		root := t.TempDir()
		writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", []byte(`{"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"Reality","transport":"xhttp","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","runtimeSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ownedResources":[],"updatedAt":"2026-11-29T00:00:00Z"}`), 0o600)
		data := readMenuDailyData(context.Background(), root, "en")
		if data.Installation.State != menuDataError || data.Inbounds.State != menuDataError {
			t.Fatalf("broken runtime must be an explicit error: %#v", data)
		}
		if menuDailyTaskByID(data, menuTaskUsersRemove).State != menuDataError {
			t.Fatalf("broken-runtime task = %#v", menuDailyTaskByID(data, menuTaskUsersRemove))
		}
	})
}

func menuDailyNodeFixture(t *testing.T, configJSON string) string {
	t.Helper()
	root := t.TempDir()
	config := []byte(configJSON)
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/xray/config.json", config, 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "Reality", Transport: "xhttp",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json", RuntimeSHA256: store.HashBytes(config),
		OwnedResources: []string{"etc/idleleo/conf/nginx/00-xray.conf"},
		UpdatedAt:      "2026-11-29T00:00:00Z", Install: &store.InstallSnapshot{Port: 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)
	return root
}

func writeMenuDailyFixture(t *testing.T, root, rel string, content []byte, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, mode); err != nil {
		t.Fatal(err)
	}
}

func menuDailyTaskByID(data menuDailyData, id string) menuDailyTask {
	for _, task := range data.Tasks {
		if task.ID == id {
			return task
		}
	}
	return menuDailyTask{}
}
