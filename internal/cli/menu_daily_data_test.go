package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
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

func TestReadMenuDailyDataCarriesBalanceRoleForEditApplicability(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":9443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"raw","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	var meta store.Metadata
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	meta.BalanceRole = "secondary"
	raw, _ = json.Marshal(meta)
	if err := os.WriteFile(metaPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	data := readMenuDailyData(context.Background(), root, "en")
	if data.BalanceRole != "secondary" {
		t.Fatalf("BalanceRole=%q, want secondary", data.BalanceRole)
	}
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

func menuDailyTLSNodeFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	config := []byte(`{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}]},"streamSettings":{"network":"tcp","security":"tls"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/xray/config.json", config, 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "TLS", Transport: "tcp",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json", RuntimeSHA256: store.HashBytes(config),
		OwnedResources: []string{"etc/idleleo/conf/nginx/00-xray.conf"},
		UpdatedAt:      "2026-11-30T00:00:00Z", Install: &store.InstallSnapshot{Port: 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)
	return root
}

func writeMenuDailyCertificate(t *testing.T, root string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "menu-fixture.invalid"},
		DNSNames: []string{"menu-fixture.invalid"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/cert/xray.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	writeMenuDailyFixture(t, root, "etc/idleleo/cert/xray.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func TestReadMenuDailyDataReportsCertificateApplicability(t *testing.T) {
	realityRoot := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"xhttp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	if data := readMenuDailyData(context.Background(), realityRoot, "en"); data.Certificate.State != menuDataNotApplicable {
		t.Fatalf("Reality certificate state = %#v, want not-applicable", data.Certificate)
	}

	tlsRoot := menuDailyTLSNodeFixture(t)
	if data := readMenuDailyData(context.Background(), tlsRoot, "en"); data.Certificate.State != menuDataKnown || !data.Certificate.Value.Missing {
		t.Fatalf("missing certificate state = %#v, want known/missing", data.Certificate)
	}
	writeMenuDailyCertificate(t, tlsRoot, time.Now().Add(45*24*time.Hour))
	data := readMenuDailyData(context.Background(), tlsRoot, "en")
	if data.Certificate.State != menuDataKnown || data.Certificate.Value.Missing || data.Certificate.Value.Due {
		t.Fatalf("valid certificate state = %#v", data.Certificate)
	}
	if data.Certificate.Value.RemainingDays < 40 || data.Certificate.Value.RemainingDays > 45 {
		t.Fatalf("remaining days = %d, want about 45", data.Certificate.Value.RemainingDays)
	}
}

func TestReadMenuDailyDataReportsOnlyResidualTransactions(t *testing.T) {
	root := menuDailyTLSNodeFixture(t)
	writeMenuDailyFixture(t, root, "var/lib/idleleo/transactions/phase01.json", []byte(`[{"id":"tx-done","state":"COMMITTED","oldSha256":"a"},{"id":"tx-residual","state":"RECOVERY_REQUIRED","oldSha256":"b","updatedAt":"2026-11-30T01:00:00Z"}]`), 0o600)
	data := readMenuDailyData(context.Background(), root, "en")
	if data.PendingTxn.State != menuDataKnown || data.PendingTxn.Value.State != "RECOVERY_REQUIRED" || data.PendingTxn.Value.ID != "tx-residual" {
		t.Fatalf("residual transaction = %#v", data.PendingTxn)
	}

	cleanRoot := menuDailyTLSNodeFixture(t)
	writeMenuDailyFixture(t, cleanRoot, "var/lib/idleleo/transactions/phase01.json", []byte(`[{"id":"tx-done","state":"COMMITTED","oldSha256":"a","updatedAt":"2026-11-30T01:00:00Z"}]`), 0o600)
	clean := readMenuDailyData(context.Background(), cleanRoot, "en")
	if clean.PendingTxn.State != menuDataNotApplicable {
		t.Fatalf("committed transaction must not be residual: %#v", clean.PendingTxn)
	}
	if advice, ok := menuHomeAdvice("en", clean); ok {
		for _, row := range advice {
			if strings.Contains(row.Text, i18n.T("en", "menu.home.txnAdvice")) {
				t.Fatalf("a committed transaction must not produce transaction advice: %#v", advice)
			}
		}
	}
}

func TestReadMenuDailyDataRelayForwardsUnverifiedWithTarget(t *testing.T) {
	root := t.TempDir()
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/nginx/relay-stream.conf", []byte("stream {\n  server {\n    listen 0.0.0.0:8443;\n    proxy_pass 10.0.0.5:443;\n  }\n}\n"), 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "relay", TLS: "None",
		OwnedResources: []string{"etc/idleleo/conf/nginx/relay-stream.conf"},
		UpdatedAt:      "2026-11-30T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)
	data := readMenuDailyData(context.Background(), root, "en")
	if data.Relay.State != menuDataKnown || data.Relay.Value.Listener != "0.0.0.0:8443" || data.Relay.Value.Backend != "10.0.0.5:443" {
		t.Fatalf("relay fragment = %#v", data.Relay)
	}
	if data.PublicPort.State != menuDataKnown || data.PublicPort.Value != "8443" {
		t.Fatalf("relay public port = %#v", data.PublicPort)
	}
	if data.Forwarding.State != menuDataUnknown {
		t.Fatalf("forwarding must stay unverified without a real client: %#v", data.Forwarding)
	}
	if data.Certificate.State != menuDataNotApplicable {
		t.Fatalf("relay certificate = %#v, want not-applicable", data.Certificate)
	}
}

func TestRenderRelayHomeDistinguishesNginxFromForwarding(t *testing.T) {
	data := emptyMenuDailyData()
	data.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
	data.Role = menuDataValue[string]{State: menuDataKnown, Value: "relay"}
	data.NginxService = menuDataValue[string]{State: menuDataKnown, Value: "active"}
	data.Relay = menuDataValue[menuRelayInfo]{State: menuDataKnown, Value: menuRelayInfo{Listener: "0.0.0.0:8443", Backend: "10.0.0.5:443"}}
	data.Forwarding = menuValueUnverified()
	data.PublicPort = menuDataValue[string]{State: menuDataKnown, Value: "8443"}
	var out strings.Builder
	renderHomeData(Options{In: strings.NewReader(""), Out: &out}, config{lang: "en"}, data)
	text := out.String()
	for _, want := range []string{
		"10.0.0.5:443", "8443",
		i18n.T("en", "menu.home.relayLocalNA"),
		i18n.T("en", "menu.home.relayForwardUnverified"),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("relay home omitted %q: %q", want, text)
		}
	}
	if strings.Contains(text, i18n.T("en", "menu.home.relayForwardStopped")) {
		t.Errorf("running Nginx must not be shown as a forwarding outage: %q", text)
	}
	if strings.Contains(text, i18n.T("en", "menu.home.relayPort")) {
		t.Errorf("relay home repeats the listener's public port: %q", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.home.relayLocalNA")) {
		t.Errorf("relay home omitted the combined local Xray/users applicability note: %q", text)
	}
}

func menuValueUnverified() menuDataValue[bool] {
	return menuDataValue[bool]{State: menuDataUnknown, ReasonCode: "forwarding-not-verified"}
}
