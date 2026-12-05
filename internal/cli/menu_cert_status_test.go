package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

func TestMenuCertificateStatusLocalizesExpiryAndRenewalWithoutWrites(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuCertificateStatusFixture(t, time.Now().Add(45*24*time.Hour))
		before := menuStatusTreeHash(t, root)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("4\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s certificate status menu exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		text := menuComparableText(out.String())
		state := i18n.T(language, "menu.certStatus.state.valid")
		if !strings.Contains(text, menuComparableText(fmt.Sprintf(i18n.T(language, "menu.certStatus.statusLine"), state, i18n.T(language, "menu.certStatus.yes")))) {
			t.Errorf("%s localized certificate/key status missing: %q", language, out.String())
		}
		for _, key := range []string{"menu.certStatus.validityLine", "menu.certStatus.renewalLine"} {
			prefix := strings.SplitN(i18n.T(language, key), "%", 2)[0]
			if !strings.Contains(text, menuComparableText(prefix)) {
				t.Errorf("%s localized certificate detail %s missing: %q", language, key, out.String())
			}
		}
		for _, key := range []string{"menu.certStatus.timerInstalled", "menu.certStatus.resultOK"} {
			if !strings.Contains(text, menuComparableText(i18n.T(language, key))) {
				t.Errorf("%s localized certificate detail %s missing: %q", language, key, out.String())
			}
		}
		if !strings.Contains(text, menuComparableText(fmt.Sprintf(i18n.T(language, "menu.certStatus.durationDays"), 30))) {
			t.Errorf("%s localized renewal window duration missing: %q", language, out.String())
		}
		if after := menuStatusTreeHash(t, root); before != after {
			t.Errorf("%s read-only certificate menu changed fixture tree: %s -> %s", language, before, after)
		}
	}
}

func TestMenuCertificateStatusLocalizesExpiredAndMissingStates(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, tc := range []struct {
			name string
			cert time.Time
			key  string
		}{
			{name: "expired", cert: time.Now().Add(-24 * time.Hour), key: "menu.certStatus.state.expired"},
			{name: "due", cert: time.Now().Add(10 * 24 * time.Hour), key: "menu.certStatus.state.due"},
			{name: "missing", cert: time.Now().Add(45 * 24 * time.Hour), key: "menu.certStatus.state.missing"},
		} {
			t.Run(language+"/"+tc.name, func(t *testing.T) {
				root := menuCertificateStatusFixture(t, tc.cert)
				if tc.name == "missing" {
					if err := os.Remove(filepath.Join(root, "etc/idleleo/cert/xray.crt")); err != nil {
						t.Fatal(err)
					}
				}
				var out, errOut bytes.Buffer
				code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
					In: strings.NewReader("4\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
				})
				if code != 0 || errOut.Len() != 0 {
					t.Fatalf("%s %s status exit=%d stderr=%q", language, tc.name, code, errOut.String())
				}
				if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T(language, tc.key))) {
					t.Errorf("%s %s localized state missing: %q", language, tc.name, out.String())
				}
			})
		}
	}
}

func menuCertificateStatusFixture(t *testing.T, notAfter time.Time) string {
	t.Helper()
	root := menuInstalledTestRoot(t)
	write := func(relative string, body []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cert-fixture.invalid"},
		DNSNames: []string{"cert-fixture.invalid"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: notAfter,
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
	write(".idleleo-phase01-sandbox", []byte(host.SandboxMarkerValue+"\n"), 0o600)
	write("etc/idleleo/cert/xray.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	write("etc/idleleo/cert/xray.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	scheduleConfig, err := json.Marshal(schedule.Config{
		SchemaVersion: schedule.SchemaVersion, Jobs: []string{"cert-renew"},
		CertDomain: "cert-fixture.invalid", CertWebroot: "etc/idleleo/conf",
		CertFile: "etc/idleleo/cert/xray.crt", CertKeyFile: "etc/idleleo/cert/xray.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	write(schedule.ConfigRel, scheduleConfig, 0o600)
	write(schedule.TimerRel, []byte("fixture-only timer unit\n"), 0o644)
	state, err := json.Marshal(schedule.State{
		SchemaVersion: schedule.SchemaVersion,
		Jobs: map[string]schedule.JobState{
			"cert-renew": {LastRun: "2026-11-29T01:02:03Z", Result: "ok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(schedule.StateRel, state, 0o600)
	return root
}

func menuStatusTreeHash(t *testing.T, root string) string {
	t.Helper()
	var records []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		records = append(records, filepath.ToSlash(relative)+"="+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.Join(records, "\n")))
	return hex.EncodeToString(sum[:])
}
