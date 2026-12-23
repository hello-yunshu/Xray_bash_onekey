package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestXrayTargetProbeCommandJSON(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{
		"--lang", "en", "xray", "target-probe", "--host", host, "--port", portText, "--json",
	}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	var report xraycfg.CamouflageReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v (%s)", err, out.String())
	}
	if report.Host != host || report.Port != port || report.Tool != "go-tls" {
		t.Fatalf("report identity = %+v", report)
	}
	if !report.TLS13 || !report.X25519 || !report.HTTP2 || report.Redirect {
		t.Fatalf("report capabilities = %+v", report)
	}

	for _, args := range [][]string{
		{"xray", "target-probe"},
		{"xray", "target-probe", "--host", host, "--port", "70000"},
		{"xray", "target-probe", "--host", host, "--port", "abc"},
	} {
		var badOut, badErr bytes.Buffer
		badCode := Run(context.Background(), append([]string{"--lang", "en"}, args...), Options{
			In: strings.NewReader(""), Out: &badOut, Err: &badErr,
		})
		if badCode != 2 {
			t.Fatalf("%v code=%d err=%s, want 2", args, badCode, badErr.String())
		}
	}
}
