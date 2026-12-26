package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// modernFront is a capable nginx profile for render-path regression tests.
var modernFront = xraycfg.NginxCapabilities{HTTP2Directive: true, HTTP3: true, StreamModule: true}

// TestD02UnprobedTLSFrontKeepsModernParityDefault proves the zero profile
// ("no front probed") renders the Bash-parity default: split `http2 on;` and
// QUIC listeners, which the bundled managed build accepts.
func TestD02UnprobedTLSFrontKeepsModernParityDefault(t *testing.T) {
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeTLS, Domain: "example.com", Transport: xraycfg.TransportWS,
		Port: tempEditPort(t), WSPort: tempEditPort(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	conf := g.NginxConf
	for _, needle := range []string{"listen 443 ssl reuseport;", "http2 on;", "listen 443 quic reuseport;"} {
		if !strings.Contains(conf, needle) {
			t.Errorf("unprobed site missing the parity-default %q:\n%s", needle, conf)
		}
	}
}

// TestD02LegacyTLSFrontOmitsHttp2DirectiveAndQuic proves the probed stock 1.18
// profile: no standalone `http2 on;`, no QUIC listener, and the legacy
// `listen ... ssl http2;` form.
func TestD02LegacyTLSFrontOmitsHttp2DirectiveAndQuic(t *testing.T) {
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeTLS, Domain: "example.com", Transport: xraycfg.TransportWS,
		Port: tempEditPort(t), WSPort: tempEditPort(t),
		FrontNginx: xraycfg.NginxCapabilities{Probed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	conf := g.NginxConf
	if strings.Contains(conf, "http2 on;") {
		t.Errorf("legacy site must not emit the standalone http2 on; directive:\n%s", conf)
	}
	if strings.Contains(conf, "quic") {
		t.Errorf("legacy site must not emit a QUIC listener:\n%s", conf)
	}
	if !strings.Contains(conf, "listen 443 ssl http2 reuseport;") {
		t.Errorf("legacy site must use the `listen ... ssl http2;` form:\n%s", conf)
	}
	for _, needle := range []string{
		"proxy_pass http://xray-ws-server;",
		"ssl_certificate       /etc/idleleo/cert/xray.crt;",
		"server_name           example.com;",
	} {
		if !strings.Contains(conf, needle) {
			t.Errorf("legacy site missing %q:\n%s", needle, conf)
		}
	}
}

// TestD02ModernTLSFrontRendersHttp2AndQuic proves a modern build keeps the
// split `http2 on;` directive and adds QUIC listeners when HTTP/3 is built in.
func TestD02ModernTLSFrontRendersHttp2AndQuic(t *testing.T) {
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeTLS, Domain: "example.com", Transport: xraycfg.TransportWS,
		Port: tempEditPort(t), WSPort: tempEditPort(t), FrontNginx: modernFront,
	})
	if err != nil {
		t.Fatal(err)
	}
	conf := g.NginxConf
	for _, needle := range []string{
		"listen 443 ssl reuseport;",
		"listen [::]:443 ssl reuseport;",
		"http2 on;",
		"listen 443 quic reuseport;",
		"listen [::]:443 quic reuseport;",
	} {
		if !strings.Contains(conf, needle) {
			t.Errorf("modern site missing %q:\n%s", needle, conf)
		}
	}
}

// TestD02ModernWithoutHTTP3OmitsQuic proves the http2 directive is independent
// of QUIC: a modern build without HTTP/3 keeps `http2 on;` but no quic line.
func TestD02ModernWithoutHTTP3OmitsQuic(t *testing.T) {
	cap := xraycfg.NginxCapabilities{HTTP2Directive: true, HTTP3: false, StreamModule: true}
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeTLS, Domain: "example.com", Transport: xraycfg.TransportWS,
		Port: tempEditPort(t), WSPort: tempEditPort(t), FrontNginx: cap,
	})
	if err != nil {
		t.Fatal(err)
	}
	conf := g.NginxConf
	if !strings.Contains(conf, "http2 on;") {
		t.Errorf("modern site should keep http2 on;:\n%s", conf)
	}
	if strings.Contains(conf, "quic") {
		t.Errorf("build without HTTP/3 must not emit a QUIC listener:\n%s", conf)
	}
}

// TestD03StreamFrontRefusedWithoutStreamModule proves a Reality+Nginx or
// balance-primary front is refused at provisioning time instead of writing a
// stream{} block a build without the stream module would reject at nginx -t.
func TestD03StreamFrontRefusedWithoutStreamModule(t *testing.T) {
	cases := []struct {
		mode string
		role string
	}{
		{xraycfg.ModeRealityNginx, ""},
		{xraycfg.ModeRealityBalance, xraycfg.BalanceRolePrimary},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			root := sandbox(t)
			stubManagedNginx(t, nil, nil)
			oldDetector := nginxCapDetector
			nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
				return xraycfg.NginxCapabilities{Probed: true}
			}
			defer func() { nginxCapDetector = oldDetector }()

			_, err := Install(context.Background(), InstallSpec{
				Root: root, SourceBinary: stubXray(t), Mode: tc.mode, BalanceRole: tc.role,
				Port: 8443, Domain: "example.com", NoService: true,
			})
			if err == nil || !strings.Contains(err.Error(), "stream module") {
				t.Errorf("%s: want a stream-module refusal, got %v", tc.mode, err)
			}
		})
	}
}

// TestD03StreamFrontRendersWhenModuleAvailable proves the stream block is
// emitted for both fronted Reality modes once the module is detected.
func TestD03StreamFrontRendersWhenModuleAvailable(t *testing.T) {
	realityNginx, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeRealityNginx, Domain: "example.com", Port: 8443,
		FrontNginx: xraycfg.NginxCapabilities{StreamModule: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(realityNginx.NginxConf, "stream {") {
		t.Errorf("reality-nginx stream block missing:\n%s", realityNginx.NginxConf)
	}

	balancePrimary, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeRealityBalance, BalanceRole: xraycfg.BalanceRolePrimary, Port: 8443,
		ServerNames: []string{"example.com"},
		FrontNginx:  xraycfg.NginxCapabilities{StreamModule: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(balancePrimary.NginxConf, "stream {") {
		t.Errorf("balance primary stream block missing:\n%s", balancePrimary.NginxConf)
	}
}

// TestD03RelayInstallRefusedWithoutStreamModule drives the deploy relay path:
// a stream-less build must be refused before the relay fragment is written,
// and no relay-stream.conf should land in the managed directory.
func TestD03RelayInstallRefusedWithoutStreamModule(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	oldDetector := nginxCapDetector
	nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
		return xraycfg.NginxCapabilities{Probed: true}
	}
	defer func() { nginxCapDetector = oldDetector }()

	_, err := InstallRelay(context.Background(), RelayInstallSpec{
		Root: root, BackendHost: "origin.example.com", BackendPort: 443,
		ListenPort: 8443, ListenAddress: "0.0.0.0", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "stream module") {
		t.Fatalf("relay on a stream-less build must be refused: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc/idleleo/conf/nginx/relay-stream.conf")); !os.IsNotExist(statErr) {
		t.Fatal("relay fragment must not be written when the stream module is unavailable")
	}
}

// writeSelfSignedCert writes a throwaway ECDSA certificate/key pair into dir
// and returns their paths. It is only used so the real nginx -t check has a
// readable PEM to load; it is never a deployed credential.
func writeSelfSignedCert(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert = filepath.Join(dir, "cert.pem")
	key = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestD02LegacySitePassesRealNginxT renders the legacy-profile TLS site and
// validates it against the real host nginx binary with `nginx -t`. The test
// skips when no nginx binary is available; permission/path restrictions that
// still block the run are reported through the failure message rather than
// faked.
func TestD02LegacySitePassesRealNginxT(t *testing.T) {
	const bin = "/usr/sbin/nginx"
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("nginx binary not available: %v", err)
	}

	tmp := t.TempDir()
	for _, dir := range []string{"body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		if err := os.MkdirAll(filepath.Join(tmp, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := writeSelfSignedCert(t, tmp)
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeTLS, Domain: "example.com", Transport: xraycfg.TransportWS,
		Port: tempEditPort(t), PublicPort: tempEditPort(t), RedirectPort: tempEditPort(t), WSPort: tempEditPort(t), CertFile: cert, KeyFile: key,
		FrontNginx: xraycfg.NginxCapabilities{Probed: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	fragDir := filepath.Join(tmp, "frags")
	if err := os.MkdirAll(fragDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rewrite := func(body string) string {
		return strings.ReplaceAll(body, "/etc/idleleo/conf/nginx", fragDir)
	}
	for name, body := range g.NginxFragments {
		if err := os.WriteFile(filepath.Join(fragDir, name), []byte(rewrite(body)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var wrapper strings.Builder
	wrapper.WriteString("worker_processes 1;\n")
	// In a user namespace the only mapped uid is root; running the worker as
	// root avoids a chown to the unmapped nobody uid.
	wrapper.WriteString("user root;\n")
	wrapper.WriteString("pid " + filepath.Join(tmp, "nginx.pid") + ";\n")
	wrapper.WriteString("error_log " + filepath.Join(tmp, "error.log") + " notice;\n")
	wrapper.WriteString("events { worker_connections 128; }\n")
	wrapper.WriteString("http {\n")
	wrapper.WriteString("access_log " + filepath.Join(tmp, "access.log") + ";\n")
	wrapper.WriteString("client_body_temp_path " + filepath.Join(tmp, "body") + ";\n")
	wrapper.WriteString("proxy_temp_path " + filepath.Join(tmp, "proxy") + ";\n")
	wrapper.WriteString("fastcgi_temp_path " + filepath.Join(tmp, "fastcgi") + ";\n")
	wrapper.WriteString("uwsgi_temp_path " + filepath.Join(tmp, "uwsgi") + ";\n")
	wrapper.WriteString("scgi_temp_path " + filepath.Join(tmp, "scgi") + ";\n")
	wrapper.WriteString(rewrite(g.NginxConf) + "\n")
	wrapper.WriteString("include " + filepath.Join(fragDir, "*.conf") + ";\n")
	wrapper.WriteString("}\n")

	wrapperPath := filepath.Join(tmp, "nginx.conf")
	if err := os.WriteFile(wrapperPath, []byte(wrapper.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := host.Run(context.Background(), host.ExecSpec{
		Path: bin, Args: []string{"-t", "-c", wrapperPath, "-p", tmp}, Timeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatalf("nginx -t could not run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("legacy site rejected by nginx -t (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
}
