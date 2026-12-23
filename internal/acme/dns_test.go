package acme

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestValidateConfigDNS01AndEAB(t *testing.T) {
	hook := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := Config{
		DirectoryURL: "https://acme.example/dir",
		CertFile:     "/tmp/cert.pem",
		KeyFile:      "/tmp/key.pem",
	}
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "http-01 rejects wildcard",
			mutate: func(c *Config) {
				c.Domain, c.Webroot = "*.example.com", "/tmp/webroot"
			},
			wantErr: "invalid ACME domain",
		},
		{
			name: "dns-01 accepts wildcard with exec hook",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider, c.DNSHook = "*.example.com", DNS01Challenge, DNSProviderExec, hook
			},
		},
		{
			name: "dns-01 requires provider",
			mutate: func(c *Config) {
				c.Domain, c.Challenge = "*.example.com", DNS01Challenge
			},
			wantErr: "unsupported DNS provider",
		},
		{
			name: "exec requires hook",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider = "*.example.com", DNS01Challenge, DNSProviderExec
			},
			wantErr: "--dns-hook",
		},
		{
			name: "exec rejects non executable hook",
			mutate: func(c *Config) {
				plain := filepath.Join(t.TempDir(), "plain")
				_ = os.WriteFile(plain, []byte("x"), 0o644)
				c.Domain, c.Challenge, c.DNSProvider, c.DNSHook = "*.example.com", DNS01Challenge, DNSProviderExec, plain
			},
			wantErr: "regular executable file",
		},
		{
			name: "rfc2136 requires nameserver",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider = "example.com", DNS01Challenge, DNSProviderRFC2136
			},
			wantErr: "--dns-nameserver",
		},
		{
			name: "rfc2136 tsig key requires secret",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider = "example.com", DNS01Challenge, DNSProviderRFC2136
				c.DNSNameserver, c.DNSTSIGKey = "127.0.0.1:5353", "key"
			},
			wantErr: "--dns-tsig-secret",
		},
		{
			name: "rfc2136 rejects bad tsig secret",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider = "example.com", DNS01Challenge, DNSProviderRFC2136
				c.DNSNameserver, c.DNSTSIGKey, c.DNSTSIGSecret = "127.0.0.1:5353", "key", "not base64!"
			},
			wantErr: "base64",
		},
		{
			name: "rfc2136 accepts nameserver without port",
			mutate: func(c *Config) {
				c.Domain, c.Challenge, c.DNSProvider = "example.com", DNS01Challenge, DNSProviderRFC2136
				c.DNSNameserver = "127.0.0.1"
			},
		},
		{
			name: "eab requires both values",
			mutate: func(c *Config) {
				c.Domain, c.Webroot = "example.com", "/tmp/webroot"
				c.EABKid = "kid-only"
			},
			wantErr: "provided together",
		},
		{
			name: "eab rejects invalid hmac",
			mutate: func(c *Config) {
				c.Domain, c.Webroot = "example.com", "/tmp/webroot"
				c.EABKid, c.EABHMAC = "kid", "***"
			},
			wantErr: "EAB HMAC",
		},
		{
			name: "eab accepts valid pair",
			mutate: func(c *Config) {
				c.Domain, c.Webroot = "example.com", "/tmp/webroot"
				c.EABKid, c.EABHMAC = "kid", base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
			},
		},
		{
			name: "unknown challenge rejected",
			mutate: func(c *Config) {
				c.Domain, c.Webroot, c.Challenge = "example.com", "/tmp/webroot", "tls-alpn-01"
			},
			wantErr: "unsupported ACME challenge",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			err := validateConfig(cfg)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestExecDNSProviderRunsHookWithChallengeRecord(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hook.log")
	hook := filepath.Join(dir, "hook.sh")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s|%%s|%%s\\n' \"$1\" \"$2\" \"$3\" >> %q\n", logPath)
	if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	provider := &execDNSProvider{program: hook, propagationTimeout: time.Second, pollingInterval: 100 * time.Millisecond}
	keyAuth := "token.thumbprint"
	if err := provider.Present(context.Background(), "*.example.test", "token", keyAuth); err != nil {
		t.Fatalf("present: %v", err)
	}
	if err := provider.CleanUp(context.Background(), "*.example.test", "token", keyAuth); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	_, wantValue := challengeRecord("*.example.test", keyAuth)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("hook log = %q, want 2 lines", string(raw))
	}
	if lines[0] != "present|_acme-challenge.example.test.|"+wantValue {
		t.Fatalf("present args = %q", lines[0])
	}
	if lines[1] != "cleanup|_acme-challenge.example.test.|"+wantValue {
		t.Fatalf("cleanup args = %q", lines[1])
	}
	// Value must be base64url(sha256(keyAuth)), not the raw key authorization.
	sum := sha256.Sum256([]byte(keyAuth))
	if wantValue != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("challenge value = %q is not the RFC 8555 TXT digest", wantValue)
	}

	failHook := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(failHook, []byte("#!/bin/sh\necho provider-denied >&2\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	failing := &execDNSProvider{program: failHook}
	if err := failing.Present(context.Background(), "example.test", "token", keyAuth); err == nil || !strings.Contains(err.Error(), "provider-denied") {
		t.Fatalf("failing hook error = %v", err)
	}
}

type testDNSServer struct {
	udp   *dns.Server
	tcp   *dns.Server
	mu    sync.Mutex
	zone  string
	txt   map[string]map[string]bool
	tsig  map[string]string
	port  int
	close func()
}

func startTestDNSServer(t *testing.T, zone string, tsig map[string]string) *testDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr)
	port := addr.Port
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	srv := &testDNSServer{zone: dns.Fqdn(zone), txt: map[string]map[string]bool{}, tsig: tsig, port: port}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.IsTsig() != nil && w.TsigStatus() != nil {
			resp := new(dns.Msg)
			resp.SetRcode(r, dns.RcodeNotAuth)
			_ = w.WriteMsg(resp)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true
		if t := r.IsTsig(); t != nil {
			resp.SetTsig(t.Hdr.Name, t.Algorithm, 300, time.Now().Unix())
		}
		switch r.Opcode {
		case dns.OpcodeUpdate:
			srv.mu.Lock()
			for _, rr := range r.Ns {
				txt, ok := rr.(*dns.TXT)
				if !ok {
					continue
				}
				name := dns.Fqdn(txt.Hdr.Name)
				value := strings.Join(txt.Txt, "")
				switch txt.Hdr.Class {
				case dns.ClassNONE:
					delete(srv.txt[name], value)
				case dns.ClassANY:
					delete(srv.txt, name)
				default:
					if srv.txt[name] == nil {
						srv.txt[name] = map[string]bool{}
					}
					srv.txt[name][value] = true
				}
			}
			srv.mu.Unlock()
		default:
			for _, q := range r.Question {
				qname := dns.Fqdn(q.Name)
				if q.Qtype == dns.TypeSOA && strings.HasSuffix(qname, srv.zone) {
					resp.Answer = append(resp.Answer, &dns.SOA{
						Hdr:    dns.RR_Header{Name: qname, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
						Ns:     "ns1." + zone + ".",
						Mbox:   "hostmaster." + zone + ".",
						Serial: 1, Refresh: 60, Retry: 60, Expire: 3600, Minttl: 60,
					})
				}
				if q.Qtype == dns.TypeTXT {
					srv.mu.Lock()
					for value := range srv.txt[qname] {
						resp.Answer = append(resp.Answer, &dns.TXT{
							Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
							Txt: []string{value},
						})
					}
					srv.mu.Unlock()
				}
			}
		}
		_ = w.WriteMsg(resp)
	})
	accept := func(dh dns.Header) dns.MsgAcceptAction {
		if dh.Bits&(1<<15) != 0 {
			return dns.MsgIgnore
		}
		if int(dh.Bits>>11)&0xF == dns.OpcodeUpdate {
			return dns.MsgAccept
		}
		return dns.DefaultMsgAcceptFunc(dh)
	}
	srv.udp = &dns.Server{PacketConn: pc, Handler: handler, MsgAcceptFunc: accept}
	srv.tcp = &dns.Server{Listener: ln, Handler: handler, MsgAcceptFunc: accept}
	if len(tsig) > 0 {
		srv.udp.TsigSecret = tsig
		srv.tcp.TsigSecret = tsig
	}
	go func() { _ = srv.udp.ActivateAndServe() }()
	go func() { _ = srv.tcp.ActivateAndServe() }()
	srv.close = func() {
		_ = srv.udp.Shutdown()
		_ = srv.tcp.Shutdown()
	}
	t.Cleanup(srv.close)
	return srv
}

func (s *testDNSServer) hasTXT(name, value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.txt[dns.Fqdn(name)][value]
}

func TestRFC2136ProviderPresentCleanupAndTSIG(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	srv := startTestDNSServer(t, "example.test", map[string]string{"acme-key": secret, "acme-key.": secret})
	keyAuth := "token-thumb"
	_, wantValue := challengeRecord("host.example.test", keyAuth)

	unsigned := &rfc2136Provider{
		server:             fmt.Sprintf("127.0.0.1:%d", srv.port),
		propagationTimeout: time.Second,
		pollingInterval:    100 * time.Millisecond,
	}
	if err := unsigned.Present(context.Background(), "host.example.test", "token-thumb", keyAuth); err != nil {
		t.Fatalf("unsigned present: %v", err)
	}
	if !srv.hasTXT("_acme-challenge.host.example.test.", wantValue) {
		t.Fatalf("TXT record was not inserted")
	}
	if err := unsigned.CleanUp(context.Background(), "host.example.test", "token-thumb", keyAuth); err != nil {
		t.Fatalf("unsigned cleanup: %v", err)
	}
	if srv.hasTXT("_acme-challenge.host.example.test.", wantValue) {
		t.Fatalf("TXT record was not removed")
	}

	signed := &rfc2136Provider{
		server:             fmt.Sprintf("127.0.0.1:%d", srv.port),
		zone:               "example.test",
		tsigKey:            "acme-key",
		tsigSecret:         secret,
		tsigAlgorithm:      dns.HmacSHA256,
		propagationTimeout: time.Second,
		pollingInterval:    100 * time.Millisecond,
	}
	if err := signed.Present(context.Background(), "*.example.test", "token-wild", keyAuth); err != nil {
		t.Fatalf("signed present: %v", err)
	}
	if !srv.hasTXT("_acme-challenge.example.test.", wantValue) {
		t.Fatalf("signed TXT record was not inserted")
	}
	if err := signed.CleanUp(context.Background(), "*.example.test", "token-wild", keyAuth); err != nil {
		t.Fatalf("signed cleanup: %v", err)
	}

	bad := &rfc2136Provider{
		server:        fmt.Sprintf("127.0.0.1:%d", srv.port),
		zone:          "example.test",
		tsigKey:       "acme-key",
		tsigSecret:    base64.StdEncoding.EncodeToString([]byte("wrong-secret-here")),
		tsigAlgorithm: dns.HmacSHA256,
	}
	if err := bad.Present(context.Background(), "x.example.test", "token-bad", keyAuth); err == nil {
		t.Fatalf("signed update with a wrong TSIG secret was accepted")
	}
}

func TestNewDNSProviderRejectsMissingExecutable(t *testing.T) {
	cfg := Config{DNSProvider: DNSProviderExec, DNSHook: filepath.Join(t.TempDir(), "missing.sh")}
	if _, err := newDNSProvider(cfg); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("missing hook error = %v", err)
	}
}

// fakeACMEServer implements just enough of RFC 8555 to exercise newAccount and
// externalAccountBinding. It verifies the EAB JWS HMAC with the configured key.
func fakeACMEServer(t *testing.T, required bool, kid, hmacB64 string) (*httptest.Server, *[]string) {
	t.Helper()
	hmacKey, _ := decodeEABHMAC(hmacB64)
	var mu sync.Mutex
	seen := []string{}
	var srv *httptest.Server
	mux := http.NewServeMux()
	nonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", time.Now().UnixNano()))
	}
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		nonce(w)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   srv.URL + "/nonce",
			"newAccount": srv.URL + "/account",
			"newOrder":   srv.URL + "/order",
			"revokeCert": srv.URL + "/revoke",
			"keyChange":  srv.URL + "/keychange",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nonce(w)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		nonce(w)
		buf, _ := io.ReadAll(r.Body)
		var jws struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		_ = json.Unmarshal(buf, &jws)
		payloadRaw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		var payload map[string]json.RawMessage
		_ = json.Unmarshal(payloadRaw, &payload)
		eabRaw, hasEAB := payload["externalAccountBinding"]
		if !hasEAB {
			mu.Lock()
			seen = append(seen, "no-eab")
			mu.Unlock()
			if required {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:externalAccountRequired","detail":"EAB required"}`))
				return
			}
			w.Header().Set("Location", srv.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
			return
		}
		var eab struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		if err := json.Unmarshal(eabRaw, &eab); err != nil {
			http.Error(w, "bad eab json", http.StatusBadRequest)
			return
		}
		prot, _ := base64.RawURLEncoding.DecodeString(eab.Protected)
		var header map[string]any
		_ = json.Unmarshal(prot, &header)
		sig, _ := base64.RawURLEncoding.DecodeString(eab.Signature)
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write([]byte(eab.Protected + "." + eab.Payload))
		valid := hmac.Equal(mac.Sum(nil), sig) && header["kid"] == kid && header["alg"] == "HS256"
		mu.Lock()
		if valid {
			seen = append(seen, fmt.Sprintf("eab-valid:%v", header["kid"]))
		} else {
			seen = append(seen, fmt.Sprintf("eab-invalid:%v", header["kid"]))
		}
		mu.Unlock()
		if !valid {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"bad EAB"}`))
			return
		}
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unused", http.StatusNotFound) })
	srv = httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestEABRegistrationSucceedsAndMissingEABReportsHint(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	hmacB64 := base64.RawURLEncoding.EncodeToString(secret)
	srv, seen := fakeACMEServer(t, true, "kid-1", hmacB64)
	cfg := Config{
		DirectoryURL:   srv.URL + "/dir",
		Insecure:       true,
		AccountKeyFile: filepath.Join(t.TempDir(), "account.key"),
		StateFile:      filepath.Join(t.TempDir(), "account.json"),
		EABKid:         "kid-1",
		EABHMAC:        hmacB64,
		DNSProvider:    DNSProviderExec,
		DNSHook:        "/bin/true",
	}
	_, accountURL, err := newLegoClient(context.Background(), cfg)
	if err != nil {
		t.Fatalf("EAB registration failed: %v", err)
	}
	if accountURL == "" || !strings.Contains(accountURL, "/acct/1") {
		t.Fatalf("account URL = %q", accountURL)
	}
	if got := readAccountURL(cfg.StateFile, cfg.DirectoryURL); got != accountURL {
		t.Fatalf("persisted account URL = %q, want %q", got, accountURL)
	}
	if len(*seen) == 0 || (*seen)[0] != "eab-valid:kid-1" {
		t.Fatalf("server observations = %v", *seen)
	}

	// A fresh account key against the same EAB-required server without EAB
	// must fail with an actionable hint.
	noEAB := cfg
	noEAB.AccountKeyFile = filepath.Join(t.TempDir(), "account.key")
	noEAB.StateFile = filepath.Join(t.TempDir(), "account.json")
	noEAB.EABKid, noEAB.EABHMAC = "", ""
	_, _, err = newLegoClient(context.Background(), noEAB)
	if err == nil || !strings.Contains(err.Error(), "requires external account binding") {
		t.Fatalf("missing EAB error = %v", err)
	}

	// Wrong HMAC must be rejected by the server.
	wrong := cfg
	wrong.AccountKeyFile = filepath.Join(t.TempDir(), "account.key")
	wrong.StateFile = filepath.Join(t.TempDir(), "account.json")
	wrong.EABHMAC = base64.RawURLEncoding.EncodeToString([]byte("ffffffffffffffffffffffffffffffff"))
	_, _, err = newLegoClient(context.Background(), wrong)
	if err == nil {
		t.Fatalf("wrong EAB HMAC was accepted")
	}
}

func TestEABLoginUsesPersistedAccountWithoutRebinding(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	hmacB64 := base64.RawURLEncoding.EncodeToString(secret)
	srv, seen := fakeACMEServer(t, true, "kid-1", hmacB64)
	dir := t.TempDir()
	cfg := Config{
		DirectoryURL:   srv.URL + "/dir",
		Insecure:       true,
		AccountKeyFile: filepath.Join(dir, "account.key"),
		StateFile:      filepath.Join(dir, "account.json"),
		EABKid:         "kid-1",
		EABHMAC:        hmacB64,
		DNSProvider:    DNSProviderExec,
		DNSHook:        "/bin/true",
	}
	if _, _, err := newLegoClient(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	before := len(*seen)
	if _, accountURL, err := newLegoClient(context.Background(), cfg); err != nil || accountURL == "" {
		t.Fatalf("second login failed: url=%q err=%v", accountURL, err)
	}
	if len(*seen) != before {
		t.Fatalf("persisted account triggered another registration: %v", *seen)
	}
}

func TestExecDNSProviderTimeoutAndCleanupAfterPresentFailure(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hook.log")
	hook := filepath.Join(dir, "hook.sh")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s|%%s|%%s\n' "$1" "$2" "$3" >> %q
if [ "$1" = present ] && [ -f %q ]; then sleep 2; fi
if [ "$1" = cleanup ] && [ -f %q ]; then echo cleanup-denied >&2; exit 4; fi
`, logPath, filepath.Join(dir, "slow"), filepath.Join(dir, "fail-cleanup"))
	if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldTimeout := execHookTimeout
	execHookTimeout = 500 * time.Millisecond
	t.Cleanup(func() { execHookTimeout = oldTimeout })
	if err := os.WriteFile(filepath.Join(dir, "slow"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := &execDNSProvider{program: hook, propagationTimeout: time.Second, pollingInterval: 100 * time.Millisecond}
	keyAuth := "token.thumbprint"
	start := time.Now()
	if err := provider.Present(context.Background(), "example.test", "token", keyAuth); err == nil {
		t.Fatal("slow DNS hook must time out")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("DNS hook timeout was not bounded: %s", elapsed)
	}
	// After a failed Present, CleanUp still executes and removes the record.
	if err := provider.CleanUp(context.Background(), "example.test", "token", keyAuth); err != nil {
		t.Fatalf("cleanup after failed present: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	_, wantValue := challengeRecord("example.test", keyAuth)
	if !strings.Contains(string(raw), "present|_acme-challenge.example.test.|"+wantValue) ||
		!strings.Contains(string(raw), "cleanup|_acme-challenge.example.test.|"+wantValue) {
		t.Fatalf("hook log missing present/cleanup: %q", raw)
	}
	if err := os.WriteFile(filepath.Join(dir, "fail-cleanup"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := provider.CleanUp(context.Background(), "example.test", "token", keyAuth); err == nil || !strings.Contains(err.Error(), "cleanup-denied") {
		t.Fatalf("failing cleanup must surface provider diagnostics: %v", err)
	}
}

func TestNewDNSProviderNormalizesTSIGAlgorithm(t *testing.T) {
	base := Config{
		DNSProvider:      DNSProviderRFC2136,
		DNSNameserver:    "127.0.0.1:53",
		DNSTSIGKey:       "acme-update.",
		DNSTSIGSecret:    base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		DNSTSIGAlgorithm: "",
	}
	cases := []struct {
		in   string
		want string
	}{
		{"", dns.HmacSHA256},
		{"hmac-sha256", dns.HmacSHA256},
		{"HMAC-SHA256.", dns.HmacSHA256},
		{" hmac-sha512 ", dns.HmacSHA512},
		{"hmac-sha1", dns.HmacSHA1},
		{"HMAC-MD5.SIG-ALG.REG.INT.", dns.HmacMD5},
	}
	for _, tc := range cases {
		cfg := base
		cfg.DNSTSIGAlgorithm = tc.in
		p, err := newDNSProvider(cfg)
		if err != nil {
			t.Fatalf("algorithm %q rejected: %v", tc.in, err)
		}
		rfc, ok := p.(*rfc2136Provider)
		if !ok || rfc.tsigAlgorithm != tc.want {
			t.Fatalf("algorithm %q normalized to %#v, want %q", tc.in, p, tc.want)
		}
	}
	cfg := base
	cfg.DNSTSIGAlgorithm = "hmac-sha999"
	if _, err := newDNSProvider(cfg); err == nil || !strings.Contains(err.Error(), "unsupported RFC2136 TSIG algorithm") {
		t.Fatalf("invalid algorithm error = %v", err)
	}
}

func TestNewDNSProviderRejectsUnsafeHookPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := newDNSProvider(Config{DNSProvider: DNSProviderExec, DNSHook: "relative-hook.sh"}); err == nil {
		t.Fatal("relative dns hook path was accepted")
	}
	hook := filepath.Join(dir, "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hook, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := newDNSProvider(Config{DNSProvider: DNSProviderExec, DNSHook: hook}); err == nil {
		t.Fatal("group/world-writable dns hook was accepted")
	}
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := newDNSProvider(Config{DNSProvider: DNSProviderExec, DNSHook: hook}); err != nil {
		t.Fatalf("safe absolute hook was rejected: %v", err)
	}
}

// TestExecDNSProviderDoesNotInheritCallerEnv pins F-02: the DNS hook receives
// only the fixed minimal env; caller proxy/operator variables must not leak.
func TestExecDNSProviderDoesNotInheritCallerEnv(t *testing.T) {
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.log")
	hook := filepath.Join(dir, "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n/usr/bin/env >> '"+envLog+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_AUDIT_LEAK", "present")
	t.Setenv("http_proxy", "http://127.0.0.1:9999")
	provider := &execDNSProvider{program: hook, propagationTimeout: time.Second, pollingInterval: 100 * time.Millisecond}
	if err := provider.Present(context.Background(), "example.test", "token", "key-auth"); err != nil {
		t.Fatalf("present: %v", err)
	}
	raw, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"IDLELEO_AUDIT_LEAK", "http_proxy"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("caller env leaked into hook subprocess: %q in %q", leak, raw)
		}
	}
	for _, want := range []string{"HOME=/", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("minimal env missing %q in %q", want, raw)
		}
	}
}
