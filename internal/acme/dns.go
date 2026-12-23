package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
)

const (
	HTTP01Challenge = "http-01"
	DNS01Challenge  = "dns-01"

	DNSProviderExec    = "exec"
	DNSProviderRFC2136 = "rfc2136"
)

// execDNSProvider runs an operator supplied hook for each DNS-01 record:
//
//	<hook> present <fqdn> <value>
//	<hook> cleanup <fqdn> <value>
//
// The hook is the generic escape hatch for DNS services without a built-in
// driver; credentials stay in the hook's own environment and never enter the
// CLI audit line (flag values are redacted by the host write gate).
// execHookTimeout bounds one DNS hook invocation. It is a variable so tests
// can exercise timeout and cleanup behavior without sleeping a minute.
var execHookTimeout = 60 * time.Second

type execDNSProvider struct {
	program            string
	propagationTimeout time.Duration
	pollingInterval    time.Duration
}

func (p *execDNSProvider) Present(ctx context.Context, domain, token, keyAuth string) error {
	return p.run(ctx, "present", domain, keyAuth)
}

func (p *execDNSProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	return p.run(ctx, "cleanup", domain, keyAuth)
}

func (p *execDNSProvider) Timeout() (time.Duration, time.Duration) {
	return p.propagationTimeout, p.pollingInterval
}

// challengeRecord derives the DNS-01 record name and TXT digest per RFC 8555
// §8.4. A leading wildcard label is stripped: *.example.com is validated at
// _acme-challenge.example.com. CNAME delegation is left to the provider/hook.
func challengeRecord(domain, keyAuth string) (fqdn, value string) {
	base := strings.TrimPrefix(domain, "*.")
	base = strings.TrimSuffix(base, ".")
	sum := sha256.Sum256([]byte(keyAuth))
	return "_acme-challenge." + base + ".", base64.RawURLEncoding.EncodeToString(sum[:])
}

func (p *execDNSProvider) run(ctx context.Context, action, domain, keyAuth string) error {
	fqdn, value := challengeRecord(domain, keyAuth)
	runCtx, cancel := context.WithTimeout(ctx, execHookTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, p.program, action, fqdn, value)
	// Isolate the DNS hook from the caller's proxy variables, BASH_ENV, shell
	// options and other operator environment.
	cmd.Env = minimalSubprocessEnv()
	// A hook that spawns a background child holding stdout/stderr must not
	// defeat the timeout: close the pipes shortly after the hook context ends.
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg != "" {
			return fmt.Errorf("dns hook %s failed: %w: %s", action, err, msg)
		}
		return fmt.Errorf("dns hook %s failed: %w", action, err)
	}
	return nil
}

// rfc2136Provider performs RFC 2136 dynamic updates with optional TSIG. It
// uses the same miekg/dns library lego already depends on, so no extra DNS SDK
// is introduced. Multiple TXT values at the same name are supported because
// every update inserts or removes exactly one RR.
type rfc2136Provider struct {
	server             string
	zone               string
	tsigKey            string
	tsigSecret         string
	tsigAlgorithm      string
	propagationTimeout time.Duration
	pollingInterval    time.Duration
}

func (p *rfc2136Provider) Present(ctx context.Context, domain, token, keyAuth string) error {
	fqdn, value := challengeRecord(domain, keyAuth)
	return p.update(ctx, fqdn, value, true)
}

func (p *rfc2136Provider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	fqdn, value := challengeRecord(domain, keyAuth)
	return p.update(ctx, fqdn, value, false)
}

func (p *rfc2136Provider) Timeout() (time.Duration, time.Duration) {
	return p.propagationTimeout, p.pollingInterval
}

func (p *rfc2136Provider) update(ctx context.Context, fqdn, value string, insert bool) error {
	zone := p.zone
	if zone == "" {
		var err error
		zone, err = p.discoverZone(ctx, fqdn)
		if err != nil {
			return err
		}
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(zone))
	rr := &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn(fqdn),
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		Txt: []string{value},
	}
	if insert {
		m.Insert([]dns.RR{rr})
	} else {
		m.Remove([]dns.RR{rr})
	}
	client := &dns.Client{Timeout: 15 * time.Second}
	if p.tsigKey != "" {
		client.TsigSecret = map[string]string{dns.Fqdn(p.tsigKey): p.tsigSecret}
		m.SetTsig(dns.Fqdn(p.tsigKey), p.tsigAlgorithm, 300, time.Now().Unix())
	}
	resp, _, err := client.ExchangeContext(ctx, m, p.server)
	if err != nil {
		return fmt.Errorf("rfc2136 update %s: %w", fqdn, err)
	}
	if resp == nil {
		return fmt.Errorf("rfc2136 update %s: empty response", fqdn)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("rfc2136 update %s failed: %s", fqdn, dns.RcodeToString[resp.Rcode])
	}
	if p.tsigKey != "" && resp.IsTsig() == nil {
		return fmt.Errorf("rfc2136 update %s: server response was not TSIG signed", fqdn)
	}
	return nil
}

// discoverZone walks up the label tree until the configured server answers
// the SOA query authoritatively. An explicit --dns-zone always wins.
func (p *rfc2136Provider) discoverZone(ctx context.Context, fqdn string) (string, error) {
	client := &dns.Client{Timeout: 10 * time.Second}
	candidate := strings.TrimSuffix(dns.Fqdn(fqdn), ".")
	for {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(candidate), dns.TypeSOA)
		resp, _, err := client.ExchangeContext(ctx, m, p.server)
		if err != nil {
			return "", fmt.Errorf("rfc2136 discover zone for %s: %w", fqdn, err)
		}
		if resp != nil && resp.Rcode == dns.RcodeSuccess {
			for _, rr := range resp.Answer {
				if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(strings.TrimSuffix(soa.Hdr.Name, "."), candidate) {
					return candidate, nil
				}
			}
		}
		idx := strings.IndexByte(candidate, '.')
		if idx < 0 {
			break
		}
		next := candidate[idx+1:]
		if !strings.Contains(next, ".") {
			break
		}
		candidate = next
	}
	return "", fmt.Errorf("rfc2136 could not discover the zone for %s; pass --dns-zone", fqdn)
}

func (cfg Config) challengeType() string {
	if cfg.Challenge == "" {
		return HTTP01Challenge
	}
	return cfg.Challenge
}

// normalizeTSIGAlgorithm accepts operator input with or without the trailing
// dot and in any letter case, returning the canonical wire name understood by
// miekg/dns. The CLI documents "hmac-sha256" while the library constant is
// "hmac-sha256.", so both spellings must reach the same provider.
func normalizeTSIGAlgorithm(raw string) (string, error) {
	input := strings.ToLower(strings.TrimSpace(raw))
	if input == "" {
		return dns.HmacSHA256, nil
	}
	for _, candidate := range []string{dns.HmacSHA256, dns.HmacSHA512, dns.HmacSHA1, dns.HmacMD5} {
		canonical := strings.ToLower(candidate)
		if input == canonical || input == strings.TrimSuffix(canonical, ".") {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("unsupported RFC2136 TSIG algorithm %q", raw)
}

// newDNSProvider validates the provider settings and returns the challenge
// provider. Validation happens before any network or ACME account action.
func newDNSProvider(cfg Config) (challenge.Provider, error) {
	propagation := cfg.DNSPropagationTimeout
	if propagation == 0 {
		propagation = 60 * time.Second
	}
	polling := cfg.DNSPollingInterval
	if polling == 0 {
		polling = 2 * time.Second
	}
	if propagation < 0 || polling <= 0 {
		return nil, fmt.Errorf("DNS propagation timeout and polling interval must be positive")
	}
	switch cfg.DNSProvider {
	case DNSProviderExec:
		hook := cfg.DNSHook
		if hook == "" {
			return nil, fmt.Errorf("--dns-provider exec requires --dns-hook (or IDLELEO_ACME_DNS_HOOK)")
		}
		if !filepath.IsAbs(hook) {
			return nil, fmt.Errorf("dns hook %s must be an absolute path", hook)
		}
		info, err := os.Lstat(hook)
		if err != nil {
			return nil, fmt.Errorf("dns hook %s is unavailable: %w", hook, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return nil, fmt.Errorf("dns hook %s must be a regular executable file", hook)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("dns hook %s must not be writable by group or others", hook)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("dns hook %s must be owned by root or the manager user", hook)
		}
		return &execDNSProvider{program: hook, propagationTimeout: propagation, pollingInterval: polling}, nil
	case DNSProviderRFC2136:
		if cfg.DNSNameserver == "" {
			return nil, fmt.Errorf("--dns-provider rfc2136 requires --dns-nameserver (or IDLELEO_ACME_DNS_NAMESERVER)")
		}
		server := cfg.DNSNameserver
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		if _, _, err := net.SplitHostPort(server); err != nil {
			return nil, fmt.Errorf("invalid RFC2136 nameserver %q: %w", cfg.DNSNameserver, err)
		}
		alg, err := normalizeTSIGAlgorithm(cfg.DNSTSIGAlgorithm)
		if err != nil {
			return nil, err
		}
		if cfg.DNSTSIGKey != "" {
			if cfg.DNSTSIGSecret == "" {
				return nil, fmt.Errorf("--dns-tsig-key requires --dns-tsig-secret (or IDLELEO_ACME_DNS_TSIG_SECRET)")
			}
			if _, err := base64.StdEncoding.DecodeString(cfg.DNSTSIGSecret); err != nil {
				return nil, fmt.Errorf("--dns-tsig-secret must be base64 encoded: %w", err)
			}
		} else if cfg.DNSTSIGSecret != "" {
			return nil, fmt.Errorf("--dns-tsig-secret requires --dns-tsig-key")
		}
		return &rfc2136Provider{
			server:             server,
			zone:               strings.TrimSuffix(cfg.DNSZone, "."),
			tsigKey:            cfg.DNSTSIGKey,
			tsigSecret:         cfg.DNSTSIGSecret,
			tsigAlgorithm:      alg,
			propagationTimeout: propagation,
			pollingInterval:    polling,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported DNS provider %q (supported: exec, rfc2136)", cfg.DNSProvider)
	}
}

func dnsChallengeOptions(cfg Config) []dns01.ChallengeOption {
	opts := []dns01.ChallengeOption{}
	if cfg.DNSResolver != "" {
		// A custom resolver is normally a local/private DNS used for tests or
		// split-horizon zones; querying the public authoritative NS tree would
		// bypass it. The recursive check against the configured resolver stays.
		dns01.SetDefaultClient(dns01.NewClient(&dns01.Options{
			RecursiveNameservers: []string{cfg.DNSResolver},
		}))
		opts = append(opts, dns01.DisableAuthoritativeNssPropagationRequirement())
	}
	if cfg.DNSSkipPropagationCheck {
		opts = append(opts, dns01.PropagationWait(0, true))
	}
	return opts
}

// validateEAB checks that external account binding credentials are supplied
// as a pair and that the HMAC decodes from its base64/base64url transport.
func validateEAB(cfg Config) error {
	kid, hmac := strings.TrimSpace(cfg.EABKid), strings.TrimSpace(cfg.EABHMAC)
	if kid == "" && hmac == "" {
		return nil
	}
	if kid == "" || hmac == "" {
		return fmt.Errorf("--eab-kid and --eab-hmac must be provided together")
	}
	if strings.ContainsAny(kid, " \t\r\n") || strings.ContainsAny(hmac, " \t\r\n") {
		return fmt.Errorf("EAB kid and HMAC must not contain whitespace")
	}
	if _, err := decodeEABHMAC(hmac); err != nil {
		return fmt.Errorf("EAB HMAC is not valid base64url/base64: %w", err)
	}
	return nil
}

// decodeEABHMAC matches lego's ACME EAB decoder: unpadded or padded base64url
// only. Accepting a wider encoding here would pass CLI validation and then fail
// later inside the ACME client with a less actionable error.
func decodeEABHMAC(value string) ([]byte, error) {
	raw, errRaw := base64.RawURLEncoding.DecodeString(value)
	if errRaw == nil {
		if len(raw) == 0 {
			return nil, errors.New("empty EAB HMAC")
		}
		return raw, nil
	}
	raw, err := base64.URLEncoding.DecodeString(value)
	if err == nil {
		if len(raw) == 0 {
			return nil, errors.New("empty EAB HMAC")
		}
		return raw, nil
	}
	return nil, errors.Join(errRaw, err)
}
