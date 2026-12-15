package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/clientprobe"
)

type shareReport struct {
	ShareURI string `json:"shareUri"`
}

type report struct {
	Phase                string `json:"phase"`
	Pass                 bool   `json:"pass"`
	Network              string `json:"network,omitempty"`
	Security             string `json:"security,omitempty"`
	SNI                  string `json:"sni,omitempty"`
	Addr                 string `json:"addr,omitempty"`
	Origin               string `json:"origin,omitempty"`
	PinnedPeerCertSHA256 string `json:"pinnedPeerCertSha256,omitempty"`
	StatusLine           string `json:"httpStatus,omitempty"`
	BodyBytes            int    `json:"bodyBytes,omitempty"`
	Marker               string `json:"marker,omitempty"`
	RealClientStarted    bool   `json:"realClientStarted"`
	Error                string `json:"error,omitempty"`
	At                   string `json:"at"`
}

func main() {
	if len(os.Args) != 9 {
		fmt.Fprintln(os.Stderr, "usage: probe phase share.json xray-bin addr origin marker cert-sha256 out.json")
		os.Exit(2)
	}
	phase, sharePath, xrayBin, addr, origin, marker, certSHA, outPath := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], os.Args[7], os.Args[8]
	r := report{Phase: phase, Addr: addr, Origin: origin, Marker: marker, PinnedPeerCertSHA256: certSHA, At: time.Now().UTC().Format(time.RFC3339)}
	raw, err := os.ReadFile(sharePath)
	if err != nil { r.Error = "read share report: " + err.Error(); finish(r, outPath); os.Exit(1) }
	var sr shareReport
	if err := json.Unmarshal(raw, &sr); err != nil { r.Error = "parse share JSON: " + err.Error(); finish(r, outPath); os.Exit(1) }
	link, err := clientprobe.ParseShareURI(sr.ShareURI)
	if err != nil { r.Error = "ParseShareURI: " + err.Error(); finish(r, outPath); os.Exit(1) }
	r.Network, r.Security, r.SNI = link.Network, link.Security, link.SNI
	if link.UUID == "" { r.Error = "missing UUID after ParseShareURI"; finish(r, outPath); os.Exit(1) }
	link.PinnedPeerCertSHA256 = certSHA
	r.RealClientStarted = true
	result, err := clientprobe.Probe(context.Background(), xrayBin, link, addr, origin, marker)
	if err != nil {
		r.RealClientStarted = !errors.Is(err, clientprobe.ErrNotStarted)
		r.Error = strings.ReplaceAll(err.Error(), link.UUID, "<redacted-uuid>")
		finish(r, outPath)
		os.Exit(1)
	}
	r.Pass, r.StatusLine, r.BodyBytes, r.Marker = true, result.StatusLine, result.BodyBytes, result.Marker
	finish(r, outPath)
}

func finish(r report, path string) {
	raw, _ := json.MarshalIndent(r, "", "  ")
	raw = append(raw, '\n')
	fmt.Print(string(raw))
	if err := os.WriteFile(path, raw, 0600); err != nil { fmt.Fprintln(os.Stderr, err) }
}
