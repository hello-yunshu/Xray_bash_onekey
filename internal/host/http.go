package host

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// NewDownloadClient returns an HTTP client for release/asset downloads. It
// refuses HTTPS-to-HTTP redirect downgrades and redirects carrying embedded
// credentials, and bounds the redirect chain.
func NewDownloadClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: CheckDownloadRedirect}
}

// CheckDownloadRedirect is the shared redirect policy for download clients.
func CheckDownloadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing to redirect %s to %s", via[0].URL, req.URL)
	}
	if req.URL.User != nil {
		return errors.New("refusing redirect with embedded credentials")
	}
	return nil
}
