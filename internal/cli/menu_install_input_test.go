package cli

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuInstallPortInputHasTitleDefaultAndLocalRetry(t *testing.T) {
	input := strings.NewReader("not-a-port\n\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"})
	if !ok || port != 443 {
		t.Fatalf("port=%d ok=%v, want default 443 after local retry", port, ok)
	}
	text := menuComparableText(out.String() + errOut.String())
	for _, want := range []string{
		i18n.T("en", "menu.install.title.proxy"),
		i18n.T("en", "menu.install.portPrompt"),
		"443",
		i18n.T("en", "menu.install.invalidPort"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("install port page missing %q:\n%s", want, out.String())
		}
	}
}

func TestMenuInstallPortZeroCancelsWithoutValue(t *testing.T) {
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out}, config{lang: "zh"})
	if ok || port != 0 {
		t.Fatalf("zero returned port=%d ok=%v, want cancellation", port, ok)
	}
}
