package i18n

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

//go:embed catalog.json
var catalogJSON []byte

// catalogDocument is shared with i18n/tools/translate_go.py. The server binary
// embeds this file so runtime language support never needs a network or gettext.
type catalogDocument struct {
	SchemaVersion  int                       `json:"schemaVersion"`
	SourceLanguage string                    `json:"sourceLanguage"`
	Messages       map[string]catalogMessage `json:"messages"`
}

type catalogMessage struct {
	Source       string            `json:"source"`
	Context      string            `json:"context"`
	Translations map[string]string `json:"translations"`
	ReviewStatus string            `json:"reviewStatus"`
}

var languages = []string{"zh", "en", "fr", "fa", "ru", "ko"}
var canonical catalogDocument
var builtIn map[string]map[string]string

// The embedded catalog is ~1.4 MB of JSON. Parsing it eagerly cost ~12 ms and
// ~2.3 MB of allocations on every invocation, including machine-readable
// commands that never print a localized string. Load it on first use instead.
var (
	loadOnce sync.Once
	loaded   atomic.Bool
)

func ensureCatalog() {
	loadOnce.Do(func() {
		if !utf8.Valid(catalogJSON) {
			panic("embedded i18n catalog is not valid UTF-8")
		}
		if err := json.Unmarshal(catalogJSON, &canonical); err != nil {
			panic(fmt.Sprintf("decode embedded i18n catalog: %v", err))
		}
		builtIn = make(map[string]map[string]string, len(languages))
		for _, lang := range languages {
			builtIn[lang] = make(map[string]string, len(canonical.Messages))
		}
		for key, message := range canonical.Messages {
			for _, lang := range languages {
				if value, ok := message.Translations[lang]; ok {
					builtIn[lang][key] = value
				}
			}
		}
		loaded.Store(true)
	})
}

func catalog(lang string) map[string]string {
	ensureCatalog()
	if messages := builtIn[lang]; messages != nil {
		return messages
	}
	return builtIn["en"]
}

// MessageKeys returns a stable, sorted view used by offline catalog checks.
func MessageKeys() []string {
	ensureCatalog()
	keys := make([]string, 0, len(canonical.Messages))
	for key := range canonical.Messages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
