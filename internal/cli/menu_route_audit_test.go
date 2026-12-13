package cli

import (
	"sort"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestEveryRegisteredMenuActionHasSixLanguageLabel(t *testing.T) {
	langs := []string{"zh", "en", "fr", "fa", "ru", "ko"}
	pages := make([]string, 0, len(menuActions))
	for page := range menuActions {
		pages = append(pages, page)
	}
	sort.Strings(pages)
	for _, page := range pages {
		for index, action := range menuActions[page] {
			if action.key == "" {
				t.Errorf("page %s action %d (%s) has empty label key", page, index+1, menuRouteID(action))
				continue
			}
			for _, lang := range langs {
				label := i18n.T(lang, action.key)
				if label == "" || label == action.key {
					t.Errorf("page %s action %s lang %s has unresolved label %q", page, menuRouteID(action), lang, action.key)
				}
			}
		}
	}
}
