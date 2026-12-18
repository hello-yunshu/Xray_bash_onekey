package legacybridge

import (
	"errors"
	"os"
)

// StateOf reports the bridge journal state for a root without writing anything.
//
// It exists so the terminal menu can tell an operator that a migration is
// staged but not yet committed (prepared/validated) or that a previous
// activation needs recovery. A missing journal is reported as ("", nil): that
// is the ordinary "never migrated" case, not an error.
func StateOf(root string) (string, error) {
	j, err := readJournal(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return j.State, nil
}
