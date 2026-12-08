package ghainit

import (
	"errors"
	"os"
	"path/filepath"
)

// HasLegacy reports whether root still has a managed workflow at
// LegacyWorkflowPath. A hand-written file there is not this command's.
func HasLegacy(root string) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(root, LegacyWorkflowPath))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return IsManaged(string(raw)), nil
}

// RemoveLegacy deletes a managed workflow at LegacyWorkflowPath and reports
// whether there was one. Left in place, it would run every scan twice.
func RemoveLegacy(root string) (bool, error) {
	has, err := HasLegacy(root)
	if err != nil || !has {
		return false, err
	}
	return true, os.Remove(filepath.Join(root, LegacyWorkflowPath))
}
