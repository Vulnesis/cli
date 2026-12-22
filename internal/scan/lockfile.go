package scan

// EcosystemHasLockFile reports whether an ecosystem has a lock file this CLI
// reads. Where it has none (a Dockerfile, a CI pipeline), a missing lock file
// is not something to warn about.
func EcosystemHasLockFile(ecosystem string) bool {
	for _, m := range ManifestFiles {
		if m.IsLock && m.Ecosystem == ecosystem {
			return true
		}
	}
	return false
}
