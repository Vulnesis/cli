package license

import "strings"

// IsThirdParty reports whether pkg names a dependency someone else licenses,
// rather than the scanned project itself or a template placeholder.
//
// A workflow's `uses: ./x` or `uses: $/x` (the same-commit form a locked
// workflow needs) runs an action from this repository, as does `uses:
// <owner>/<repo>/x@ref` when owner/repo is the repository being scanned: its
// licence is the project's own, not an obligation the project takes on.
// Documentation and examples also carry placeholders such as `<your registry>`
// or `{{VERSION}}`; no ecosystem allows those characters in a package name.
// Scanning this repository reported 90 such entries as unknown or copyleft
// licences on every run.
func IsThirdParty(pkg PackageLicense, selfRepo string) bool {
	name := strings.TrimSpace(pkg.PackageName)
	if name == "" || strings.ContainsAny(name, "<>{}") || strings.Contains(name, "${") {
		return false
	}
	// A Terraform module whose source is a local path (`source = "../.."`) is
	// a directory of this repository, not a dependency.
	if strings.EqualFold(pkg.Ecosystem, "terraform") {
		return !isLocalModuleSource(name)
	}
	if !strings.EqualFold(pkg.Ecosystem, "github-actions") {
		return true
	}
	if strings.HasPrefix(name, "$/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") || name == "$" {
		return false
	}
	if selfRepo != "" {
		parts := strings.SplitN(name, "/", 3)
		if len(parts) >= 2 && strings.EqualFold(parts[0]+"/"+parts[1], strings.TrimSuffix(selfRepo, ".git")) {
			return false
		}
	}
	return true
}

// isLocalModuleSource reports whether a Terraform module source is a local
// path. Terraform itself treats a source beginning ./ or ../ as local, and an
// absolute path is too; no registry or repository can answer for one.
func isLocalModuleSource(src string) bool {
	return src == "." || src == ".." || strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../") || strings.HasPrefix(src, "/")
}
