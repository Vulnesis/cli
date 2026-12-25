package fix

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// programs are the package managers that a fix starts.
var programs = map[string]bool{
	"npm": true, "yarn": true, "pnpm": true, "bun": true,
	"pip": true, "pip3": true, "uv": true, "poetry": true, "pdm": true, "pipenv": true,
	"go": true, "cargo": true, "bundle": true, "composer": true, "mvn": true,
}

// packageNames are the names that each registry accepts. None can hold a space or start
// with "-", so in a command a name is always one argument and never an option.
var packageNames = map[string]*regexp.Regexp{
	"npm":      regexp.MustCompile(`^(@[A-Za-z0-9_~][A-Za-z0-9._~-]*/)?[A-Za-z0-9_][A-Za-z0-9._~-]*$`),
	"pypi":     regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`),
	"golang":   regexp.MustCompile(`^[A-Za-z0-9_~][A-Za-z0-9._~+-]*(/[A-Za-z0-9_~][A-Za-z0-9._~+-]*)*$`),
	"cargo":    regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`),
	"rubygems": regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`),
	"composer": regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?$`),
}

var (
	anyPackageName = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9._~@/:+-]*$`)
	versionText    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+!-]*$`)
	fileName       = regexp.MustCompile(`^[\p{L}\p{N}._][\p{L}\p{N}._+@-]*$`)
	// argument has no character that cmd.exe reads as more than text: on Windows it starts
	// npm.cmd, mvn.cmd and the like, also without a shell of ours.
	argument = regexp.MustCompile(`^[\p{L}\p{N}._~@/:+-]+$`)
)

func validPackageName(ecosystem, name string) bool {
	if re, ok := packageNames[strings.ToLower(ecosystem)]; ok {
		return re.MatchString(name)
	}
	return anyPackageName.MatchString(name)
}

// CommandProblem says why no command can be made for the plan, or "".
func (c FixCandidate) CommandProblem() string {
	for _, name := range []string{c.PackageName, c.ParentName} {
		if name != "" && !validPackageName(c.Ecosystem, name) {
			return fmt.Sprintf("%q is not a valid %s package name: check where the project declares it", name, c.Ecosystem)
		}
	}
	for _, version := range []string{c.TargetVer, c.ParentTarget} {
		if version != "" && !versionText.MatchString(version) {
			return fmt.Sprintf("%q is not a version that can be installed", version)
		}
	}
	// Only pip is given the name of the file.
	if base := filepath.Base(filepath.Clean(c.SourceFile)); strings.EqualFold(c.Ecosystem, "pypi") && c.SourceFile != "" && !fileName.MatchString(base) {
		return fmt.Sprintf("the file name %q cannot be passed to pip: rename the file or install from it by hand", base)
	}
	return ""
}

// commandSteps splits a command that this package or cmd wrote into programs with their
// arguments. The parts that come from the project have passed CommandProblem before, so a
// space or "&&" is always ours. No shell reads the command.
func commandSteps(command string) ([][]string, error) {
	var steps [][]string
	for _, step := range strings.Split(command, " && ") {
		args := strings.Fields(step)
		if len(args) == 0 || !programs[args[0]] {
			return nil, fmt.Errorf("%q does not start a known package manager", step)
		}
		for _, a := range args {
			if !argument.MatchString(a) {
				return nil, fmt.Errorf("%q cannot be passed to %s", a, args[0])
			}
		}
		steps = append(steps, args)
	}
	return steps, nil
}

// ShellWord writes a folder or file name so that a command printed with it can be copied: a
// shell reads it as one word, and it cannot start a new line.
func ShellWord(s string) string {
	s = Printable(s)
	if s != "" && !strings.HasPrefix(s, "-") && plainWord.MatchString(s) {
		return s
	}
	if strings.HasPrefix(s, "-") {
		s = "./" + s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var plainWord = regexp.MustCompile(`^[\p{L}\p{N}@%+=:,./_-]+$`)

// Printable replaces what would move the cursor, break the line or turn the text around.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
}
