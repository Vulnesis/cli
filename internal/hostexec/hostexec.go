// Package hostexec starts the programs of this computer that the CLI asks for help: git, gh,
// a package manager's version, a container engine. The project being read decides neither
// which program runs nor what that program loads.
package hostexec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// waitDelay bounds the wait for a child process that keeps the output open.
const waitDelay = 2 * time.Second

// Command prepares a program that has no business in the project. It starts in a folder of our
// own, so it finds no settings file, pinned version or wrapper there. Pass absolute paths.
func Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = neutralDir()
	cmd.WaitDelay = waitDelay
	cmd.Env = append(Environ(cmd.Dir),
		// The user's own package manager answers, not a release that a project pins.
		"YARN_IGNORE_PATH=1",
		"COREPACK_ENABLE_PROJECT_SPEC=0",
		"COREPACK_ENV_FILE=0",
		"npm_config_manage_package_manager_versions=false",
		"pnpm_config_manage_package_manager_versions=false",
	)
	return cmd
}

// probeEnv are the settings that finding and starting an installed tool needs. Everything else
// stays out of a version call: MAVEN_OPTS, NODE_OPTIONS, PYTHONPATH and so on add code to it.
var probeEnv = map[string]bool{
	"HOME": true, "PATH": true, "USER": true, "LOGNAME": true, "SHELL": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true, "TMPDIR": true, "TMP": true, "TEMP": true,
	"XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true, "XDG_CACHE_HOME": true, "XDG_STATE_HOME": true, "XDG_RUNTIME_DIR": true,
	"JAVA_HOME": true, "MAVEN_HOME": true, "GRADLE_HOME": true, "GRADLE_USER_HOME": true, "SDKMAN_DIR": true,
	"GOROOT": true, "GOPATH": true, "CARGO_HOME": true, "RUSTUP_HOME": true, "DOTNET_ROOT": true, "DOTNET_CLI_HOME": true,
	"NVM_DIR": true, "NVM_BIN": true, "FNM_DIR": true, "FNM_MULTISHELL_PATH": true, "VOLTA_HOME": true, "N_PREFIX": true,
	"PNPM_HOME": true, "BUN_INSTALL": true, "COREPACK_HOME": true, "COMPOSER_HOME": true,
	"PYENV_ROOT": true, "RBENV_ROOT": true, "ASDF_DIR": true, "ASDF_DATA_DIR": true, "MISE_DATA_DIR": true, "MISE_CONFIG_DIR": true,
	"GEM_HOME": true, "GEM_PATH": true, "CONDA_EXE": true, "MAMBA_ROOT_PREFIX": true, "LEIN_HOME": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "ALL_PROXY": true,
	"SYSTEMROOT": true, "SYSTEMDRIVE": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true, "USERPROFILE": true,
	"HOMEDRIVE": true, "HOMEPATH": true, "APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true,
	"PROGRAMFILES": true, "PROGRAMFILES(X86)": true, "PROCESSOR_ARCHITECTURE": true, "NUMBER_OF_PROCESSORS": true,
	// Set by Command and Environ.
	"PWD": true, "NODEFAULTCURRENTDIRECTORYINEXEPATH": true, "YARN_IGNORE_PATH": true,
	"COREPACK_ENABLE_PROJECT_SPEC": true, "COREPACK_ENV_FILE": true,
	"NPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS": true, "PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS": true,
}

// Probe is Command with a small environment, for asking an installed tool its version.
func Probe(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := Command(ctx, name, args...)
	env := cmd.Env[:0]
	for _, kv := range cmd.Env {
		if key, _, _ := strings.Cut(kv, "="); probeEnv[strings.ToUpper(key)] {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	return cmd
}

// Environ is this process's environment for a program that starts in dir. PATH keeps absolute
// folders only: "." or "node_modules/.bin" would mean a different folder for the program.
func Environ(dir string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		switch {
		case name == "PWD" || name == "OLDPWD":
			continue
		case name == "PATH" || runtime.GOOS == "windows" && strings.EqualFold(name, "PATH"):
			kv = name + "=" + absolutePath(value)
		}
		env = append(env, kv)
	}
	if dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			env = append(env, "PWD="+abs)
		}
	}
	// cmd.exe, which runs npm.cmd and the like, looks in the current folder first without it.
	return append(env, "NoDefaultCurrentDirectoryInExePath=1")
}

func absolutePath(path string) string {
	sep := string(os.PathListSeparator)
	var keep []string
	for _, dir := range strings.Split(path, sep) {
		if filepath.IsAbs(strings.Trim(dir, `"`)) {
			keep = append(keep, dir)
		}
	}
	return strings.Join(keep, sep)
}

// NeutralDir is the folder that Command starts in. Tools may still search the folders above it.
func NeutralDir() string { return neutralDir() }

var neutralDir = sync.OnceValue(func() string {
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		dir := filepath.Join(home, ".vulnesis", "cache", "empty")
		if os.MkdirAll(dir, 0o700) == nil {
			if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
				return dir
			}
		}
	}
	// No home, or something was left in the folder: a place that only the system writes to.
	if root := os.Getenv("SystemRoot"); runtime.GOOS == "windows" && filepath.IsAbs(root) {
		return root
	}
	return string(filepath.Separator)
})

// Git prepares a git command that reads the repository at dir ("" is the working directory).
// A repository's own config can name programs: a file monitor, hooks, content filters, text
// converters, a signature checker, a transport. None of them is started.
func Git(ctx context.Context, dir string, args ...string) *exec.Cmd {
	drivers, err := repositoryDrivers(ctx, dir)
	cmd := gitCommand(ctx, dir, append(drivers, gitArgs(args)...))
	if err != nil && cmd.Err == nil {
		cmd.Err = err
	}
	return cmd
}

func gitCommand(ctx context.Context, dir string, args []string) *exec.Cmd {
	args = append([]string{
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "log.showSignature=false",
		"-c", "safe.bareRepository=explicit", // files that look like a repository are not one
		"-c", "status.submoduleSummary=false",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.WaitDelay = waitDelay
	cmd.Env = append(Environ(dir),
		"GIT_OPTIONAL_LOCKS=0", // writes no index, so no hook for a changed index
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_TERMINAL_PROMPT=0",
	)
	return cmd
}

// gitArgs adds the options that keep converters, diff programs and submodules' settings out.
func gitArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
	var extra []string
	switch args[0] {
	case "status":
		extra = []string{"--ignore-submodules=dirty"}
	case "diff":
		extra = []string{"--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty"}
	case "show", "log":
		extra = []string{"--no-ext-diff", "--no-textconv", "--no-show-signature"}
	case "blame":
		extra = []string{"--no-textconv"}
	}
	out := append([]string{args[0]}, extra...)
	return append(out, args[1:]...)
}

// driverCache spares the many calls of one scan the same question. It is short, because the
// language server keeps running while the repository changes.
var driverCache sync.Map // folder → cachedDrivers

type cachedDrivers struct {
	off   []string
	until time.Time
}

const driverCacheTime = 5 * time.Second

// repositoryDrivers are the options that switch off each content filter and configured hook
// that the repository sets itself. One that the user set for all repositories stays.
func repositoryDrivers(ctx context.Context, dir string) ([]string, error) {
	key, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if v, ok := driverCache.Load(key); ok && time.Now().Before(v.(cachedDrivers).until) {
		return v.(cachedDrivers).off, nil
	}
	here, err := configuredDrivers(ctx, dir)
	if err != nil {
		return nil, err
	}
	var off []string
	if len(here) > 0 {
		users := map[string][]string{}
		for _, scope := range []string{"--system", "--global"} {
			// A scope without a file is an error to git; it then has no drivers.
			set, _ := configuredDrivers(ctx, dir, scope)
			for name, values := range set {
				users[name] = append(users[name], values...)
			}
		}
		if off, err = switchedOff(here, users); err != nil {
			return nil, err
		}
	}
	driverCache.Store(key, cachedDrivers{off, time.Now().Add(driverCacheTime)})
	return off, nil
}

// switchedOff compares what git finds in the repository with what the user set for all.
func switchedOff(here, users map[string][]string) ([]string, error) {
	lfsAsUsual := lfsSettingsAreHarmless(here[lfsSettings], users[lfsSettings])
	var off []string
	for name, values := range here {
		if name == lfsSettings {
			continue
		}
		known := slices.Equal(values, users[name]) || name == "filter.lfs" && installedByLFS(values)
		if known && (lfsAsUsual || !runsLFS(name, values)) {
			continue
		}
		if strings.ContainsAny(name, "=\n") {
			return nil, errors.New("the repository's git config names a driver that cannot be switched off")
		}
		if strings.HasPrefix(name, "hook.") {
			off = append(off, "-c", name+".enabled=false")
			continue
		}
		off = append(off, "-c", name+".clean=", "-c", name+".smudge=", "-c", name+".process=", "-c", name+".required=false")
	}
	return off, nil
}

// lfsSettings is the name under which configuredDrivers collects "lfs.*".
const lfsSettings = "lfs"

func runsLFS(name string, values []string) bool {
	return name == "filter.lfs" || strings.Contains(strings.Join(values, "\n"), "git-lfs")
}

// installedByLFS reports whether the settings are the ones that "git lfs install" writes, also
// with --local, as a CI checkout does.
func installedByLFS(values []string) bool {
	for _, v := range values {
		switch v {
		case "filter.lfs.clean\ngit-lfs clean -- %f",
			"filter.lfs.smudge\ngit-lfs smudge -- %f",
			"filter.lfs.smudge\ngit-lfs smudge --skip -- %f",
			"filter.lfs.process\ngit-lfs filter-process",
			"filter.lfs.process\ngit-lfs filter-process --skip",
			"filter.lfs.required\ntrue":
		default:
			return false
		}
	}
	return true
}

// harmlessLFS are the settings that Git LFS and its users write into a repository. All others
// count as a program or a folder of the repository's choice, such as an extension.
var harmlessLFS = map[string]bool{
	"repositoryformatversion": true, "access": true, "locksverify": true, "url": true, "pushurl": true,
	"fetchinclude": true, "fetchexclude": true, "concurrenttransfers": true, "batch": true,
	"basictransfersonly": true, "allowincompletepush": true, "skipdownloaderrors": true,
	"activitytimeout": true, "dialtimeout": true, "tlstimeout": true, "setlockablereadonly": true,
}

func lfsSettingsAreHarmless(here, users []string) bool {
	for _, entry := range here {
		key, _, _ := strings.Cut(entry, "\n")
		if !slices.Contains(users, entry) && !harmlessLFS[key[strings.LastIndex(key, ".")+1:]] {
			return false
		}
	}
	return true
}

// configuredDrivers reads "filter.<name>", "hook.<name>" and "lfs.*" with all their settings.
func configuredDrivers(ctx context.Context, dir string, scope ...string) (map[string][]string, error) {
	args := append([]string{"config"}, scope...)
	args = append(args, "--includes", "-z", "--get-regexp", `^(filter|hook|lfs)\.`)
	out, err := gitCommand(ctx, dir, args).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil // none set
		}
		return nil, err
	}
	found := map[string][]string{}
	for _, entry := range strings.Split(string(out), "\x00") {
		key, _, _ := strings.Cut(entry, "\n")
		first, last := strings.Index(key, "."), strings.LastIndex(key, ".")
		if strings.HasPrefix(key, lfsSettings+".") {
			found[lfsSettings] = append(found[lfsSettings], entry)
			continue
		}
		if first < 0 || first == last {
			// A name may hold a line break, which ends the key early here.
			if strings.Count(entry, "\n") > 1 {
				return nil, errors.New("the repository's git config holds a driver name with a line break")
			}
			continue
		}
		found[key[:last]] = append(found[key[:last]], entry)
	}
	return found, nil
}
