package bom

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
	"github.com/vulnesis/cli/internal/sysinv"
)

// Watcher finds programs by what runs. The package databases and the program
// folders do not show a program that someone started from another place, from
// memory, or in a container.
type Watcher struct {
	Root string
	// known is every program already looked at, by file identity, so that a pass
	// over the processes costs one link and one stat each. The value is the path
	// of the Program it is, "" for one that is not reported.
	known   map[string]string
	running map[string]bool
}

// Running reports whether the last Scan saw the program at this Path run.
func (w *Watcher) Running(path string) bool { return w.running[path] }

// maxKnown bounds the memory of a host that starts ever new programs.
const maxKnown = 50000

// Scan reads the running processes and returns the programs that were not seen
// before and that no package installed.
func (w *Watcher) Scan(now time.Time) []Program {
	entries, err := os.ReadDir(under(w.Root, "proc"))
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, pid)
		}
	}

	w.running = map[string]bool{}

	return w.look(pids, now)
}

// Look checks single processes, as their start is reported.
func (w *Watcher) Look(now time.Time, pids ...int) []Program { return w.look(pids, now) }

type running struct {
	pid  int
	path string
	from string
	key  string
}

func (w *Watcher) look(pids []int, now time.Time) []Program {
	if w.known == nil || len(w.known) > maxKnown {
		w.known = map[string]string{}
	}
	hostRoot := identity(under(w.Root, "proc/1/root"))
	if hostRoot == "" {
		hostRoot = identity(firstOf(w.Root, "/"))
	}
	var fresh []running
	want := map[string]bool{}
	for _, pid := range pids {
		proc := under(w.Root, "proc/"+strconv.Itoa(pid))
		exe, err := os.Readlink(proc + "/exe")
		if err != nil || exe == "" {
			continue // a kernel thread, or gone
		}
		file := identity(proc + "/exe")
		k := file + " " + exe
		if p, ok := w.known[k]; ok || file == "" {
			if p != "" && w.running != nil {
				w.running[p] = true
			}

			continue
		}
		w.known[k] = ""
		r := running{pid: pid, key: k, path: strings.TrimSuffix(exe, " (deleted)")}
		switch {
		case managed(r.path):
			continue
		case strings.HasPrefix(exe, "/memfd:"):
			r.from = RunsFromMemory
			r.path = "memory:" + randomPart.ReplaceAllString(strings.TrimPrefix(r.path, "/memfd:"), "*")
		case identity(under(w.Root, r.path)) == file:
			if isTemporary(r.path) {
				r.from = RunsFromTemporary
			}
			addTwins(want, r.path)
		case strings.HasSuffix(exe, " (deleted)"):
			// An updated program runs its old file until it is restarted. Its path
			// is still a program of the host, which has the entry.
			if _, err := os.Stat(under(w.Root, r.path)); err == nil {
				continue
			}
			r.from = RunsFromDeleted
			addTwins(want, r.path)
		case identity(proc+"/root") == hostRoot:
			// A file of the host that this service does not see: its own /tmp is
			// another one, and home folders can be closed to it.
			if r.from = RunsFromHidden; isTemporary(r.path) {
				r.from = RunsFromTemporary
			}
		default:
			if _, err := os.Stat(proc + "/root/.flatpak-info"); err == nil {
				continue // listed as a Flatpak application
			}
			r.from = RunsFromContainer
		}
		fresh = append(fresh, r)
	}
	if len(fresh) == 0 {
		return nil
	}
	owned := binpkg.OwnerIndex{}
	if len(want) > 0 {
		owned = binpkg.BuildOwnerIndexFor(firstOf(w.Root, "/"), want)
	}
	var out []Program
	for _, r := range fresh {
		if r.from != RunsFromContainer && isOwned(owned, r.path) {
			continue
		}
		p := Program{Path: r.path, File: r.path, RunsFrom: r.from, LastSeen: now.UnixMilli()}
		if r.from != RunsFromMemory {
			p.Path = steady(r.path)
		}
		if r.from != "" {
			p.File = ""
			w.readRunning(&p, r)
		}
		w.known[r.key] = p.Path
		if w.running != nil {
			w.running[p.Path] = true
		}
		out = append(out, p)
	}

	return out
}

// readRunning reads a program that has no file on the host through its process.
func (w *Watcher) readRunning(p *Program, r running) {
	proc := under(w.Root, "proc/"+strconv.Itoa(r.pid))
	if sum, err := NewHashCache(nil).Sum(proc + "/exe"); err == nil {
		p.SHA256 = sum
	}
	p.Name = programName(strings.TrimPrefix(p.Path, "memory:"))
	p.read(proc + "/exe")
	if r.from != RunsFromContainer {
		return
	}
	p.Path = "container:" + steady(r.path)
	root := proc + "/root"
	want := map[string]bool{}
	addTwins(want, r.path)
	idx := binpkg.BuildOwnerIndexFor(root, want)
	for _, t := range twins(r.path) {
		owner, ok := idx[t]
		if !ok {
			continue
		}
		sys := sysinv.Collect(root)
		for _, q := range sys.Packages {
			if q.Name == owner.Name && q.Ecosystem == owner.Ecosystem {
				p.Name, p.Version, p.Package = q.Name, q.Version, q.Purl(sys.Distro)
			}
		}

		return
	}
}

// identity is the file behind a path: its device and inode.
func identity(p string) string {
	info, err := os.Stat(p)
	if err != nil {
		return ""
	}
	dev, inode, _ := fileIdentity(info)
	if inode == 0 {
		return ""
	}

	return fmt.Sprintf("%d:%d", dev, inode)
}

// StillThere reports whether a program seen running still belongs in the list. A
// file of the host does while it exists, anything else for a week after it ran.
func (p Program) StillThere(root string, now time.Time) bool {
	if p.RunsFrom != "" {
		return now.Sub(time.UnixMilli(p.LastSeen)) < 7*24*time.Hour
	}
	info, err := os.Stat(under(root, p.File))

	return err == nil && info.Mode().IsRegular()
}

// Key names the program in the same way as the document that lists it does.
func (p Program) Key() string {
	name := firstOf(p.Name, programName(firstOf(p.File, p.Path)))
	if p.Package != "" {
		return cyclonedx.SoftwareKey(p.Package, name, "")
	}

	return cyclonedx.SoftwareKey("", name, p.Path)
}
