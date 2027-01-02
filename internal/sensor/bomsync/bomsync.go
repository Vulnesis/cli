// Package bomsync keeps the bills of materials of a host: it reads the software
// (SBOM) and hardware (HBOM), keeps both lists on the device, tells the platform
// at once about software that was never on this host, and sends each changed list.
//
// The rules that keep a report honest:
//
//   - the first list is the baseline and raises nothing;
//   - a sensor without its own list first asks the platform for the last one, so
//     a reinstalled sensor does not report a whole host as new, and it reports
//     nothing as new until it has an answer;
//   - software that was removed and comes back was there before;
//   - a program whose file is older than the first list was there before, also when
//     the list did not have it;
//   - a list that could not be read in full replaces nothing on the device.
package bomsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/sensor/bom"
	"github.com/vulnesis/cli/internal/sensor/hwinv"
	"github.com/vulnesis/cli/internal/sensor/uplink"
)

// Platform is what the lists are sent to. uplink.Client is one.
type Platform interface {
	PostBom(ctx context.Context, r uplink.BomReport) (uplink.BomResult, error)
	CurrentBom(ctx context.Context, sensorKey, kind string) (doc []byte, first time.Time, err error)
	FirmwareFeed(ctx context.Context, sensorKey string) ([]uplink.FirmwareStatus, error)
}

// Config is how the lists are kept.
type Config struct {
	Platform  Platform
	SensorKey string
	Hostname  string
	Version   string
	// Root is the host's filesystem.
	Root string
	// Dir is where the lists are kept, "" to keep them in memory only.
	Dir string

	Software, Hardware bool
	// UserPrograms reads the program folders of the people on the host.
	UserPrograms bool
	// Serials puts serial numbers in the hardware list.
	Serials bool

	// Emit sends events now.
	Emit func(ctx context.Context, events []uplink.Event)
	Logf func(string, ...any)

	now      func() time.Time
	software func(bom.Options) bom.Result
	hardware func(hwinv.Options) hwinv.Result
}

const (
	// resend is when an unchanged list is sent again, so that the platform knows
	// that it still holds. It is under a day, so that no day is left out.
	resend = 20 * time.Hour
	// maxDocument is what the platform takes.
	maxDocument = 24 << 20
	// maxEvents is how many pieces of new software are announced one by one. The
	// platform finds the rest by comparing the lists.
	maxEvents = 500
)

// ErrUnsupported says that the platform does not store bills of materials. The
// package inventory goes on without them.
var ErrUnsupported = errors.New("this site does not store bills of materials")

// Syncer keeps the lists of one host. Its methods are not for concurrent use.
type Syncer struct {
	cfg    Config
	state  state
	loaded bool
	watch  *bom.Watcher
	hashes *bom.HashCache
}

// New prepares a Syncer. Nothing is read before the first call.
func New(cfg Config) *Syncer {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.software == nil {
		cfg.software = bom.Collect
	}
	if cfg.hardware == nil {
		cfg.hardware = hwinv.Collect
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Emit == nil {
		cfg.Emit = func(context.Context, []uplink.Event) {}
	}

	return &Syncer{cfg: cfg, watch: &bom.Watcher{Root: cfg.Root}}
}

// Root is the filesystem that is read.
func (s *Syncer) Root() string { return s.cfg.Root }

func (s *Syncer) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	s.state = readState(s.cfg.Dir)
	s.hashes = bom.NewHashCache(s.state.Hashes)
}

// Software reads the whole software list, announces what is new and sends the
// list when it changed or is due.
func (s *Syncer) Software(ctx context.Context) error {
	if !s.cfg.Software {
		return nil
	}
	s.load()
	baseline, err := s.recallSoftware(ctx)
	if err != nil {
		return err
	}
	now := s.cfg.now()
	s.observe(now, s.watch.Scan(now))

	res := s.cfg.software(bom.Options{Root: s.cfg.Root, UserPrograms: s.cfg.UserPrograms, Hashes: s.hashes, Checks: s.state.Checks, Programs: s.state.programs()})
	res.MarkExisting(s.existing)
	doc, err := render(&res, s.cfg.Hostname, s.cfg.Version, now.UTC().Format(time.RFC3339), maxDocument)
	if err != nil {
		return err
	}
	list, err := cyclonedx.ParseHostSoftware(doc)
	if err != nil {
		return err
	}
	s.state.Hashes, s.state.Checks = s.hashes.Next(), res.Checks
	if !baseline {
		s.announce(ctx, now, s.unseen(list))
	}
	err = s.send(ctx, uplink.BomSoftware, doc, res.Complete, res.Warnings, now)
	if err == nil && res.Complete {
		// Only an accepted list makes the baseline.
		s.state.see(list)
		s.state.Known = true
		if baseline {
			s.state.FirstAt = now.UnixMilli()
		}
	}

	return errors.Join(err, s.state.write(s.cfg.Dir))
}

// recallSoftware makes sure that the sensor knows what this host had. It reports
// true when nobody knows: the list to come is then the first one.
func (s *Syncer) recallSoftware(ctx context.Context) (baseline bool, err error) {
	if s.state.Known {
		return false, nil
	}
	doc, first, err := s.cfg.Platform.CurrentBom(ctx, s.cfg.SensorKey, uplink.BomSoftware)
	if err != nil {
		return false, unsupported(err)
	}
	if doc == nil {
		return true, nil
	}
	list, err := cyclonedx.ParseHostSoftware(doc)
	if err != nil {
		return false, fmt.Errorf("the stored software list: %w", err)
	}
	s.state.see(list)
	s.state.Known = true
	if !first.IsZero() {
		s.state.FirstAt = first.UnixMilli()
	}
	s.cfg.Logf("sensor: the software list on this device is missing; going on from the %d entries the site has", len(list))

	return false, nil
}

// Started looks at processes that just started, or at all of them without a pid,
// and announces programs that were never on this host. It reports whether the
// software list has to be read again.
func (s *Syncer) Started(ctx context.Context, pids ...int) bool {
	s.load()
	// Without a baseline everything would be new.
	if !s.cfg.Software || !s.state.Known {
		return false
	}
	now := s.cfg.now()
	var found []bom.Program
	if len(pids) == 0 {
		found = s.watch.Scan(now)
	} else {
		found = s.watch.Look(now, pids...)
	}
	changed := s.observe(now, found)
	var list []cyclonedx.HostSoftware
	for _, p := range found {
		name := p.Name
		if name == "" {
			name = filepath.Base(p.Path)
		}
		sw := cyclonedx.HostSoftware{Key: p.Key(), Name: name, Version: p.Version, Purl: p.Package, BOMRef: p.Path}
		if s.existing(sw.Key, p.File) {
			sw.Role = bom.RoleExisting
		}
		list = append(list, sw)
	}
	if fresh := s.unseen(list); len(fresh) > 0 {
		s.announce(ctx, now, fresh)
		changed = true
		if err := s.state.write(s.cfg.Dir); err != nil {
			s.cfg.Logf("sensor: the software state was not written: %v", err)
		}
	}

	return changed
}

// observe keeps programs seen running, and drops those that are gone. It reports
// whether one of them was not kept before.
func (s *Syncer) observe(now time.Time, found []bom.Program) bool {
	changed := false
	if s.state.Programs == nil {
		s.state.Programs = map[string]bom.Program{}
	}
	for _, p := range found {
		old, ok := s.state.Programs[p.Path]
		changed = changed || !ok || old.Version != p.Version
		s.state.Programs[p.Path] = p
	}
	for k, p := range s.state.Programs {
		if s.watch.Running(k) {
			p.LastSeen = now.UnixMilli()
			s.state.Programs[k] = p
		}
		if !p.StillThere(s.cfg.Root, now) {
			delete(s.state.Programs, k)
		}
	}

	return changed
}

// existing reports that a program nobody listed before was on the host all along:
// its file is older than the first list. It stays so, whatever happens to the file.
func (s *Syncer) existing(key, file string) bool {
	if i, ok := slices.BinarySearch(s.state.Existing, key); ok {
		return true
	} else if s.state.FirstAt > 0 && !s.state.seen(key) && bom.OnDiskBefore(s.cfg.Root, file, time.UnixMilli(s.state.FirstAt)) {
		s.state.Existing = slices.Insert(s.state.Existing, i, key)

		return true
	}

	return false
}

// unseen is the software that was never on this host. A library inside a program
// is not announced, because its program is.
func (s *Syncer) unseen(list []cyclonedx.HostSoftware) []cyclonedx.HostSoftware {
	var out []cyclonedx.HostSoftware
	have := map[string]bool{}
	for _, p := range list {
		if p.Key == "" || p.Role == cyclonedx.HostRolePart || p.Role == bom.RoleExisting || s.state.seen(p.Key) || have[p.Key] {
			continue
		}
		have[p.Key] = true
		out = append(out, p)
	}

	return out
}

// announce sends an event for each piece of new software, which the platform
// turns into findings. Each is announced once, also when sending the list fails
// afterwards.
func (s *Syncer) announce(ctx context.Context, now time.Time, fresh []cyclonedx.HostSoftware) {
	if len(fresh) == 0 {
		return
	}
	s.state.see(fresh)
	// What someone installed comes before what came with it.
	slices.SortStableFunc(fresh, func(a, b cyclonedx.HostSoftware) int { return strings.Compare(a.Role, b.Role) })
	if len(fresh) > maxEvents {
		s.cfg.Logf("sensor: %d pieces of new software, %d are announced now and the rest with the list", len(fresh), maxEvents)
		fresh = fresh[:maxEvents]
	}
	events := make([]uplink.Event, 0, len(fresh))
	for _, p := range fresh {
		detail := map[string]any{"name": p.Name, "version": p.Version, "purl": p.Purl, "role": p.Role}
		if path, ok := strings.CutPrefix(p.Key, "file:"); ok {
			detail["path"] = path
		}
		events = append(events, event("new-software", "software", p.Key, strings.TrimSpace(p.Name+" "+p.Version), detail, now))
	}
	s.cfg.Emit(ctx, events)
	s.cfg.Logf("sensor: new software on this host: %s", summary(fresh))
}

func summary(list []cyclonedx.HostSoftware) string {
	names := make([]string, 0, 10)
	for _, p := range list[:min(len(list), 10)] {
		names = append(names, strings.TrimSpace(p.Name+" "+p.Version))
	}
	if n := len(list) - len(names); n > 0 {
		names = append(names, fmt.Sprintf("and %d more", n))
	}

	return strings.Join(names, ", ")
}

// event is a report about the host's inventory. Its key is made of what it is
// about, so that one sent twice is stored once.
func event(lane, kind, id, subject string, detail map[string]any, now time.Time) uplink.Event {
	sum := sha256.Sum256([]byte(id))
	if r := []rune(subject); len(r) > 200 {
		subject = string(r[:200])
	}

	return uplink.Event{
		EventKey: lane + ":" + hex.EncodeToString(sum[:16]), RuleTable: "host_inventory", RuleUUID: lane, Lane: lane,
		SubjectKind: kind, Subject: subject, Action: "allowed", Detail: detail, ObservedAt: now.UnixMilli(),
	}
}

// Hardware reads the hardware list, sends it when it changed or is due, and
// announces firmware that has a newer release.
func (s *Syncer) Hardware(ctx context.Context) error {
	if !s.cfg.Hardware {
		return nil
	}
	s.load()
	now := s.cfg.now()
	res := s.cfg.hardware(hwinv.Options{Root: s.cfg.Root, Serials: s.cfg.Serials})
	if !res.Complete {
		return fmt.Errorf("the hardware could not be read: %s", strings.Join(res.Warnings, "; "))
	}
	doc, err := hwinv.Render(res, s.cfg.Hostname, s.cfg.Version, now.UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}
	if err := s.send(ctx, uplink.BomHardware, doc, true, res.Warnings, now); err != nil {
		return errors.Join(err, s.state.write(s.cfg.Dir))
	}
	err = s.firmware(ctx, now)

	return errors.Join(err, s.state.write(s.cfg.Dir))
}

// firmware asks which firmware has a newer release. The platform decides what is
// newer, and closes its finding when a later list has the new version.
func (s *Syncer) firmware(ctx context.Context, now time.Time) error {
	list, err := s.cfg.Platform.FirmwareFeed(ctx, s.cfg.SensorKey)
	if err != nil {
		return unsupported(err)
	}
	told := map[string]string{}
	var events []uplink.Event
	for _, f := range list {
		if !f.Newer {
			continue
		}
		step := f.Installed + " -> " + f.Newest
		told[f.Ref] = step
		if s.state.Firmware[f.Ref] == step {
			continue
		}
		events = append(events, event("firmware", "device", f.Ref+"|"+step, f.Name, map[string]any{
			"ref": f.Ref, "name": f.Name, "vendor": f.Vendor, "installed": f.Installed, "newest": f.Newest, "urgency": f.Urgency,
		}, now))
		s.cfg.Logf("sensor: newer firmware for %s: %s", f.Name, step)
	}
	s.state.Firmware = told
	if len(events) > 0 {
		s.cfg.Emit(ctx, events)
	}

	return nil
}

// send posts a list that changed since the last accepted one, or that is due. The
// device keeps the list that was accepted.
func (s *Syncer) send(ctx context.Context, kind string, doc []byte, complete bool, warnings []string, now time.Time) error {
	hash, err := cyclonedx.ContentHash(doc)
	if err != nil {
		return err
	}
	if !complete {
		// Its own hash, so that a list that stays unreadable is not sent each time.
		hash = "incomplete:" + hash
	}
	if s.state.Posted == nil {
		s.state.Posted = map[string]posted{}
	}
	last := s.state.Posted[kind]
	if age := now.Sub(time.UnixMilli(last.At)); last.Hash == hash && age >= 0 && age < resend {
		return nil
	}
	res, err := s.cfg.Platform.PostBom(ctx, uplink.BomReport{
		SensorKey: s.cfg.SensorKey, Kind: kind, Day: now.Format(time.DateOnly), Complete: complete, Warnings: warnings, Document: doc,
	})
	if err != nil {
		return unsupported(err)
	}
	s.state.Posted[kind] = posted{Hash: hash, At: now.UnixMilli(), Version: res.Version}
	if complete && s.cfg.Dir != "" {
		if err := writeFile(filepath.Join(s.cfg.Dir, kind+".json"), doc); err != nil {
			return err
		}
	}
	switch {
	case !complete:
		s.cfg.Logf("sensor: the %s is incomplete, the site keeps the last full one: %s", kind, strings.Join(warnings, "; "))
	case res.Changed || res.Baseline:
		s.cfg.Logf("sensor: %s version %d sent (%d bytes)", kind, res.Version, len(doc))
	}

	return nil
}

func unsupported(err error) error {
	var status *uplink.StatusError
	if errors.As(err, &status) && status.Status == http.StatusNotFound {
		return ErrUnsupported
	}

	return err
}

// render writes the document. One that is too large for the platform loses what
// is known about the libraries inside programs first, and then those libraries.
func render(res *bom.Result, hostname, version, now string, limit int) ([]byte, error) {
	doc, err := bom.Render(*res, hostname, version, now)
	for _, step := range []func(*bom.Result){bom.ShortenParts, bom.DropParts} {
		if err != nil || len(doc) <= limit {
			return doc, err
		}
		step(res)
		doc, err = bom.Render(*res, hostname, version, now)
	}
	if err == nil && len(doc) > limit {
		return nil, fmt.Errorf("the software list is %d MiB, and the site takes %d", len(doc)>>20, limit>>20)
	}

	return doc, err
}

// Document is the list of a kind that the site accepted last, as it is on this
// device.
func Document(dir, kind string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, kind+".json"))
}
