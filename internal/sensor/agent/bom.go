package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/vulnesis/cli/internal/sensor/bomsync"
	"github.com/vulnesis/cli/internal/sensor/execwatch"
	"github.com/vulnesis/cli/internal/sensor/uplink"
)

// When the bills of materials are read. A package manager's change is read once
// its database is quiet for bomQuiet, so that one install is one change. Without
// Tetragon a started program is noticed by looking at /proc every bomLook: one
// that runs for a shorter time can be missed. Programs that start are announced
// at once, and the whole list follows at most every bomSoonest.
var (
	bomQuiet   = 12 * time.Second
	bomLook    = time.Minute
	bomSoonest = 10 * time.Minute
	// bomEvery is the longest time between two reads, whatever InventoryEvery is,
	// so that an unchanged list is sent again within a day.
	bomEvery = 6 * time.Hour
	// bomStarted is how long started processes are collected before they are looked
	// at together. It also gives a process the time to become its program.
	bomStarted = 2 * time.Second
)

// maxStarted bounds the started processes that wait. A host that starts more is
// covered by the next look at /proc.
const maxStarted = 4096

// BomConfig is which bills of materials the sensor keeps.
type BomConfig struct {
	Software, Hardware bool
	// ReadHomes reads the program folders and package build folders of the people
	// on the host, never their documents.
	ReadHomes bool
	// Serials puts serial numbers in the hardware list.
	Serials bool
	// Dir keeps the lists on the device.
	Dir string
}

// processStarted tells the software list about a process.
func (a *Agent) processStarted(e execwatch.Exec) {
	select {
	case a.started4bom <- e.PID:
	default:
	}
}

// newBomSyncer wires the lists to this agent. Lambda and Fargate show the
// hardware of a host that is not the customer's, so they report none.
func (a *Agent) newBomSyncer() *bomsync.Syncer {
	root := a.cfg.HostRoot
	if root == "" {
		root = "/"
	}
	hardware := a.cfg.Bom.Hardware
	switch a.cfg.Facts.ComputeKind {
	case "lambda", "ecs-fargate":
		hardware = false
	}
	if _, err := os.Stat(filepath.Join(root, "sys/class")); err != nil {
		hardware = false
	}

	return bomsync.New(bomsync.Config{
		Platform: a.cfg.Uplink, SensorKey: a.cfg.SensorKey, Hostname: a.cfg.Facts.Hostname, Version: a.cfg.Version, Root: root, Dir: a.cfg.Bom.Dir,
		Software: a.cfg.Bom.Software, Hardware: hardware, UserPrograms: a.cfg.Bom.ReadHomes, Serials: a.cfg.Bom.Serials,
		Logf: a.cfg.Logf,
		Emit: func(ctx context.Context, events []uplink.Event) {
			for _, e := range events {
				a.Enqueue(e)
			}
			a.Flush(ctx)
		},
	})
}

// bomLoop keeps the bills of materials until ctx ends. It runs on its own thread
// with the lowest priority for the processor and the disk: a host has better
// things to do.
func (a *Agent) bomLoop(ctx context.Context) {
	runtime.LockOSThread() // never unlocked, so the thread ends with the loop
	lowPriority()

	s := a.newBomSyncer()
	changed := make(chan struct{}, 1)
	go watchPackageDBs(ctx, s.Root(), bomQuiet, changed)
	every := bomEvery
	if a.cfg.InventoryEvery > 0 {
		every = min(every, a.cfg.InventoryEvery)
	}
	full := time.NewTicker(every)
	look := time.NewTicker(bomLook)
	defer full.Stop()
	defer look.Stop()

	var (
		failures    int
		unsupported bool
		stale       bool // a program started that the list does not have
		lastRead    time.Time
		retry       <-chan time.Time
		started     []int
		startedAt   <-chan time.Time
	)
	read := func(hardware bool) {
		lastRead, stale, retry = time.Now(), false, nil
		err := a.bomPass(ctx, s, hardware)
		switch {
		case errors.Is(err, bomsync.ErrUnsupported):
			if !unsupported {
				a.cfg.Logf("sensor: %v; the package inventory goes on without them", err)
			}
			unsupported, failures = true, 0
		case err != nil:
			unsupported = false
			if failures < len(inventoryRetry) {
				retry = time.After(inventoryRetry[failures])
			}
			failures++
		default:
			unsupported, failures = false, 0
		}
	}
	read(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-full.C:
			read(true)
		case <-retry:
			read(true)
		case <-changed:
			if !unsupported {
				read(false)
			}
		case pid := <-a.started4bom:
			if unsupported || len(started) >= maxStarted {
				continue
			}
			if started = append(started, pid); startedAt == nil {
				startedAt = time.After(bomStarted)
			}
		case <-startedAt:
			stale = s.Started(ctx, started...) || stale
			started, startedAt = nil, nil
		case <-look.C:
			if unsupported {
				continue
			}
			if stale = s.Started(ctx) || stale; stale && retry == nil && time.Since(lastRead) >= bomSoonest {
				read(false)
			}
		}
	}
}

// bomMemory is the soft heap limit while the lists are read. The sensor's normal
// one is too small for a full desktop's list of 11 MB, and the garbage collector
// then takes three times as long as the work.
const bomMemory = 128 << 20

// moreMemory raises the soft heap limit, and gives back a function that restores
// it and returns the memory to the system. A limit that the operator set stays.
func moreMemory() (restore func()) {
	was := debug.SetMemoryLimit(-1)
	if os.Getenv("GOMEMLIMIT") != "" || was >= bomMemory {
		return debug.FreeOSMemory
	}
	debug.SetMemoryLimit(bomMemory)

	return func() {
		debug.SetMemoryLimit(was)
		debug.FreeOSMemory()
	}
}

// bomPass reads and sends the lists once.
func (a *Agent) bomPass(ctx context.Context, s *bomsync.Syncer, hardware bool) error {
	if !a.reporting() {
		return nil
	}
	a.heavy.Lock()
	defer a.heavy.Unlock()
	defer moreMemory()()
	note := func(pass, what string, start time.Time, err error) {
		if errors.Is(err, bomsync.ErrUnsupported) {
			return
		}
		a.passes.record(pass, start, err)
		if err != nil && ctx.Err() == nil && !a.noteAddonDenial(err, what, "it is kept on the device") {
			a.cfg.Logf("sensor: %s not sent: %v", what, err)
		}
	}
	start := time.Now()
	errSoftware := s.Software(ctx)
	note("sbom", "the software list", start, errSoftware)
	if !hardware {
		return errSoftware
	}
	start = time.Now()
	errHardware := s.Hardware(ctx)
	note("hbom", "the hardware list", start, errHardware)

	return errors.Join(errSoftware, errHardware)
}
