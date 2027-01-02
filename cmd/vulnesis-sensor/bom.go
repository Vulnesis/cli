package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/sensor/bom"
	"github.com/vulnesis/cli/internal/sensor/bomsync"
	"github.com/vulnesis/cli/internal/sensor/hwinv"
	"github.com/vulnesis/cli/internal/sensor/uplink"
)

type bomFlags struct {
	kind, root, stateDir        *string
	sent, readHomes, serialNums *bool
}

func defineBomFlags(fs *flag.FlagSet) bomFlags {
	return bomFlags{
		kind:       fs.String("kind", uplink.BomSoftware, "sbom for the software, hbom for the hardware and firmware"),
		root:       fs.String("root", "/", "filesystem that is read"),
		stateDir:   fs.String("state-dir", "/var/lib/vulnesis-sensor", "where the sensor keeps the lists, for --sent"),
		sent:       fs.Bool("sent", false, "print the list that the site accepted last instead of reading the host now"),
		readHomes:  fs.Bool("read-homes", true, "read the program folders in people's home folders"),
		serialNums: fs.Bool("serial-numbers", false, "include the serial numbers of devices"),
	}
}

// bomCmd prints a bill of materials of this host as CycloneDX, as the sensor
// sends it. Nothing is sent.
//
//	vulnesis-sensor bom [--kind hbom] [--sent]
func bomCmd(args []string) error {
	fs := flag.NewFlagSet("vulnesis-sensor bom", flag.ContinueOnError)
	o := defineBomFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *o.kind != uplink.BomSoftware && *o.kind != uplink.BomHardware {
		return errors.New("--kind is sbom or hbom")
	}
	if *o.sent {
		doc, err := bomsync.Document(filepath.Join(*o.stateDir, "bom"), *o.kind)
		if err != nil {
			return fmt.Errorf("the list sent last: %w", err)
		}
		_, err = os.Stdout.Write(doc)

		return err
	}
	hostname, _ := os.Hostname()
	var (
		doc      []byte
		err      error
		warnings []string
		now      = time.Now().UTC().Format(time.RFC3339)
	)
	if *o.kind == uplink.BomHardware {
		r := hwinv.Collect(hwinv.Options{Root: *o.root, Serials: *o.serialNums})
		warnings = r.Warnings
		doc, err = hwinv.Render(r, hostname, version, now)
	} else {
		r := bom.Collect(bom.Options{Root: *o.root, UserPrograms: *o.readHomes, Programs: (&bom.Watcher{Root: *o.root}).Scan(time.Now())})
		warnings = r.Warnings
		doc, err = bom.Render(r, hostname, version, now)
	}
	if err != nil {
		return err
	}
	if len(warnings) > 0 {
		fmt.Fprintln(os.Stderr, "vulnesis-sensor: not complete:", strings.Join(warnings, "; "))
	}
	_, err = os.Stdout.Write(append(doc, '\n'))

	return err
}
