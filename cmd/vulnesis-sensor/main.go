// Command vulnesis-sensor is the Vulnesis runtime sensor.
//
// It sits in a workload's path, applies the organisation's virtual patches
// and countermeasures from its published detection rule feeds, and reports to
// the console's Sensors page, where a person decides about anything it holds.
//
// A separate binary from vulnesis so the CLI does not carry the rule engines,
// and so a sidecar or Lambda layer carries only this.
//
//	vulnesis-sensor --mode guard \
//	  --listen :8080 --upstream http://127.0.0.1:8081 --health-path /healthz \
//	  --egress-listen 127.0.0.1:3128 \
//	  --feed https://vulnes.is/feeds/<org>/<feed> --feed-key <base64 Ed25519 public key>
//
// Where there is no eBPF (Fargate), the sensor can start the workload itself
// and refuse its execs before they run:
//
//	vulnesis-sensor run --mode guard --feed <url> -- /app/server
//
// Credentials are the CLI's: VULNESIS_ORG_ID with VULNESIS_API_KEY, or the
// credentials file `vulnesis auth login` writes. Or the host is enrolled with
// a provisioning profile, which gives it its own credential and its config:
//
//	sudo vulnesis-sensor enroll --from-cli-login
//	vulnesis-sensor status
//
// Subcommands: enroll, status, config, uninstall, goodbye, guard-check,
// inventory, bom, run, tetragon-policy, lambda-extension.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	iofs "io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vulnesis/cli/internal/binpkg"
	"github.com/vulnesis/cli/internal/dirmigrate"
	"github.com/vulnesis/cli/internal/retiredenv"
	"github.com/vulnesis/cli/internal/sensor/agent"
	"github.com/vulnesis/cli/internal/sensor/decide"
	"github.com/vulnesis/cli/internal/sensor/dnsguard"
	"github.com/vulnesis/cli/internal/sensor/execguard"
	"github.com/vulnesis/cli/internal/sensor/execwatch"
	"github.com/vulnesis/cli/internal/sensor/feed"
	"github.com/vulnesis/cli/internal/sensor/host"
	"github.com/vulnesis/cli/internal/sensor/inventory"
	"github.com/vulnesis/cli/internal/sensor/provision"
	"github.com/vulnesis/cli/internal/sensor/proxy"
	"github.com/vulnesis/cli/internal/sensor/siem"
	"github.com/vulnesis/cli/internal/sensor/tetragon"
	"github.com/vulnesis/cli/internal/sensor/uplink"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	// The re-executed half of `run`: installs the seccomp filter and becomes
	// the workload. Does not return there.
	execguard.MaybeChild()

	// ~/.vulnetix moved to ~/.vulnesis (internal/dirmigrate); the sensor reads
	// only the new name, so it migrates its own home first, once per host. As a
	// service it has no home and nothing to migrate; the guard runs every minute
	// and would say so each time.
	if home, _ := os.UserHomeDir(); home == "" {
	} else if notes, err := dirmigrate.Run(dirmigrate.Options{Version: version}); err != nil {
		log.Printf("state directory migration incomplete, retrying next start: %v", err)
	} else {
		for _, n := range notes {
			log.Print(n)
		}
	}

	args := os.Args[1:]
	// Old names are not read. The lambda wrapper reports some of them itself.
	var said []string
	if len(args) > 0 && args[0] == "lambda-extension" {
		// Only those that the extension itself reports: the ones without the new name.
		for _, s := range []string{"SENSOR_MODE", "CREDENTIALS_DIR", "ENDPOINT"} {
			if retiredenv.Only(s) {
				said = append(said, s)
			}
		}
	}
	for _, m := range retiredenv.Rest(os.Environ(), said...) {
		log.Print("vulnesis-sensor: warning: " + m)
	}
	run := run
	if len(args) > 0 {
		switch args[0] {
		case "inventory":
			run, args = inventoryCmd, args[1:]
		case "bom":
			run, args = bomCmd, args[1:]
		case "lambda-extension":
			run, args = lambdaExtensionCmd, args[1:]
		case "run":
			run, args = guardCmd, args[1:]
		case "tetragon-policy":
			run, args = tetragonPolicyCmd, args[1:]
		case "enroll":
			run, args = enrollCmd, args[1:]
		case "status":
			run, args = statusCmd, args[1:]
		case "config":
			run, args = configCmd, args[1:]
		case "uninstall":
			run, args = uninstallCmd, args[1:]
		case "goodbye":
			run, args = goodbyeCmd, args[1:]
		case "guard-check":
			run, args = guardCheckCmd, args[1:]
		case "selfcheck":
			run, args = selfcheckCmd, args[1:]
		// The flag form is what the guard unit runs. A binary from before this
		// existed rejects an unknown flag and exits, where it would have taken the
		// subcommand for nothing and started as a second sensor.
		case "--guard-rescue", "guard-rescue":
			run, args = guardRescueCmd, args[1:]
		}
	}
	err := run(args)
	var exit exitCode
	if errors.As(err, &exit) {
		os.Exit(int(exit))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vulnesis-sensor:", err)
		os.Exit(1)
	}
}

// inventoryCmd prints which installed packages running processes have mapped,
// which of those need a restart, and any code running from anonymous memory.
//
//	vulnesis-sensor inventory [--root /]
func inventoryCmd(args []string) error {
	fs := flag.NewFlagSet("vulnesis-sensor inventory", flag.ContinueOnError)
	root := defineInventoryFlags(fs)
	report := fs.Bool("report", false, "print the inventory report the sensor would post (packages with purl and arch, complete, warnings, unsupported) instead of the process scan")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *report {
		r, err := agent.BuildInventoryReport(*root)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")

		return enc.Encode(r)
	}
	res := inventory.Scan(*root, binpkg.BuildOwnerIndexFor(*root, inventory.MappedPaths(*root)))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	return enc.Encode(res)
}

func defineInventoryFlags(fs *flag.FlagSet) *string {
	return fs.String("root", "/", "filesystem whose proc and package databases are read")
}

type options struct {
	mode, listen, upstream, egressListen, feedKey, stateDir, endpoint *string
	tetragonExport, hostRoot, dnsListen, dnsUpstream, configDir       *string
	siemToken, siemURL                                                *string
	hold, inventoryEvery                                              *time.Duration
	offline, showVersion, bpfLSM                                      *bool
	sbom, hbom, readHomes, serials                                    *bool
	feeds, healthPaths, forward                                       multi
}

// defineFlags is the sensor's whole flag set, in one place so the deploy
// files can be checked against it.
func defineFlags(fs *flag.FlagSet) *options {
	o := &options{
		mode:         fs.String("mode", "monitor", "monitor, guard or enforce"),
		hold:         fs.Duration("hold", 15*time.Minute, "how long guard mode holds a match for a person to decide"),
		listen:       fs.String("listen", "", "address the inbound proxy listens on, e.g. :8080"),
		upstream:     fs.String("upstream", "", "the workload the inbound proxy forwards to, e.g. http://127.0.0.1:8081"),
		egressListen: fs.String("egress-listen", "", "address the outbound proxy listens on, e.g. 127.0.0.1:3128 (set HTTPS_PROXY to it)"),
		feedKey:      fs.String("feed-key", defaultFeedKey(), "base64 Ed25519 public key feeds are signed with (default: VULNESIS_FEED_KEY, else the key pinned at build); without one every rule reports and never blocks"),
		stateDir:     fs.String("state-dir", "/var/lib/vulnesis-sensor", "where the sensor keeps its key"),
		endpoint:     fs.String("endpoint", brand.URL(uplink.DefaultEndpoint), "Vulnesis site API"),
		offline:      fs.Bool("offline", false, "run without reporting to Vulnesis (rules still load from the feeds)"),
		showVersion:  fs.Bool("version", false, "print the version and exit"),
		configDir: fs.String("config-dir", provision.DefaultDir,
			"where an enrolled sensor's credential and profile config are (written by vulnesis-sensor enroll); the profile's config is the default for every flag not given"),
		tetragonExport: fs.String("tetragon-export", "",
			"Tetragon JSON export file (e.g. "+execwatch.DefaultExport+"); every process start is checked against the feeds' file hashes"),
		inventoryEvery: fs.Duration("inventory-every", 6*time.Hour,
			"how often to report which installed packages running processes map (0 turns it off)"),
		sbom:        fs.Bool("sbom", true, "keep a list of all software on the host (SBOM), report changes, and say when new software appears"),
		hbom:        fs.Bool("hbom", true, "keep a list of the host's hardware and firmware (HBOM), and say when newer firmware is available"),
		readHomes:   fs.Bool("read-homes", true, "read the program folders in people's home folders (~/.local/bin, ~/go/bin, ~/.cache/yay) for the software list; documents are never read"),
		serials:     fs.Bool("serial-numbers", false, "put the serial numbers of devices in the hardware list"),
		hostRoot:    fs.String("host-root", "/", "where the host filesystem is mounted, for hashing what a process ran"),
		bpfLSM:      fs.Bool("bpf-lsm", false, "refuse execs of the exact paths block-mode rules name in the kernel, with a BPF LSM program (needs root and the bpf LSM; untested on a live kernel)"),
		dnsListen:   fs.String("dns-listen", "", "UDP address the DNS guard answers on, e.g. 127.0.0.1:53; point the workload's resolver at it"),
		dnsUpstream: fs.String("dns-upstream", "", "resolver the DNS guard forwards to (default: the first nameserver in /etc/resolv.conf)"),
		// The token's default is read after parsing, so -h never prints it.
		siemToken: fs.String("siem-token", "", "Guardian ingest token (gdn_...) from the console Sources page, for --forward siem (default: VULNESIS_SIEM_TOKEN)"),
		siemURL:   fs.String("siem-url", "", "Guardian events route for --forward siem (default: VULNESIS_SIEM_URL, else "+brand.URL(siem.DefaultURL)+")"),
	}
	fs.Var(&o.feeds, "feed", "published detection rule feed URL (repeatable)")
	fs.Var(&o.healthPaths, "health-path", "path a load balancer probes; never held (repeatable)")
	fs.Var(&o.forward, "forward", "also send decisions elsewhere; \"siem\" sends every DNS and egress decision to Guardian (repeatable)")

	return o
}

// tetragonPolicyCmd prints a Tetragon TracingPolicy that refuses, in the
// kernel, execs the feeds' block-mode rules match, and lists on stderr the
// rules it could not express. Nothing is applied: review it, then kubectl
// apply it.
//
//	vulnesis-sensor tetragon-policy --feed <url> > vulnesis-exec-block.yaml
func tetragonPolicyCmd(args []string) error {
	fs := flag.NewFlagSet("vulnesis-sensor tetragon-policy", flag.ContinueOnError)
	var feeds multi
	fs.Var(&feeds, "feed", "repeatable; a published feed's base URL")
	feedKey := fs.String("feed-key", defaultFeedKey(), "base64 Ed25519 public key the feeds are signed with")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(feeds) == 0 {
		return errors.New("at least one --feed is required")
	}
	if strings.TrimSpace(*feedKey) == "" {
		return errors.New("a feed key is required: an unverified rule never blocks")
	}
	key, err := feed.ParsePublicKey(*feedKey)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var loaded []feed.Loaded
	for _, f := range feeds {
		l, err := (&feed.Source{BaseURL: f, PublicKey: key}).Fetch(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		loaded = append(loaded, l)
	}
	out, err := tetragon.Render(loaded)
	for _, s := range out.Skipped {
		fmt.Fprintf(os.Stderr, "skipped %s: %s\n", s.RuleUUID, s.Reason)
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out.YAML)

	return err
}

// exitCode carries a guarded workload's exit code out of run.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("workload exited with %d", int(e)) }

// guardCmd starts a workload under the seccomp exec guard and exits with its
// code. It takes the sensor's flags, then -- and the command.
//
//	vulnesis-sensor run --mode guard --feed <url> -- /app/server
func guardCmd(args []string) error { return runSensor(args, true) }

func run(args []string) error { return runSensor(args, false) }

func runSensor(args []string, guard bool) error {
	// A soft heap limit well under the unit's MemoryMax, so the collector runs
	// harder rather than letting a burst grow toward the cap. GOMEMLIMIT wins.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(sensorMemoryLimit)
	}
	fs := flag.NewFlagSet("vulnesis-sensor", flag.ContinueOnError)
	o := defineFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var command []string
	if guard {
		command = fs.Args()
		if len(command) == 0 {
			return errors.New("run needs a command after --")
		}
	}
	if *o.showVersion {
		fmt.Println(version)

		return nil
	}

	// An enrolled sensor takes its profile's config as defaults; a flag
	// given on the command line wins.
	store := provision.Store{Dir: *o.configDir}
	snap, snapPath, snapErr := provision.LoadSnapshot(snapshotPaths(store, *o.stateDir)...)
	provisioned := snapErr == nil
	explicit := explicitFlags(fs)
	if provisioned {
		if err := applySnapshot(fs, explicit, snap.Config); err != nil {
			return fmt.Errorf("profile config %s: %w", snapPath, err)
		}
		log.Printf("sensor: profile %q (%s), config %s", snap.Profile.Name, snap.Profile.UUID, shortEtag(snap.ConfigEtag))
	} else if !errors.Is(snapErr, iofs.ErrNotExist) {
		return snapErr
	}

	mode, hold, stateDir := o.mode, o.hold, o.stateDir
	feeds := o.feeds
	if err := validateRunFlags(o, provisioned, guard); err != nil {
		return err
	}
	forwarder, err := siemForwarder(o)
	if err != nil {
		if !provisioned || explicit["forward"] {
			return err
		}
		// A profile that asks for forwarding on a host with no token must
		// not crash-loop the sensor.
		log.Printf("sensor: not forwarding to Guardian: %v", err)
		forwarder = nil
	}

	key, err := parseFeedKey(*o.feedKey)
	if err != nil {
		return err
	}
	if key == nil {
		log.Printf("no --feed-key: rules will report and never block")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// enroll and the guard send SIGHUP to restart the sensor on a new
	// configuration or unit; systemd restarts it after it exits.
	received, stopSignals := watchSignals(ctx, cancel, provisioned && !guard)
	defer stopSignals()

	sensorKey, err := host.SensorKey(*stateDir)
	if err != nil {
		return fmt.Errorf("sensor key in %s: %w", *stateDir, err)
	}
	facts := host.Probe(ctx, nil, "/", nil)

	cfg := agent.Config{
		SensorKey: sensorKey, Version: version, Mode: decide.Mode(*mode), Hold: *hold, Facts: facts,
	}
	cfg.UpdateState = func() json.RawMessage { return lastUpdateOutcome(*stateDir) }
	// The first report the server accepts is the proof a self-update waits for.
	cfg.OnHealthy = func() {
		if err := writeHealth(*stateDir, version); err != nil {
			log.Printf("sensor: health stamp: %v", err)
		}
	}
	if !*o.offline {
		if err := configureUplink(&cfg, o, store, snap, explicit); err != nil {
			return err
		}
	}
	// After the uplink: catalog: and org: feeds are fetched from the site with
	// its credential.
	cfg.Feeds = feedSources(feeds, key, cfg.Uplink)
	if err := configureListeners(&cfg, o); err != nil {
		return err
	}

	cfg.ExecGuard = command
	if forwarder != nil {
		forwarder.Host = facts.Hostname
		cfg.SIEM = forwarder
		log.Printf("sensor: forwarding DNS and egress decisions to %s", forwarder.URL)
	}

	log.Printf("vulnesis-sensor %s: %s on %s (%s), mode %s", version, sensorKey, facts.Hostname, facts.ComputeKind, *mode)

	a := agent.New(cfg)
	if err := a.Run(ctx); err != nil {
		return err
	}
	if guard {
		return exitCode(a.ExitCode)
	}
	sensorStopped(a, received, cfg.Uplink, store, sensorKey)

	return nil
}

// sensorStopped logs why a host sensor's run ended and, when a signal stopped
// it for good (not a restart), tells the console it is going.
func sensorStopped(a *agent.Agent, received *atomic.Value, site *uplink.Client, store provision.Store, sensorKey string) {
	if a.Restart {
		log.Printf("sensor: the profile changed in a way that needs a restart; exiting for the service manager to start it again")

		return
	}
	s, _ := received.Load().(os.Signal)
	if s == nil {
		return
	}
	if s == syscall.SIGHUP {
		log.Printf("sensor: SIGHUP: exiting to restart on the new configuration")

		return
	}
	if site != nil && !site.Stopped() && !store.Uninstalling() {
		sayGoodbye(site, sensorKey, "signal", s.String())
	}
}

// validateRunFlags rejects a sensor run with no valid mode, or with nothing
// to watch: no feed, listener or exporter, unless the host is enrolled.
func validateRunFlags(o *options, provisioned, guard bool) error {
	if !decide.ValidMode(*o.mode) {
		return fmt.Errorf("--mode must be monitor, guard or enforce")
	}
	// An enrolled host sensor may run with neither feeds nor listeners: it
	// still reports its inventory and host checks, and a profile edit can
	// add either later.
	if len(o.feeds) == 0 && !provisioned {
		return errors.New("at least one --feed is required")
	}
	if !guard && !provisioned && !*o.bpfLSM && *o.listen == "" && *o.egressListen == "" && *o.tetragonExport == "" && *o.dnsListen == "" {
		return errors.New("set --listen with --upstream, --egress-listen, --dns-listen, --tetragon-export, or a combination")
	}

	return nil
}

// watchSignals cancels ctx on SIGINT or SIGTERM (and SIGHUP when withHUP),
// recording which signal arrived. The returned func stops the notification.
func watchSignals(ctx context.Context, cancel context.CancelFunc, withHUP bool) (*atomic.Value, func()) {
	sigs := make(chan os.Signal, 1)
	handled := []os.Signal{syscall.SIGINT, syscall.SIGTERM}
	if withHUP {
		handled = append(handled, syscall.SIGHUP)
	}
	signal.Notify(sigs, handled...)
	received := &atomic.Value{}
	go func() {
		select {
		case s := <-sigs:
			received.Store(s)
			cancel()
		case <-ctx.Done():
		}
	}()

	return received, func() { signal.Stop(sigs) }
}

// configureUplink points the sensor at the site: as the enrolled device when
// a device credential is stored (and no credential is set in the environment),
// else with the CLI's own credentials.
func configureUplink(cfg *agent.Config, o *options, store provision.Store, snap provision.Snapshot, explicit map[string]bool) error {
	var cred *provision.Credential
	if !explicitCredentialEnv() {
		c, err := store.LoadCredential()
		switch {
		case err == nil:
			cred = &c
		case !errors.Is(err, provision.ErrNoCredential):
			return err
		}
	}
	if cred == nil {
		creds, err := auth.LoadCredentials()
		if err != nil || creds == nil {
			return fmt.Errorf("no Vulnesis credentials: run vulnesis-sensor enroll, set VULNESIS_ORG_ID and VULNESIS_API_KEY, or run with --offline")
		}
		cfg.Uplink = &uplink.Client{Endpoint: *o.endpoint, Creds: creds, Version: version}

		return nil
	}
	if !explicit["endpoint"] && cred.Endpoint != "" {
		*o.endpoint = cred.Endpoint
	}
	c := *cred
	cfg.Uplink = &uplink.Client{Endpoint: *o.endpoint, Authorization: c.AuthHeader, Version: version}
	cfg.PollConfig = configPoller(*o.endpoint, c, snap, explicit, filepath.Join(*o.stateDir, "config.json"), o.feeds, *o.feedKey, cfg.SensorKey, cfg.Uplink)
	cfg.ConfigEtag = snap.ConfigEtag
	log.Printf("sensor: enrolled device %s (%s credential)", c.DeviceUUID, c.Scheme)

	return nil
}

// configureListeners sets up the reverse proxy, egress proxy, DNS guard and
// the host collectors the flags ask for.
func configureListeners(cfg *agent.Config, o *options) error {
	if *o.listen != "" {
		u, err := url.Parse(*o.upstream)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("--upstream must be a URL such as http://127.0.0.1:8081")
		}
		cfg.Reverse = &proxy.Reverse{Upstream: u, HealthPaths: o.healthPaths}
		cfg.ReverseListen = *o.listen
	}
	if *o.egressListen != "" {
		cfg.Egress = &proxy.Egress{}
		cfg.EgressListen = *o.egressListen
	}
	cfg.TetragonExport, cfg.HostRoot, cfg.InventoryEvery = *o.tetragonExport, *o.hostRoot, *o.inventoryEvery
	cfg.Bom = agent.BomConfig{Software: *o.sbom, Hardware: *o.hbom, ReadHomes: *o.readHomes, Serials: *o.serials, Dir: filepath.Join(*o.stateDir, "bom")}
	cfg.BPFLSM = *o.bpfLSM
	if *o.dnsListen != "" {
		upstreamDNS := *o.dnsUpstream
		if upstreamDNS == "" {
			conf, _ := os.ReadFile("/etc/resolv.conf")
			upstreamDNS = dnsguard.UpstreamFromResolvConf(string(conf))
		}
		if upstreamDNS == "" {
			return errors.New("--dns-listen needs --dns-upstream: /etc/resolv.conf names no nameserver")
		}
		cfg.DNSListen, cfg.DNSUpstream = *o.dnsListen, upstreamDNS
	}

	return nil
}

// sayGoodbye tells the console the sensor is stopping, within two seconds.
func sayGoodbye(c *uplink.Client, sensorKey, reason, detail string) {
	gctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.Goodbye(gctx, sensorKey, reason, detail); err != nil {
		log.Printf("sensor: goodbye not sent: %v", err)
	}
}

func parseFeedKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	pk, err := feed.ParsePublicKey(s)
	if err != nil {
		return nil, err
	}

	return pk, nil
}

// feedSources turns feed references (--feed, or the profile's config.feeds)
// into sources:
//
//   - https://vulnes.is/feeds/<org>/<feed>: a signed Vulnesis rule feed,
//     fetched directly and verified against key.
//   - catalog:<id> and org:<uuid>: an indicator list the site serves, fetched
//     from site's endpoint with its credential. Without an uplink (offline,
//     or no credential) there is nothing to authenticate with, so these are
//     skipped.
//
// Anything else is logged and skipped, so one bad reference in a profile does
// not stop the others loading.
func feedSources(feeds []string, key []byte, site *uplink.Client) []feed.Fetcher {
	out := make([]feed.Fetcher, 0, len(feeds))
	for _, f := range feeds {
		f = strings.TrimSpace(f)
		switch {
		case feed.IsIndicatorRef(f):
			if site == nil {
				log.Printf("sensor: feed %s skipped: the site serves it, and this sensor has no credential to fetch it with", f)

				continue
			}
			out = append(out, &feed.Indicators{
				Reference: f, Endpoint: site.Base(), Authorization: site.AuthHeader, Stopped: site.Stopped,
				UserAgent: "vulnetix-sensor/" + version,
			})
		case isFeedURL(f):
			out = append(out, &feed.Source{BaseURL: f, PublicKey: key})
		default:
			log.Printf("sensor: feed %q skipped: not a feed URL, catalog:<id> or org:<uuid>", f)
		}
	}

	return out
}

func isFeedURL(s string) bool {
	u, err := url.Parse(s)

	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// siemForwarder reads --forward, and returns the Guardian forwarder when it
// names siem, nil when nothing is forwarded.
func siemForwarder(o *options) (*siem.Forwarder, error) {
	want := false
	for _, v := range o.forward {
		for _, part := range strings.Split(v, ",") {
			switch strings.ToLower(strings.TrimSpace(part)) {
			case "siem":
				want = true
			case "":
			default:
				return nil, fmt.Errorf("--forward %q: the only destination is siem", part)
			}
		}
	}
	if !want {
		return nil, nil
	}
	if *o.dnsListen == "" && *o.egressListen == "" {
		return nil, errors.New("--forward siem sends DNS and egress decisions: set --dns-listen, --egress-listen or both")
	}
	token := strings.TrimSpace(*o.siemToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("VULNESIS_SIEM_TOKEN"))
	}
	if token == "" {
		return nil, errors.New("--forward siem needs a Guardian ingest token: create an Events API token on the console Sources page and pass it with --siem-token or VULNESIS_SIEM_TOKEN")
	}
	endpoint := strings.TrimSpace(*o.siemURL)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("VULNESIS_SIEM_URL"))
	}
	if endpoint == "" {
		endpoint = brand.URL(siem.DefaultURL)
	}
	endpoint = brand.Endpoint(endpoint, "the Guardian address")
	if err := brand.CheckURL(endpoint); err != nil {
		return nil, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return nil, fmt.Errorf("--siem-url must be an https URL such as %s", brand.URL(siem.DefaultURL))
	}

	return &siem.Forwarder{URL: endpoint, Token: token}, nil
}

// isLoopback allows plain http to a local test server only, so the token is
// never sent in the clear over a network.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// pinnedFeedKey is the Vulnesis feed signing public key, set at release build
// with -ldflags "-X main.pinnedFeedKey=<base64>" from the repository variable
// VULNESIS_FEED_PUBLIC_KEY. Empty in a build without it, where a key must be
// given explicitly.
var pinnedFeedKey = ""

// defaultFeedKey is VULNESIS_FEED_KEY when set (a self-hosted feed signer, or
// a rotation in progress), else the key pinned at build.
func defaultFeedKey() string {
	if k := strings.TrimSpace(os.Getenv("VULNESIS_FEED_KEY")); k != "" {
		return k
	}

	return pinnedFeedKey
}

// sensorMemoryLimit is the Go heap's soft limit when GOMEMLIMIT is not set.
const sensorMemoryLimit = 64 << 20
