// Package hwinv lists the hardware of a host and the firmware versions that the
// kernel shows, for a hardware bill of materials (HBOM).
//
// Everything is read from /sys, /proc and udev's database. No device is opened
// and no command is sent to one, because some devices do not survive that. A
// device that does not show its firmware version is listed without one.
package hwinv

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
	"github.com/google/uuid"
)

// formatRaw marks a version that is the number in the UEFI's own table. How it is
// written depends on the device, and only its vendor's releases say which way.
const formatRaw = "uint32"

// Options is how a host is read.
type Options struct {
	// Root is the host's filesystem, "/" when empty.
	Root string
	// Serials adds serial numbers. They identify the owner, so they are left out
	// unless the profile asks for them.
	Serials bool
}

// Result is one read.
type Result struct {
	Inventory cyclonedx.HBOMInventory
	// Virtual is true for a virtual machine. Its devices are made up by the
	// hypervisor, so their firmware is not listed.
	Virtual  bool
	Warnings []string
	// Complete is false when the host's devices could not be listed: nothing may
	// then be taken as removed.
	Complete bool
}

type host struct {
	Options
	out  Result
	keys map[string]int
	// interfaces gives a network card's driver and firmware. It asks the kernel,
	// so it is nil when the root is not this host.
	interfaces func(name string) (version, firmware string)
}

// Collect reads the hardware.
func Collect(o Options) Result {
	if o.Root == "" {
		o.Root = "/"
	}
	h := &host{Options: o, keys: map[string]int{}}
	if filepath.Clean(o.Root) == "/" {
		h.interfaces = interfaceFirmware
	}

	return h.collect()
}

func (h *host) collect() Result {
	h.out.Complete = true
	cpu := h.cpuinfo()
	dmi := h.dmi()
	h.out.Virtual = isVirtual(dmi, cpu)
	h.out.Inventory.HardwareIDs = hardwareIDs(dmi)

	h.computer(dmi)
	h.cpu(cpu)
	h.tpm()
	h.bmc()
	h.pci()
	h.disks()
	h.usb()

	return h.out
}

// Render writes the list as a validated CycloneDX document.
func Render(r Result, hostname, version, now string) ([]byte, error) {
	return cyclonedx.BuildHBOM(r.Inventory, cyclonedx.SBOMOptions{
		ToolName: "vulnesis-sensor", ToolVersion: version, GeneratedAt: now,
		Project: &cyclonedx.AIBOMProject{Name: hostname, Description: "Monitored host"},
	})
}

// add lists a device. The key has to be the same in each report, so it is made of
// what the device is and not of where it is connected; a second one of the same
// kind gets a number.
func (h *host) add(d cyclonedx.HBOMDevice) {
	h.keys[d.Key]++
	if n := h.keys[d.Key]; n > 1 {
		d.Key += "-" + strconv.Itoa(n)
	}
	d.Virtual = h.out.Virtual
	if h.out.Virtual || (d.Firmware != nil && d.Firmware.Version == "") {
		d.Firmware = nil
	}
	if !h.Serials {
		d.Serial = ""
	}
	h.out.Inventory.Devices = append(h.out.Inventory.Devices, d)
}

func (h *host) path(rel string) string { return filepath.Join(h.Root, filepath.FromSlash(rel)) }

func (h *host) read(rel string) string {
	b, err := os.ReadFile(h.path(rel))
	if err != nil || len(b) > 64*1024 {
		return ""
	}

	return strings.TrimSpace(strings.Trim(string(b), "\x00"))
}

// names lists a folder in a fixed order.
func (h *host) names(rel string) []string {
	entries, err := os.ReadDir(h.path(rel))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)

	return out
}

// ── the computer ────────────────────────────────────────────────────────────

func (h *host) dmi() map[string]string {
	out := map[string]string{}
	for _, f := range []string{"bios_vendor", "bios_version", "bios_date", "bios_release", "ec_firmware_release", "sys_vendor", "product_name", "product_family", "product_version", "product_sku", "product_serial", "board_vendor", "board_name", "board_version", "board_serial", "chassis_type"} {
		if v := h.read("sys/class/dmi/id/" + f); v != "" {
			out[f] = v
		}
	}

	return out
}

// placeholder is what vendors leave in a field that they should have filled in.
var placeholder = regexp.MustCompile(`(?i)^(to be filled by o\.?e\.?m\.?|default string|system (manufacturer|product name|version|serial number)|none|not (specified|applicable|available)|n/?a|unknown|undefined|o\.?e\.?m\.?|type\d* - .*|x\.x|0+|0?123456789|\.+)$`)

func stated(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" && !placeholder.MatchString(v) {
			return v
		}
	}

	return ""
}

func (h *host) computer(dmi map[string]string) {
	// Lenovo's product name is an order number; the name people and advisories use
	// is the version.
	vendor := stated(dmi["sys_vendor"], dmi["board_vendor"])
	var products []string
	for _, f := range []string{"product_version", "product_family", "product_name", "board_name"} {
		if v := stated(dmi[f]); v != "" && strings.ContainsAny(strings.ToLower(v), "abcdefghijklmnopqrstuvwxyz") && !slices.Contains(products, v) {
			products = append(products, v)
		}
	}
	name := stated(dmi["product_name"], dmi["board_name"])
	if strings.EqualFold(vendor, "lenovo") {
		name = stated(dmi["product_version"], name)
	}
	if name == "" {
		name = h.read("proc/device-tree/model")
	}
	if name == "" {
		name = "Computer"
	}
	h.add(cyclonedx.HBOMDevice{Key: "computer", Class: "computer", Name: name, Vendor: vendor, Serial: stated(dmi["product_serial"])})
	if board := stated(dmi["board_name"]); board != "" {
		h.add(cyclonedx.HBOMDevice{Key: "mainboard", Class: "mainboard", Name: board, Vendor: stated(dmi["board_vendor"]), Serial: stated(dmi["board_serial"])})
	}

	esrt := h.esrt()
	if text := dmi["bios_version"]; text != "" {
		fw := &cyclonedx.HBOMFirmware{Version: text, AdvisoryVersions: biosVersions(text), Products: products}
		if len(fw.AdvisoryVersions) > 0 {
			fw.Version = fw.AdvisoryVersions[0]
		}
		if v := dmi["bios_vendor"]; v != "" {
			fw.VendorIDs = []string{"DMI:" + v}
			if strings.EqualFold(v, "coreboot") {
				fw.Branch = "coreboot"
			}
		}
		// The UEFI's own table has the identifier that the vendor publishes
		// releases under. Without it the version is known and the releases are not.
		for i, e := range esrt {
			if e.kind == "1" {
				if len(fw.AdvisoryVersions) == 0 {
					fw.AdvisoryVersions = []string{text}
				}
				fw.Version, fw.Format, fw.GUIDs = e.version, formatRaw, []string{e.class}
				esrt = slices.Delete(esrt, i, i+1)

				break
			}
		}
		h.add(cyclonedx.HBOMDevice{Key: "bios", Class: "bios", Name: name + " BIOS", Vendor: firstOf(vendor, dmi["bios_vendor"]), Firmware: fw})
	}
	if v := stated(dmi["ec_firmware_release"]); v != "" && v != "255.255" {
		h.add(cyclonedx.HBOMDevice{Key: "ec", Class: "embedded-controller", Name: name + " embedded controller", Vendor: vendor, Firmware: &cyclonedx.HBOMFirmware{Version: v}})
	}
	for _, e := range esrt {
		if e.kind == "1" {
			continue
		}
		fw := &cyclonedx.HBOMFirmware{Version: e.version, Format: formatRaw, GUIDs: []string{e.class}}
		if v := dmi["bios_vendor"]; v != "" {
			fw.VendorIDs = []string{"DMI:" + v}
		}
		h.add(cyclonedx.HBOMDevice{Key: "uefi-" + e.class, Class: "uefi-device", Name: "UEFI-updatable device " + e.class, Vendor: vendor, Firmware: fw})
	}
}

type esrtEntry struct{ class, version, kind string }

// esrt is the UEFI's table of what it can update.
func (h *host) esrt() []esrtEntry {
	const dir = "sys/firmware/efi/esrt/entries"
	var out []esrtEntry
	for _, n := range h.names(dir) {
		e := esrtEntry{class: strings.ToLower(h.read(dir + "/" + n + "/fw_class")), version: h.read(dir + "/" + n + "/fw_version"), kind: h.read(dir + "/" + n + "/fw_type")}
		if _, err := uuid.Parse(e.class); err == nil && e.version != "" && e.version != "0" {
			out = append(out, e)
		}
	}

	return out
}

var (
	biosCode   = regexp.MustCompile(`^[A-Za-z0-9]{6,12}$`)
	biosDotted = regexp.MustCompile(`\b\d+(?:\.\d+)+[a-z]?\b`)
)

// biosVersions reads the versions in the text a BIOS reports, as the vendor's
// advisories write them: "R2FET55W (1.35 )" is 1.35 and R2FET55W. It is the same
// rule as BIOSVersions in vdb-sca-match, which is a private module.
func biosVersions(text string) []string {
	out := biosDotted.FindAllString(text, -1)
	if f := strings.Fields(text); len(f) > 0 && biosCode.MatchString(f[0]) && !slices.Contains(out, f[0]) {
		out = append(out, f[0])
	}

	return slices.Compact(out)
}

// hardwareNamespace is the namespace of the "computer hardware identifiers" that
// Windows defines and the firmware catalogue uses.
var hardwareNamespace = uuid.MustParse("70ffd812-4c7f-4c7d-0000-000000000000")

// hardwareIDs are the identifiers of the whole computer: each is made of some of
// its DMI fields, from the most exact to the vendor alone. One that needs a field
// the computer does not state is left out.
func hardwareIDs(dmi map[string]string) []string {
	field := map[string]string{
		"m": dmi["sys_vendor"], "f": dmi["product_family"], "p": dmi["product_name"], "s": dmi["product_sku"],
		"v": dmi["bios_vendor"], "b": dmi["bios_version"], "M": dmi["board_vendor"], "P": dmi["board_name"],
	}
	if major, minor, ok := strings.Cut(dmi["bios_release"], "."); ok {
		a, errA := strconv.Atoi(major)
		b, errB := strconv.Atoi(minor)
		if errA == nil && errB == nil {
			field["x"], field["y"] = fmt.Sprintf("%02x", a), fmt.Sprintf("%02x", b)
		}
	}
	if n, err := strconv.Atoi(dmi["chassis_type"]); err == nil {
		field["c"] = strconv.FormatInt(int64(n), 16)
	}
	var out []string
next:
	for _, parts := range []string{"mfpsvbxy", "mfpvbxy", "mpvbxy", "mfpsMP", "mfps", "mfp", "msMP", "ms", "mpMP", "mp", "mfMP", "mf", "mc", "mMP", "m"} {
		var values []string
		for _, r := range parts {
			v := strings.TrimSpace(field[string(r)])
			if v == "" {
				continue next
			}
			values = append(values, v)
		}
		out = append(out, hardwareID(values...))
	}

	return out
}

func hardwareID(values ...string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(strings.Join(values, "&"))) {
		raw = append(raw, byte(u), byte(u>>8))
	}

	return uuid.NewSHA1(hardwareNamespace, raw).String()
}

// deviceID is the identifier the firmware catalogue has for a device's name, such
// as "NVME\VEN_1C5C&DEV_1959".
func deviceID(name string) string { return uuid.NewSHA1(uuid.NameSpaceDNS, []byte(name)).String() }

// isVirtual tells a virtual machine from a real computer.
func isVirtual(dmi map[string]string, cpu map[string]string) bool {
	if slices.Contains(strings.Fields(cpu["flags"]), "hypervisor") {
		return true
	}
	vendor, product := strings.ToLower(dmi["sys_vendor"]), strings.ToLower(dmi["product_name"])
	if strings.HasPrefix(vendor, "amazon ec2") {
		return !strings.Contains(product, ".metal")
	}
	for _, v := range []string{"qemu", "vmware", "xen", "innotek", "parallels", "google", "digitalocean", "openstack", "red hat", "alibaba", "bochs", "nutanix", "hetzner", "upcloud", "vultr"} {
		if strings.HasPrefix(vendor, v) {
			return v != "google" || strings.Contains(product, "compute engine")
		}
	}
	for _, p := range []string{"virtual machine", "virtualbox", "kvm", "standard pc", "vserver"} {
		if strings.HasPrefix(product, p) {
			return true
		}
	}

	return false
}

// ── processor, TPM, management controller ───────────────────────────────────

// cpuinfo is the first processor in /proc/cpuinfo.
func (h *host) cpuinfo() map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(h.path("proc/cpuinfo"))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if k = strings.TrimSpace(k); !ok {
			if len(out) > 0 {
				break
			}

			continue
		}
		if _, have := out[k]; !have {
			out[k] = strings.TrimSpace(v)
		}
	}

	return out
}

func (h *host) cpu(info map[string]string) {
	if info["vendor_id"] == "" {
		// ARM: the implementer and part number are all there is.
		if info["CPU part"] != "" {
			id := strings.TrimPrefix(info["CPU implementer"], "0x") + "-" + strings.TrimPrefix(info["CPU part"], "0x")
			h.add(cyclonedx.HBOMDevice{Key: "cpu", Class: "cpu", Name: "ARM processor " + id, IDs: []string{"arm:" + strings.Replace(id, "-", ":", 1)}})
		}

		return
	}
	d := cyclonedx.HBOMDevice{
		Key: "cpu", Class: "cpu", Name: firstOf(info["model name"], "Processor"),
		Vendor: firstOf(map[string]string{"GenuineIntel": "Intel", "AuthenticAMD": "AMD"}[info["vendor_id"]], info["vendor_id"]),
	}
	family, errF := strconv.Atoi(info["cpu family"])
	model, errM := strconv.Atoi(info["model"])
	if errF == nil && errM == nil {
		id := fmt.Sprintf("FAM_%02X&MOD_%02X", family, model)
		d.IDs = []string{"cpuid:" + id}
		if code := strings.TrimPrefix(info["microcode"], "0x"); code != "" && strings.Trim(code, "0") != "" {
			guids := []string{deviceID(`CPUID\PRO_0&` + id)}
			if step, err := strconv.Atoi(info["stepping"]); err == nil {
				guids = append(guids, deviceID(fmt.Sprintf(`CPUID\PRO_0&%s&STP_%X`, id, step)))
			}
			d.Firmware = &cyclonedx.HBOMFirmware{Version: fmt.Sprintf("0x%08s", code), Format: "hex", GUIDs: guids}
		}
	}
	h.add(d)
}

func (h *host) tpm() {
	for _, n := range h.names("sys/class/tpm") {
		major := h.read("sys/class/tpm/" + n + "/tpm_version_major")
		if major == "1" {
			major = "1.2"
		} else if major != "" {
			major += ".0"
		}
		h.add(cyclonedx.HBOMDevice{Key: "tpm", Class: "tpm", Name: strings.TrimSpace("TPM " + major), Driver: h.driver("sys/class/tpm/" + n + "/device")})
	}
}

// bmc is a server's management controller, as the IPMI driver shows it.
func (h *host) bmc() {
	for _, n := range h.names("sys/bus/platform/devices") {
		if !strings.HasPrefix(n, "ipmi_bmc") {
			continue
		}
		dir := "sys/bus/platform/devices/" + n + "/"
		d := cyclonedx.HBOMDevice{Key: "bmc", Class: "bmc", Name: "Management controller"}
		if m, p := h.read(dir+"manufacturer_id"), h.read(dir+"product_id"); m != "" && p != "" {
			d.IDs = []string{"ipmi:" + strings.TrimPrefix(m, "0x") + ":" + strings.TrimPrefix(p, "0x")}
		}
		d.Firmware = &cyclonedx.HBOMFirmware{Version: h.read(dir + "firmware_revision")}
		h.add(d)
	}
}

// driver is the kernel driver of a device folder.
func (h *host) driver(dir string) string {
	to, err := os.Readlink(h.path(dir + "/driver"))
	if err != nil {
		return ""
	}

	return filepath.Base(to)
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}
