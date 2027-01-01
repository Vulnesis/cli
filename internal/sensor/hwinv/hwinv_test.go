package hwinv

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
)

// tree writes the files of a host. A value that starts with "->" is a link.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if to, ok := strings.CutPrefix(body, "->"); ok {
			if err := os.Symlink(to, p); err != nil {
				t.Skip("no symbolic links here:", err)
			}

			continue
		}
		if err := os.WriteFile(p, []byte(body+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

func devices(r Result) map[string]cyclonedx.HBOMDevice {
	out := map[string]cyclonedx.HBOMDevice{}
	for _, d := range r.Inventory.Devices {
		out[d.Key] = d
	}

	return out
}

func merge(all ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range all {
		for k, v := range m {
			out[k] = v
		}
	}

	return out
}

const (
	dmi = "sys/class/dmi/id/"
	pci = "sys/bus/pci/devices/"
	usb = "sys/bus/usb/devices/"
)

// laptop is a ThinkPad P16s Gen 2. The identifiers below are those that fwupd
// shows on it.
var laptop = map[string]string{
	dmi + "bios_vendor": "LENOVO", dmi + "bios_version": "R2FET55W (1.35 )", dmi + "bios_release": "1.35", dmi + "ec_firmware_release": "1.28",
	dmi + "sys_vendor": "LENOVO", dmi + "product_name": "21K9CTO1WW", dmi + "product_version": "ThinkPad P16s Gen 2", dmi + "product_family": "ThinkPad P16s Gen 2",
	dmi + "product_serial": "SECRET-1", dmi + "board_name": "21K9CTO1WW", dmi + "board_vendor": "LENOVO", dmi + "chassis_type": "10",
	"proc/cpuinfo":             "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 116\nmodel name\t: AMD Ryzen 7 PRO 7840U\nstepping\t: 1\nmicrocode\t: 0xa704108\nflags\t\t: fpu vme\n\nprocessor\t: 1\nvendor_id\t: other\n",
	pci + "0000:03:00.0/class": "0x010802", pci + "0000:03:00.0/vendor": "0x1c5c", pci + "0000:03:00.0/device": "0x1959",
	pci + "0000:03:00.0/subsystem_vendor": "0x1c5c", pci + "0000:03:00.0/subsystem_device": "0x1959", pci + "0000:03:00.0/driver": "->../../nvme",
	pci + "0000:03:00.0/nvme/nvme0/model": "SKHynix_HFS001TEJ9X162N   ", pci + "0000:03:00.0/nvme/nvme0/firmware_rev": "51730A10", pci + "0000:03:00.0/nvme/nvme0/serial": "SECRET-2",
	pci + "0000:c3:00.2/class": "0x108000", pci + "0000:c3:00.2/vendor": "0x1022", pci + "0000:c3:00.2/device": "0x15c7", pci + "0000:c3:00.2/bootloader_version": "00.2d.00.78",
	pci + "0000:00:01.0/class": "0x060400", pci + "0000:00:01.0/vendor": "0x1022", pci + "0000:00:01.0/device": "0x14ea",
	usb + "1-4/idVendor": "174f", usb + "1-4/idProduct": "11a8", usb + "1-4/bcdDevice": "1011", usb + "1-4/product": "Integrated Camera", usb + "1-4/serial": "SECRET-3",
	usb + "usb1/idVendor": "1d6b", usb + "usb1/idProduct": "0002", usb + "1-4:1.0/bInterfaceClass": "0e",
}

func TestLaptop(t *testing.T) {
	r := Collect(Options{Root: tree(t, laptop)})
	got := devices(r)
	if r.Virtual || !r.Complete {
		t.Errorf("virtual %v, complete %v", r.Virtual, r.Complete)
	}
	for _, id := range []string{"f623b880-3122-5bfa-83ce-3f62b8f9989e", "6de5d951-d755-576b-bd09-c5cf66b27234"} {
		if !slices.Contains(r.Inventory.HardwareIDs, id) {
			t.Errorf("the computer has no %s: %v", id, r.Inventory.HardwareIDs)
		}
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if s := strings.Join(keys, " "); s != "bios computer cpu ec mainboard pci-1022-15c7 pci-1c5c-1959 usb-174f-11a8" {
		t.Errorf("devices: %s", s)
	}
	if got["computer"].Name != "ThinkPad P16s Gen 2" {
		t.Errorf("computer %q", got["computer"].Name)
	}
	for key, want := range map[string]struct{ version, format, guids string }{
		"bios":          {"1.35", "", ""},
		"ec":            {"1.28", "", ""},
		"cpu":           {"0x0a704108", "hex", "2a1df9de-fe02-59c8-8af1-32c8bb011f94 5a4bca32-6547-584f-bb36-920d9adede25"},
		"pci-1c5c-1959": {"51730A10", "", "bcfb6135-158b-5c97-a08c-a76de6c90dc4 7fdc5f44-707a-5474-9c83-bcf4e1c265af 021c33a7-8b6a-5ec2-a388-4c472df55c3f"},
		"pci-1022-15c7": {"00.2d.00.78", "plain", "9eb6a793-7f97-5fb5-b49c-139d2ce3ee46"},
		"usb-174f-11a8": {"10.11", "bcd", "ad04ffe9-9390-53f6-b9c7-6633dd6ab464"},
	} {
		f := got[key].Firmware
		if f == nil {
			t.Errorf("%s has no firmware", key)
		} else if f.Version != want.version || f.Format != want.format || strings.Join(f.GUIDs, " ") != want.guids {
			t.Errorf("%s: %q %q %v, want %v", key, f.Version, f.Format, f.GUIDs, want)
		}
	}
	if v := got["bios"].Firmware.AdvisoryVersions; !slices.Equal(v, []string{"1.35", "R2FET55W"}) {
		t.Errorf("the vendor's spellings: %v", v)
	}
	doc, err := Render(r, "host", "test", "2027-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc), "SECRET") {
		t.Error("a serial number is in the document")
	}
	with := devices(Collect(Options{Root: tree(t, laptop), Serials: true}))
	if with["computer"].Serial != "SECRET-1" || with["pci-1c5c-1959"].Serial != "SECRET-2" || with["usb-174f-11a8"].Serial != "SECRET-3" {
		t.Error("serial numbers were asked for and are missing")
	}
}

// server has what the laptop does not: the UEFI's table, a management controller,
// two equal network cards with virtual functions, and SATA disks.
var server = map[string]string{
	dmi + "bios_vendor": "Dell Inc.", dmi + "bios_version": "2.19.1", dmi + "bios_release": "2.19", dmi + "sys_vendor": "Dell Inc.", dmi + "product_name": "PowerEdge R640",
	dmi + "product_version": "Not Specified", dmi + "ec_firmware_release": "255.255",
	"proc/cpuinfo": "vendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R) Gold\nstepping\t: 7\nmicrocode\t: 0x5003604\nflags\t\t: fpu\n",
	"sys/firmware/efi/esrt/entries/entry0/fw_class": "34578C72-11DC-4378-BC7F-B643866F598C", "sys/firmware/efi/esrt/entries/entry0/fw_version": "135937", "sys/firmware/efi/esrt/entries/entry0/fw_type": "1",
	"sys/firmware/efi/esrt/entries/entry1/fw_class": "11111111-2222-3333-4444-555555555555", "sys/firmware/efi/esrt/entries/entry1/fw_version": "65536", "sys/firmware/efi/esrt/entries/entry1/fw_type": "2",
	"sys/firmware/efi/esrt/entries/entry2/fw_class": "11111111-2222-3333-4444-666666666666", "sys/firmware/efi/esrt/entries/entry2/fw_version": "0", "sys/firmware/efi/esrt/entries/entry2/fw_type": "2",
	"sys/bus/platform/devices/ipmi_bmc.0/firmware_revision": "6.10", "sys/bus/platform/devices/ipmi_bmc.0/manufacturer_id": "0x0002a2", "sys/bus/platform/devices/ipmi_bmc.0/product_id": "0x0100",
	pci + "0000:18:00.0/class": "0x020000", pci + "0000:18:00.0/vendor": "0x8086", pci + "0000:18:00.0/device": "0x1572", pci + "0000:18:00.0/driver": "->../../i40e",
	pci + "0000:18:00.1/class": "0x020000", pci + "0000:18:00.1/vendor": "0x8086", pci + "0000:18:00.1/device": "0x1572",
	pci + "0000:18:02.0/class": "0x020000", pci + "0000:18:02.0/vendor": "0x8086", pci + "0000:18:02.0/device": "0x154c", pci + "0000:18:02.0/physfn": "->../0000:18:00.0",
	"sys/module/i40e/version":           "2.8.20",
	"sys/class/net/eno1/device":         "->../../../0000:18:00.0",
	"sys/class/net/br0/address":         "x",
	"usr/share/hwdata/pci.ids":          "# list\n8086  Intel Corporation\n\t1572  Ethernet Controller X710\n\t\t1028 0000  Trap\n1022  AMD\n\t1572  Trap\nC 02  Network controller\n\t00  Ethernet controller\n",
	"sys/class/block/sda/dev":           "8:0",
	"sys/class/block/sda/device/model":  "MZ7LH480HAHQ0D3",
	"sys/class/block/sda/device/vendor": "ATA     ",
	"sys/class/block/sda/device/rev":    "HT56",
	"sys/class/block/sda1/partition":    "1",
	"sys/class/block/dm-0/dev":          "254:0",
	"run/udev/data/b8:0":                "S:disk\nE:ID_BUS=ata\nE:ID_REVISION=HXT7404Q\nE:ID_SERIAL_SHORT=SECRET\n",
}

func TestServer(t *testing.T) {
	h := &host{Options: Options{Root: tree(t, server)}, keys: map[string]int{}}
	h.interfaces = func(name string) (string, string) {
		return "", map[string]string{"eno1": "9.20 0x8000d95e 22.0.9"}[name]
	}
	got := devices(h.collect())

	bios := got["bios"].Firmware
	if bios.Version != "135937" || bios.Format != "uint32" || !slices.Equal(bios.GUIDs, []string{"34578c72-11dc-4378-bc7f-b643866f598c"}) || !slices.Equal(bios.AdvisoryVersions, []string{"2.19.1"}) || !slices.Equal(bios.VendorIDs, []string{"DMI:Dell Inc."}) {
		t.Errorf("bios %+v", bios)
	}
	if f := got["uefi-11111111-2222-3333-4444-555555555555"].Firmware; f == nil || f.Version != "65536" {
		t.Errorf("the UEFI's other device: %+v", f)
	}
	if _, ok := got["uefi-11111111-2222-3333-4444-666666666666"]; ok {
		t.Error("an entry without a version is listed")
	}
	if _, ok := got["ec"]; ok {
		t.Error("255.255 means that there is no embedded controller version")
	}
	if b := got["bmc"]; b.Firmware == nil || b.Firmware.Version != "6.10" || !slices.Equal(b.IDs, []string{"ipmi:0002a2:0100"}) {
		t.Errorf("bmc %+v", b)
	}
	card, twin := got["pci-8086-1572"], got["pci-8086-1572-2"]
	if card.Name != "Ethernet Controller X710" || card.Vendor != "Intel Corporation" || card.Driver != "i40e" || card.DriverVersion != "2.8.20" || card.Firmware == nil || card.Firmware.Version != "9.20 0x8000d95e 22.0.9" || card.Firmware.GUIDs != nil {
		t.Errorf("card %+v %+v", card, card.Firmware)
	}
	if twin.Name == "" || twin.Firmware != nil {
		t.Errorf("the second card %+v", twin)
	}
	if _, ok := got["pci-8086-154c"]; ok {
		t.Error("a virtual function is listed")
	}
	if d := got["disk-mz7lh480hahq0d3"]; d.Firmware == nil || d.Firmware.Version != "HXT7404Q" || d.Vendor != "" || d.Serial != "" {
		t.Errorf("disk %+v %+v", d, d.Firmware)
	}
	for k := range got {
		if strings.Contains(k, "dm") || strings.Contains(k, "sda") {
			t.Errorf("%s is listed", k)
		}
	}
}

func TestVirtualMachine(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"flag":   merge(laptop, map[string]string{"proc/cpuinfo": "vendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t: 85\nmicrocode\t: 0x1\nflags\t: fpu hypervisor\n"}),
		"vendor": merge(laptop, map[string]string{dmi + "sys_vendor": "QEMU", dmi + "product_name": "Standard PC (Q35 + ICH9, 2009)"}),
		"arm":    merge(laptop, map[string]string{dmi + "sys_vendor": "Amazon EC2", dmi + "product_name": "m7g.large", "proc/cpuinfo": "processor\t: 0\nCPU implementer\t: 0x41\nCPU part\t: 0xd40\n"}),
	} {
		r := Collect(Options{Root: tree(t, files)})
		if !r.Virtual || len(r.Inventory.Devices) == 0 {
			t.Errorf("%s: virtual %v with %d devices", name, r.Virtual, len(r.Inventory.Devices))
		}
		for _, d := range r.Inventory.Devices {
			if d.Firmware != nil || !d.Virtual {
				t.Errorf("%s: %s has firmware %+v, virtual %v", name, d.Key, d.Firmware, d.Virtual)
			}
		}
	}
	for _, real := range []map[string]string{
		{"sys_vendor": "Amazon EC2", "product_name": "m5.metal"}, {"sys_vendor": "Google", "product_name": "Eve"}, {"sys_vendor": "Microsoft Corporation", "product_name": "Surface Laptop 5"}, {},
	} {
		if isVirtual(real, map[string]string{"flags": "fpu"}) {
			t.Errorf("%v is a real computer", real)
		}
	}
}

func TestBCDVersion(t *testing.T) {
	for in, want := range map[string]string{"1011": "10.11", "0106": "1.6", "0000": "", "1a00": "", "12": ""} {
		if got := bcdVersion(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// A field that the vendor left empty names nothing.
func TestPlaceholders(t *testing.T) {
	for _, v := range []string{"To Be Filled By O.E.M.", "Default string", "System Product Name", "Not Specified", "None", "N/A", "0123456789", "Type1 - Board Product Name", "00000000"} {
		if got := stated(v, "real"); got != "real" {
			t.Errorf("%q counts as a name", got)
		}
	}
	for _, v := range []string{"PRIME X570-PRO", "NonePlus", "21K9CTO1WW", "90MB11N0"} {
		if stated(v) != v {
			t.Errorf("%q does not count as a name", v)
		}
	}
}
