package hwinv

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
)

// pciClasses names the classes of devices that are listed. Bridges, memory
// controllers and the processor's own parts are left out: a server has hundreds,
// and nobody updates them one by one.
var pciClasses = []struct{ prefix, class string }{
	{"0108", "nvme"}, {"01", "storage-controller"}, {"02", "network"}, {"03", "graphics"}, {"04", "multimedia"},
	{"07", "communication"}, {"0805", "sd-controller"}, {"09", "input"}, {"0c03", "usb-controller"}, {"0c04", "fibre-channel"}, {"0c06", "infiniband"},
	{"0d", "wireless"}, {"10", "encryption"}, {"12", "accelerator"},
}

func pciClass(code string) string {
	for _, c := range pciClasses {
		if strings.HasPrefix(code, c.prefix) {
			return c.class
		}
	}

	return ""
}

func (h *host) pci() {
	const dir = "sys/bus/pci/devices/"
	slots := h.names(dir)
	interfaces := h.cards()
	type found struct{ dir, class, vendor, device, subVendor, subDevice string }
	var list []found
	want := map[string]bool{}
	for _, s := range slots {
		hex := func(f string) string { return strings.ToLower(strings.TrimPrefix(h.read(dir+s+"/"+f), "0x")) }
		f := found{dir: dir + s, class: pciClass(hex("class")), vendor: hex("vendor"), device: hex("device"), subVendor: hex("subsystem_vendor"), subDevice: hex("subsystem_device")}
		// A virtual function is a part of its physical one.
		if _, err := os.Lstat(h.path(f.dir + "/physfn")); f.class == "" || f.vendor == "" || err == nil {
			continue
		}
		list = append(list, f)
		want[f.vendor], want[f.vendor+":"+f.device] = true, true
	}
	names := h.idNames("pci.ids", want)
	for _, f := range list {
		id := f.vendor + ":" + f.device
		d := cyclonedx.HBOMDevice{
			Key: "pci-" + f.vendor + "-" + f.device, Class: f.class, IDs: []string{"pci:" + id},
			Name: firstOf(names[id], "PCI device "+id), Vendor: firstOf(names[f.vendor], "PCI vendor "+f.vendor), Driver: h.driver(f.dir),
		}
		if d.Driver != "" {
			d.DriverVersion = h.read("sys/module/" + strings.ReplaceAll(d.Driver, "-", "_") + "/version")
		}
		vendorID := "PCI:0x" + strings.ToUpper(f.vendor)
		ven := "VEN_" + strings.ToUpper(f.vendor) + "&DEV_" + strings.ToUpper(f.device)
		switch {
		case f.class == "nvme":
			h.nvme(f.dir, &d, ven, strings.ToUpper(f.subVendor+f.subDevice), vendorID)
		case interfaces[filepath.Base(f.dir)] != "" && h.interfaces != nil:
			version, firmware := h.interfaces(interfaces[filepath.Base(f.dir)])
			d.DriverVersion = firstOf(d.DriverVersion, version)
			// No catalogue identifiers: this text is the driver's, and the
			// catalogue's version of the same card can be written in another way.
			if firmware != "" && !strings.EqualFold(firmware, "N/A") {
				d.Firmware = &cyclonedx.HBOMFirmware{Version: firmware, Format: "plain"}
			}
		case h.read(f.dir+"/vbios_version") != "":
			d.Firmware = &cyclonedx.HBOMFirmware{Version: h.read(f.dir + "/vbios_version"), Format: "plain"}
		case h.read(f.dir+"/bootloader_version") != "":
			// AMD's secure processor.
			d.Firmware = &cyclonedx.HBOMFirmware{Version: h.read(f.dir + "/bootloader_version"), Format: "plain", GUIDs: []string{deviceID(`PCI\` + ven)}, VendorIDs: []string{vendorID}}
		}
		h.add(d)
	}
}

// nvme adds what the drive says about itself.
func (h *host) nvme(dir string, d *cyclonedx.HBOMDevice, ven, subsystem, vendorID string) {
	for _, n := range h.names(dir + "/nvme") {
		base := dir + "/nvme/" + n + "/"
		model := h.read(base + "model")
		if model == "" {
			continue
		}
		d.Class, d.Name, d.Serial = "disk", model, h.read(base+"serial")
		d.Firmware = &cyclonedx.HBOMFirmware{
			Version: h.read(base + "firmware_rev"), Products: []string{model}, VendorIDs: []string{vendorID},
			GUIDs: []string{deviceID(`NVME\` + ven), deviceID(model)},
		}
		if subsystem != "" {
			d.Firmware.GUIDs = append(d.Firmware.GUIDs, deviceID(`NVME\`+ven+"&SUBSYS_"+subsystem))
		}

		return
	}
}

// cards is the first network interface of each PCI device.
func (h *host) cards() map[string]string {
	out := map[string]string{}
	for _, n := range h.names("sys/class/net") {
		to, err := os.Readlink(h.path("sys/class/net/" + n + "/device"))
		if err != nil {
			continue // a tunnel, a bridge, or a container's interface
		}
		if slot := filepath.Base(to); out[slot] == "" {
			out[slot] = n
		}
	}

	return out
}

// disks are the SATA, SAS, USB and MMC disks. NVMe drives are PCI devices.
func (h *host) disks() {
	for _, n := range h.names("sys/class/block") {
		dir := "sys/class/block/" + n + "/"
		if strings.HasPrefix(n, "nvme") || strings.HasPrefix(n, "sr") || h.read(dir+"partition") != "" {
			continue
		}
		if _, err := os.Stat(h.path(dir + "device")); err != nil {
			continue // a mapped, loop or memory disk
		}
		udev := h.udev("b" + h.read(dir+"dev"))
		model := firstOf(h.read(dir+"device/model"), h.read(dir+"device/name"), strings.ReplaceAll(udev["ID_MODEL"], "_", " "))
		if model == "" {
			continue
		}
		vendor := h.read(dir + "device/vendor")
		if vendor == "ATA" || strings.HasPrefix(vendor, "0x") {
			vendor = "" // the kind of connection, not the maker
		}
		h.add(cyclonedx.HBOMDevice{
			Key: "disk-" + slug(model), Class: "disk", Name: model, Vendor: vendor,
			Serial:   firstOf(udev["ID_SERIAL_SHORT"], h.read(dir+"device/serial")),
			Firmware: &cyclonedx.HBOMFirmware{Version: firstOf(udev["ID_REVISION"], h.read(dir+"device/fwrev"), h.read(dir+"device/rev")), Products: []string{model}},
		})
	}
}

// udev reads the properties udev stored for a device. The kernel cuts a SATA
// disk's firmware version to four characters, and udev has all of it.
func (h *host) udev(id string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(h.read("run/udev/data/"+id), "\n") {
		if p, ok := strings.CutPrefix(line, "E:"); ok {
			if k, v, ok := strings.Cut(p, "="); ok {
				out[k] = v
			}
		}
	}

	return out
}

func (h *host) usb() {
	const dir = "sys/bus/usb/devices/"
	type found struct{ dir, vendor, product string }
	var list []found
	want := map[string]bool{}
	for _, n := range h.names(dir) {
		f := found{dir: dir + n + "/"}
		f.vendor, f.product = strings.ToLower(h.read(f.dir+"idVendor")), strings.ToLower(h.read(f.dir+"idProduct"))
		// An interface has none, and 1d6b is the kernel's own root hub.
		if f.vendor == "" || f.product == "" || f.vendor == "1d6b" {
			continue
		}
		list = append(list, f)
		want[f.vendor], want[f.vendor+":"+f.product] = true, true
	}
	names := h.idNames("usb.ids", want)
	for _, f := range list {
		id := f.vendor + ":" + f.product
		class := "usb"
		if h.read(f.dir+"bDeviceClass") == "09" {
			class = "usb-hub"
		}
		d := cyclonedx.HBOMDevice{
			Key: "usb-" + f.vendor + "-" + f.product, Class: class, IDs: []string{"usb:" + id}, Serial: h.read(f.dir + "serial"),
			Name:   firstOf(h.read(f.dir+"product"), names[id], "USB device "+id),
			Vendor: firstOf(names[f.vendor], h.read(f.dir+"manufacturer"), "USB vendor "+f.vendor),
		}
		if v := bcdVersion(h.read(f.dir + "bcdDevice")); v != "" {
			d.Firmware = &cyclonedx.HBOMFirmware{
				Version: v, Format: "bcd", VendorIDs: []string{"USB:0x" + strings.ToUpper(f.vendor)},
				GUIDs: []string{deviceID(`USB\VID_` + strings.ToUpper(f.vendor) + "&PID_" + strings.ToUpper(f.product))},
			}
		}
		h.add(d)
	}
}

// bcdVersion reads "1011" as 10.11 and "0106" as 1.6. A device that leaves it at
// zero states no version.
func bcdVersion(s string) string {
	if len(s) != 4 || s == "0000" {
		return ""
	}
	a, errA := strconv.Atoi(s[:2])
	b, errB := strconv.Atoi(s[2:])
	if errA != nil || errB != nil {
		return ""
	}

	return fmt.Sprintf("%d.%d", a, b)
}

func slug(s string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}

		return '-'
	}, s), "-")
}

// idNames reads the names of the wanted vendors ("8086") and devices
// ("8086:15f3") from the list that distributions ship.
func (h *host) idNames(file string, want map[string]bool) map[string]string {
	out := map[string]string{}
	if len(want) == 0 {
		return out
	}
	for _, dir := range []string{"usr/share/hwdata/", "usr/share/misc/", "usr/share/"} {
		f, err := os.Open(h.path(dir + file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		vendor := ""
		for sc.Scan() {
			line := sc.Text()
			// After the devices come other lists ("C 00  Unclassified device").
			if len(line) > 1 && line[1] == ' ' && line[0] >= 'A' && line[0] <= 'Z' {
				break
			}
			id, name, ok := strings.Cut(strings.TrimPrefix(line, "\t"), "  ")
			if !ok || len(id) != 4 || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "\t\t") {
				continue
			}
			if line[0] != '\t' {
				vendor = id
			} else {
				id = vendor + ":" + id
			}
			if want[id] {
				out[id] = name
			}
		}
		_ = f.Close()

		return out
	}

	return out
}
