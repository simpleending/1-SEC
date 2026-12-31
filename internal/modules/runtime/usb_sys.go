package runtime

// Reading Linux /sys. The functions take the folder, so that tests can use a
// made-up tree.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var usbBusFolder = regexp.MustCompile(`^usb[0-9]+$`)

func sysText(dir, name string) string {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, _ := f.Read(buf)
	return strings.TrimSpace(string(buf[:n]))
}

// listSysStorage finds removable disks. resolve follows the links of /sys/block,
// which lead through the folders of the hardware they hang on.
func listSysStorage(sys string, resolve func(string) (string, error)) ([]storageDevice, error) {
	entries, err := os.ReadDir(filepath.Join(sys, "block"))
	if err != nil {
		return nil, fmt.Errorf("reading the list of disks: %w", err)
	}
	var devices []storageDevice
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "sd") && !strings.HasPrefix(name, "mmcblk") && !strings.HasPrefix(name, "nvme") {
			continue // memory disks, optical drives and layers over other disks
		}
		dir, err := resolve(filepath.Join(sys, "block", name))
		if err != nil {
			continue // removed while we looked
		}
		if size := sysText(dir, "size"); size == "" || size == "0" {
			continue // a card reader without a card
		}
		usbDir := ""
		onUSB := false
		for at := dir; len(at) > len(sys) && at != filepath.Dir(at); at = filepath.Dir(at) {
			onUSB = onUSB || usbBusFolder.MatchString(filepath.Base(at))
			if usbDir == "" && sysText(at, "idVendor") != "" {
				usbDir = at
			}
		}
		hardware := filepath.Join(dir, "device")
		d := storageDevice{slot: name}
		switch {
		case onUSB && usbDir != "": // also disks that do not call themselves removable
			d.bus, d.vendorID, d.productID = "usb", storageText(sysText(usbDir, "idVendor")), storageText(sysText(usbDir, "idProduct"))
			d.vendor, d.product, d.serial = sysText(usbDir, "manufacturer"), sysText(usbDir, "product"), sysText(usbDir, "serial")
		case sysText(hardware, "type") == "SD":
			d.bus, d.product, d.serial = "sd", sysText(hardware, "name"), sysText(hardware, "serial")
		case sysText(dir, "removable") == "1":
			d.bus, d.vendor, d.product = "other", sysText(hardware, "vendor"), sysText(hardware, "model")
			d.serial = sysText(hardware, "serial")
		default:
			continue
		}
		devices = append(devices, d)
	}
	return devices, nil
}
