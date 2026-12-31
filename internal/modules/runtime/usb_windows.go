package runtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const usbSupported = true

const (
	ioctlStorageQueryProperty   = 0x002D1400
	ioctlStorageGetDeviceNumber = 0x002D1080
	busUSB                      = 7
)

var storageBusNames = map[uint32]string{busUSB: "usb", 12: "sd", 13: "mmc"}

type driveDescriptor struct {
	bus                     uint32
	vendor, product, serial string
}

// parseDriveDescriptor reads a STORAGE_DEVICE_DESCRIPTOR.
func parseDriveDescriptor(data []byte) (driveDescriptor, bool) {
	if len(data) < 36 {
		return driveDescriptor{}, false
	}
	text := func(at int) string {
		offset := int(binary.LittleEndian.Uint32(data[at:]))
		if offset < 36 || offset >= len(data) {
			return ""
		}
		value, _, _ := bytes.Cut(data[offset:], []byte{0})
		return string(value)
	}
	return driveDescriptor{bus: binary.LittleEndian.Uint32(data[28:]), vendor: text(12), product: text(16), serial: text(24)}, true
}

// askDrive opens a drive without any right to read or write it, which needs no
// administrator, and asks what it is.
func askDrive(letter byte) (desc driveDescriptor, number uint32, ok bool) {
	path, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\%c:`, letter))
	if err != nil {
		return
	}
	handle, err := windows.CreateFile(path, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var query [12]byte // the device property, standard query
	out := make([]byte, 1024)
	var n uint32
	if windows.DeviceIoControl(handle, ioctlStorageQueryProperty, &query[0], uint32(len(query)), &out[0], uint32(len(out)), &n, nil) != nil {
		return
	}
	desc, ok = parseDriveDescriptor(out[:min(int(n), len(out))])
	var device struct{ kind, number, partition uint32 }
	if windows.DeviceIoControl(handle, ioctlStorageGetDeviceNumber, nil, 0, (*byte)(unsafe.Pointer(&device)), uint32(unsafe.Sizeof(device)), &n, nil) == nil { // #nosec G103 -- fixed-size answer
		number = device.number + 1
	}
	return desc, number, ok
}

func listRemovableStorage() ([]storageDevice, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, fmt.Errorf("listing drives: %w", err)
	}
	var devices []storageDevice
	for i := range 26 {
		if mask&(1<<i) == 0 {
			continue
		}
		letter := byte('A' + i)
		root, err := windows.UTF16PtrFromString(string(letter) + `:\`)
		if err != nil {
			continue
		}
		kind := windows.GetDriveType(root)
		if kind != windows.DRIVE_REMOVABLE && kind != windows.DRIVE_FIXED {
			continue // network, optical and memory drives
		}
		desc, number, known := askDrive(letter)
		if kind == windows.DRIVE_FIXED && (!known || desc.bus != busUSB) {
			continue // an external USB disk calls itself fixed
		}
		var label [windows.MAX_PATH + 1]uint16
		var volumeSerial uint32
		err = windows.GetVolumeInformation(root, &label[0], uint32(len(label)), &volumeSerial, nil, nil, nil, 0)
		if errors.Is(err, windows.ERROR_NOT_READY) || errors.Is(err, windows.ERROR_NO_MEDIA_IN_DRIVE) {
			continue // a card reader without a card
		}
		d := storageDevice{
			slot: string(letter) + ":", bus: storageBusNames[desc.bus], vendor: desc.vendor, product: desc.product,
			volume: windows.UTF16ToString(label[:]), serial: desc.serial,
		}
		if d.bus == "" {
			d.bus = "other"
		}
		if number > 0 {
			d.slot = fmt.Sprintf("disk %d", number-1) // one alert for all volumes of a disk
		}
		if d.serial == "" && volumeSerial != 0 {
			d.serial = fmt.Sprintf("volume-%08x", volumeSerial)
		}
		devices = append(devices, d)
	}
	return devices, nil
}
