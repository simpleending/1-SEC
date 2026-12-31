package runtime

import (
	"encoding/binary"
	"testing"
)

func TestParseDriveDescriptor(t *testing.T) {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[12:], 36)
	binary.LittleEndian.PutUint32(data[16:], 44)
	binary.LittleEndian.PutUint32(data[24:], 4000) // points outside
	binary.LittleEndian.PutUint32(data[28:], busUSB)
	copy(data[36:], "SanDisk\x00")
	copy(data[44:], "Ultra\x00")
	got, ok := parseDriveDescriptor(data)
	if !ok || got != (driveDescriptor{bus: busUSB, vendor: "SanDisk", product: "Ultra"}) {
		t.Fatalf("%+v %v", got, ok)
	}
	if _, ok := parseDriveDescriptor(data[:20]); ok {
		t.Fatal("a short answer was accepted")
	}
}

// Only reads which drives there are.
func TestListRemovableStorageOnThisComputer(t *testing.T) {
	devices, err := listRemovableStorage()
	if err != nil {
		t.Fatal(err)
	}
	desc, _, known := askDrive('C')
	t.Log(len(devices), "removable; C: answered", known, "bus", desc.bus)
}
