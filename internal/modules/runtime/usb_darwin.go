package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const usbSupported = true

// listRemovableStorage looks at the mounted volumes and changes nothing. macOS
// gives their names only, without Apple libraries or helper programs.
func listRemovableStorage() ([]storageDevice, error) {
	entries, err := os.ReadDir("/Volumes")
	if err != nil {
		return nil, fmt.Errorf("listing volumes: %w", err)
	}
	var devices []storageDevice
	for _, entry := range entries {
		if !entry.IsDir() {
			continue // the start disk is a link
		}
		path := filepath.Join("/Volumes", entry.Name())
		var fs unix.Statfs_t
		if unix.Statfs(path, &fs) != nil || unix.ByteSliceToString(fs.Mntonname[:]) != path {
			continue
		}
		flags := fs.Flags
		// Hidden volumes belong to the system. A quarantined one is a disk image
		// that was downloaded.
		if flags&unix.MNT_LOCAL == 0 || flags&(unix.MNT_ROOTFS|unix.MNT_DONTBROWSE|unix.MNT_QUARANTINE) != 0 ||
			!strings.HasPrefix(unix.ByteSliceToString(fs.Mntfromname[:]), "/dev/disk") {
			continue
		}
		devices = append(devices, storageDevice{slot: path, bus: "volume", volume: entry.Name()})
	}
	return devices, nil
}
