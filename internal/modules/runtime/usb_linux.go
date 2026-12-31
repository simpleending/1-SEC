package runtime

import "path/filepath"

const usbSupported = true

func listRemovableStorage() ([]storageDevice, error) {
	return listSysStorage("/sys", filepath.EvalSymlinks)
}
