package restore

import (
	"context"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// The words are fixed, and nothing of the user goes into them. The form "o" of a
// time is the same in every language and calendar of Windows.
const shadowQuery = `Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop | ForEach-Object { $_.DeviceObject + '|' + $_.VolumeName + '|' + $_.InstallDate.ToUniversalTime().ToString('o') }`

func shadowCopies(ctx context.Context, folder string) ([]Copy, error) {
	mount, volume, err := volumeOf(folder)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(mount, folder)
	if err != nil {
		return nil, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// #nosec G204 -- fixed program and words
	out, err := output(exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", shadowQuery))
	if err != nil {
		return nil, err
	}
	return readShadows(string(out), volume, rel), nil
}

// volumeOf gives the place where the volume of a folder is mounted, and its name.
// The folder itself can be gone.
func volumeOf(folder string) (mount, volume string, err error) {
	name, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return "", "", err
	}
	path := make([]uint16, windows.MAX_LONG_PATH)
	if err := windows.GetVolumePathName(name, &path[0], uint32(len(path))); err != nil {
		return "", "", err
	}
	id := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(&path[0], &id[0], uint32(len(id))); err != nil {
		return "", "", err
	}
	return windows.UTF16ToString(path), windows.UTF16ToString(id), nil
}
