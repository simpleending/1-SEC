package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// ProcessRun names one run of one program. The system gives the number of an
// ended program to another one, so the start and the file belong to it.
type ProcessRun struct {
	PID    uint32
	Start  uint64 // as the system counts it; only good for comparing
	Name   string
	Path   string
	Parent uint32 // Linux only
}

var (
	errProcessGone    = errors.New("the program has ended")
	errProcessChanged = errors.New("the process number belongs to another program now")
)

// NameProcess puts a program that this engine saw by itself on the alert.
// mayStop allows a response policy to end exactly this run. Without it no
// policy can, whatever its preset says.
func (a *Alert) NameProcess(p ProcessRun, mayStop bool) {
	a.process, a.mayStop = &p, mayStop
	a.Metadata["process_name"] = p.Name
	a.Metadata["process_id"] = fmt.Sprint(p.PID)
	a.Metadata["process_seen_here"] = true
	if p.Path != "" {
		a.Metadata["executable_path"] = p.Path
	}
}

// systemServices keep a computer usable or serve many people at once. Some
// write files for a client, and then the client is the one to stop.
var systemServices = []string{
	"systemd", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd", "systemd-resolved", "dbus-daemon", "dbus-broker",
	"sshd", "sshd-session", "login", "cron", "crond", "dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "runc", "crio", "podman", "conmon", "kubelet",
	"networkmanager", "polkitd", "gdm", "gdm3", "sddm", "lightdm", "xorg", "xwayland", "gnome-shell", "kwin_wayland", "plasmashell",
	"smbd", "nmbd", "winbindd", "nfsd", "ksmbd", "rpc.nfsd", "libvirtd", "multipathd", "lvmetad",
	"explorer", "dwm", "fontdrvhost", "sihost", "ctfmon", "msmpeng", "mssense", "nissrv", "spoolsv", "lsaiso", "taskhostw", "trustedinstaller", "searchindexer", "vmms", "vmwp",
	"loginwindow", "windowserver", "finder", "dock", "mds", "opendirectoryd",
}

var systemFolders = map[string][]string{
	"linux":   {"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"},
	"darwin":  {"/usr/", "/bin/", "/sbin/", "/System/", "/Library/"},
	"windows": {`c:\windows\`, `c:\program files\windows defender`, `c:\programdata\microsoft\windows defender\`},
}

// stepsBack finds a .. between two folders, which only the system can resolve.
func stepsBack(path string) bool {
	return strings.Contains("/"+strings.ReplaceAll(path, `\`, "/")+"/", "/../")
}

// inFolders compares a full path with folders. Everybody may write in the two
// exceptions, or the owner of the computer put the files there.
func inFolders(path, goos string, folders []string) bool {
	if goos == "windows" {
		path = strings.ToLower(path)
		if drive := strings.ToLower(filepath.VolumeName(os.Getenv("SystemRoot"))); drive != "" && drive != "c:" {
			path = strings.Replace(path, drive, "c:", 1)
		}
	}
	return slices.ContainsFunc(folders, func(f string) bool { return strings.HasPrefix(path, f) }) && !stepsBack(path) &&
		!strings.HasPrefix(path, "/usr/local/") && !strings.HasPrefix(path, `c:\windows\temp\`)
}

// protectedRun explains why a program must not be ended, or returns nil. A name
// counts only for a file in a folder of the system, because malware calls
// itself svchost.
func protectedRun(p ProcessRun, goos string) error {
	if err := protectedProcess(fmt.Sprint(p.PID), ""); err != nil {
		return err
	}
	if int(p.PID) == os.Getppid() {
		return fmt.Errorf("process %d started this engine", p.PID)
	}
	path := strings.TrimSuffix(p.Path, " (deleted)")
	if path == "" || p.Start == 0 {
		return fmt.Errorf("the program file or start time of process %d could not be read", p.PID)
	}
	if own, err := os.Executable(); err == nil && strings.EqualFold(own, path) {
		return fmt.Errorf("process %d is this engine", p.PID)
	}
	base := path[strings.LastIndexAny(path, `/\`)+1:]
	if goos == "windows" {
		base = strings.TrimSuffix(strings.ToLower(base), ".exe")
	}
	if name := strings.ToLower(base); inFolders(path, goos, systemFolders[goos]) && (slices.Contains(systemProcesses, name) || slices.Contains(systemServices, name)) {
		return fmt.Errorf("%s is part of the system and is never stopped", base)
	}
	return nil
}

// stopRun ends exactly this run, or explains why not.
func stopRun(p ProcessRun) error {
	if err := protectedRun(p, runtime.GOOS); err != nil {
		return err
	}
	return endProcess(p)
}
