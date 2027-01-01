package runtime

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const wmiPause = 2 * time.Minute // between two questions to WMI

var (
	windowsPlaces *windowsStarts
	windowsOnce   sync.Once
)

func winStarts() *windowsStarts {
	windowsOnce.Do(func() {
		system, _ := windows.GetSystemWindowsDirectory()
		shared := os.Getenv("ProgramData")
		if shared == "" {
			shared = system[:2] + `\ProgramData`
		}
		var asked time.Time
		var subscriptions []startEntry
		var wmiErr error
		windowsPlaces = &windowsStarts{
			reg: registryView{values: registryValues, keys: registryKeys}, people: accountFolders, hives: loadedHives, account: accountName,
			expand: expandSystem, owner: func(path string) string { return fileOwner(path, nil) }, system: system, shared: shared,
			files: &startFiles{owner: fileOwner, change: lastChange},
			wmi: func() ([]startEntry, error) {
				if asked.IsZero() || time.Since(asked) > wmiPause {
					subscriptions, wmiErr = wmiConsumers()
					asked = time.Now()
				}
				return subscriptions, wmiErr
			},
		}
	})
	return windowsPlaces
}

func listStartEntries() (startList, error) { return winStarts().list() }

func findProgram(program string) string { return winStarts().fullProgram(program) }

func packagesBusy() bool { return false }

func openRegistry(key string) (registry.Key, error) {
	root := registry.LOCAL_MACHINE
	hive, path, _ := strings.Cut(key, `\`)
	if hive == "HKU" {
		root = registry.USERS
	}
	k, err := registry.OpenKey(root, path, registry.READ|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		err = fs.ErrNotExist
	}
	return k, err
}

func registryKeys(key string) ([]string, error) {
	k, err := openRegistry(key)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

func registryValues(key string) (map[string]string, error) {
	k, err := openRegistry(key)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(names))
	for _, name := range names {
		if text, _, err := k.GetStringValue(name); err == nil {
			values[name] = text
		} else if list, _, err := k.GetStringsValue(name); err == nil {
			values[name] = strings.Join(list, " ")
		} else if number, _, err := k.GetIntegerValue(name); err == nil {
			values[name] = strconv.FormatUint(number, 10)
		}
	}
	return values, nil
}

var personSID = regexp.MustCompile(`^S-1-(5-21|12-1)-[\d-]+$`)

func loadedHives() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, n := range names {
		if personSID.MatchString(n) || n == "S-1-5-18" || n == "S-1-5-19" || n == "S-1-5-20" {
			out = append(out, n)
		}
	}
	return out
}

func accountFolders() map[string]string {
	const list = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	sids, _ := registryKeys(list)
	out := map[string]string{}
	for _, sid := range sids {
		if !personSID.MatchString(sid) {
			continue
		}
		if values, err := registryValues(list + `\` + sid); err == nil && values["ProfileImagePath"] != "" {
			out[sid] = expandSystem(values["ProfileImagePath"])
		}
	}
	return out
}

var accountNames sync.Map

func accountName(sid string) string {
	if name, ok := accountNames.Load(sid); ok {
		return name.(string)
	}
	name := sid
	if id, err := windows.StringToSid(sid); err == nil {
		if account, domain, _, err := id.LookupAccount(""); err == nil {
			name = account
			if domain != "" {
				name = domain + `\` + account
			}
		}
	}
	accountNames.Store(sid, name)
	return name
}

var systemVariable = regexp.MustCompile(`(?i)%(systemroot|windir|systemdrive|programfiles|programfiles\(x86\)|programdata|commonprogramfiles|commonprogramfiles\(x86\)|allusersprofile)%`)

// expandSystem leaves the variables of a person alone: the engine has other ones.
func expandSystem(text string) string {
	return systemVariable.ReplaceAllStringFunc(text, func(v string) string {
		if value := os.Getenv(strings.Trim(v, "%")); value != "" {
			return value
		}
		return v
	})
}

func fileOwner(path string, _ fs.FileInfo) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return ""
	}
	return accountName(owner.String())
}

func fileGroup(fs.FileInfo) string { return "" }

// lastChange is the time of any change to a file, which the usual tools for
// setting times do not touch, and the number of the file.
func lastChange(path string, _ fs.FileInfo) (int64, uint64) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, 0
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var times struct {
		created, read, written, changed int64
		attributes, _                   uint32
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&times)), uint32(unsafe.Sizeof(times))) != nil || // #nosec G103 -- the layout of FILE_BASIC_INFO
		windows.GetFileInformationByHandle(h, &info) != nil {
		return 0, 0
	}
	const since1601 = 116444736000000000
	return (times.changed - since1601) * 100, uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
}
