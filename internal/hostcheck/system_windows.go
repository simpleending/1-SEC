package hostcheck

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// System reads this computer. The registry is opened for reading only.
func System() *Env {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		dir = `C:\Windows\System32`
	}
	return &Env{
		OS:     runtime.GOOS,
		Admin:  windows.GetCurrentProcessToken().IsElevated(),
		System: dir,
		Read:   readBounded,
		Stat: func(path string) (Meta, error) {
			info, err := os.Stat(path)
			if err != nil {
				return Meta{}, err
			}
			return Meta{Mode: info.Mode()}, nil
		},
		Glob: glob,
		Run: func(ctx context.Context, path string, args ...string) (string, int, error) {
			return runProgram(ctx, nil, path, args...)
		},
		Number: func(key, value string) (uint64, error) {
			k, err := openKey(key)
			if err != nil {
				return 0, err
			}
			defer k.Close()
			n, _, err := k.GetIntegerValue(value)
			return n, err
		},
		Text: func(key, value string) (string, error) {
			k, err := openKey(key)
			if err != nil {
				return "", err
			}
			defer k.Close()
			s, _, err := k.GetStringValue(value)
			return s, err
		},
		HasKey: func(key string) (bool, error) {
			k, err := openKey(key)
			if errors.Is(err, registry.ErrNotExist) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			return true, k.Close()
		},
		Accounts: localAccounts,
		Policy:   passwordPolicy,

		AccountDetails: accountDetails,
	}
}

func openKey(path string) (registry.Key, error) {
	return registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
}

// userInfo20 is USER_INFO_20 of netapi32.
type userInfo20 struct {
	Name, FullName, Comment *uint16
	Flags, UserID           uint32
}

// userInfo3 is USER_INFO_3.
type userInfo3 struct {
	Name, Password                                           *uint16
	PasswordAge, Priv                                        uint32
	HomeDir, Comment                                         *uint16
	Flags                                                    uint32
	ScriptPath                                               *uint16
	AuthFlags                                                uint32
	FullName, UserComment, Params, Workstations              *uint16
	LastLogon, LastLogoff, Expires, MaxStorage, UnitsPerWeek uint32
	LogonHours                                               *byte
	BadPasswords, Logons                                     uint32
	LogonServer                                              *uint16
	CountryCode, CodePage, UserID, PrimaryGroupID            uint32
	Profile, HomeDirDrive                                    *uint16
	PasswordExpired                                          uint32
}

const accountDisabled = 0x2 // UF_ACCOUNTDISABLE

func localAccounts() ([]Account, error) {
	return enumUsers(20, func(u userInfo20) Account {
		return Account{Name: windows.UTF16PtrToString(u.Name), RID: u.UserID, Disabled: u.Flags&accountDisabled != 0}
	})
}

func accountDetails() ([]AccountDetail, error) {
	const (
		administrator   = 2       // USER_PRIV_ADMIN
		passwordForever = 0x10000 // UF_DONT_EXPIRE_PASSWD
	)
	return enumUsers(3, func(u userInfo3) AccountDetail {
		d := AccountDetail{
			Account: Account{Name: windows.UTF16PtrToString(u.Name), RID: u.UserID, Disabled: u.Flags&accountDisabled != 0},
			Admin:   u.Priv == administrator, NeverExpires: u.Flags&passwordForever != 0,
			PasswordAge: time.Duration(u.PasswordAge) * time.Second, Logons: u.Logons,
		}
		if u.LastLogon != 0 {
			d.LastLogon = time.Unix(int64(u.LastLogon), 0)
		}
		return d
	})
}

func enumUsers[T, A any](level uint32, convert func(T) A) ([]A, error) {
	const (
		normalAccounts = 2 // FILTER_NORMAL_ACCOUNT
		mostAccounts   = 10000
	)
	var accounts []A
	var resume uint32
	for {
		var buf *byte
		var read, total uint32
		err := windows.NetUserEnum(nil, level, normalAccounts, &buf, 64<<10, &read, &total, &resume)
		more := errors.Is(err, syscall.ERROR_MORE_DATA)
		if err != nil && !more {
			return nil, err
		}
		if buf != nil {
			for _, u := range unsafe.Slice((*T)(unsafe.Pointer(buf)), read) {
				accounts = append(accounts, convert(u))
			}
			_ = windows.NetApiBufferFree(buf)
		}
		if !more || read == 0 {
			return accounts, nil
		}
		if len(accounts) > mostAccounts {
			return nil, errors.New("too many local accounts")
		}
	}
}

var netUserModalsGet = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserModalsGet")

// modals reads one level of the account policy.
func modals[T any](level uintptr) (T, error) {
	var value T
	var buf *byte
	if err := netUserModalsGet.Find(); err != nil {
		return value, err
	}
	status, _, _ := netUserModalsGet.Call(0, level, uintptr(unsafe.Pointer(&buf)))
	if status != 0 {
		return value, syscall.Errno(status)
	}
	value = *(*T)(unsafe.Pointer(buf))
	return value, windows.NetApiBufferFree(buf)
}

func passwordPolicy() (Policy, error) {
	// USER_MODALS_INFO_0 and USER_MODALS_INFO_3.
	basic, err := modals[struct{ MinLength, MaxAge, MinAge, ForceLogoff, History uint32 }](0)
	if err != nil {
		return Policy{}, err
	}
	lockout, err := modals[struct{ Duration, Window, Threshold uint32 }](3)
	return Policy{MinPasswordLength: basic.MinLength, LockoutThreshold: lockout.Threshold}, err
}
