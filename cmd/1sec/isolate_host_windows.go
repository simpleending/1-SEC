package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func newIsolator() (*isolator, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return nil, err
	}
	folder := filepath.Join(data, "1-SEC")
	return &isolator{system: windowsIsolation{run: feedSystemTool, system: system, folder: folder, firewall: windowsFirewallProblem},
		folder: folder, closed: closedFolder, now: time.Now}, nil
}

// windowsFirewallProblem reads whether the firewall is on and takes rules from
// this computer. The names of the values are the same in every language.
func windowsFirewallProblem() error {
	number := func(path, name string) (uint64, bool) {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			return 0, false
		}
		defer key.Close()
		n, _, err := key.GetIntegerValue(name)
		return n, err == nil
	}
	const local = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
	const policy = `SOFTWARE\Policies\Microsoft\WindowsFirewall\`
	var problem error
	for _, profile := range []struct{ key, name string }{{"DomainProfile", "domain"}, {"StandardProfile", "private"}, {"PublicProfile", "public"}} {
		on, known := number(policy+profile.key, "EnableFirewall")
		if !known {
			on, known = number(local+profile.key, "EnableFirewall")
		}
		merge, set := number(policy+profile.key, "AllowLocalPolicyMerge")
		switch {
		case !known:
			problem = errors.Join(problem, fmt.Errorf("it is not known whether Windows Firewall is on for %s networks", profile.name))
		case on == 0:
			problem = errors.Join(problem, fmt.Errorf("Windows Firewall is off for %s networks, so its rules would do nothing", profile.name))
		case set && merge == 0:
			problem = errors.Join(problem, fmt.Errorf("a policy of your organization makes Windows Firewall ignore rules of this computer on %s networks", profile.name))
		}
	}
	return problem
}
