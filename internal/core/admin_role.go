package core

import (
	"fmt"
	"strings"
)

// AdminPower says how much a role can do to other accounts.
type AdminPower int

const (
	NoAdmin      AdminPower = iota // or a role we do not know
	PartialAdmin                   // one area, such as all applications or all users
	FullAdmin                      // everything, or a direct way to it
)

var adminRoles = adminRoleNames(map[AdminPower]string{
	FullAdmin: `admin, administrator, administrators, root, superadmin, superuser, sysadmin, owner,
		system administrator, super admin, super administrator, global admin, global administrator,
		company administrator, org admin, org administrator, organization admin, organization administrator,
		organisation administrator, organization owner, org owner, tenant admin, tenant administrator,
		domain admin, domain admins, enterprise admins, schema admins, account operators,
		privileged role administrator, privileged authentication administrator, hybrid identity administrator,
		rolemanagement readwrite directory, approleassignment readwrite all, cluster admin, realm admin, administratoraccess, wheel, sudo`,
	PartialAdmin: `application admin, application administrator, cloud application administrator, app administrator,
		user admin, user administrator, group admin, group administrator, groups administrator,
		help desk admin, help desk administrator, helpdesk administrator, password administrator,
		authentication administrator, authentication policy administrator, conditional access administrator,
		security administrator, domain name administrator, api access management administrator,
		mobile administrator, exchange administrator, sharepoint administrator, intune administrator,
		cloud device administrator, backup operators, server operators, print operators,
		group policy creator owners, hyper v administrators, dnsadmins,
		manage realm, manage users, manage clients, manage authorization, manage identity providers,
		application readwrite all, impersonation, create realm`,
})

func adminRoleNames(lists map[AdminPower]string) map[string]AdminPower {
	roles := map[string]AdminPower{}
	for power, names := range lists {
		for name := range strings.SplitSeq(names, ",") {
			roles[strings.TrimSpace(name)] = power
		}
	}
	return roles
}

// windowsAdminGroups are the last parts of group SIDs. The names of these groups
// depend on the language of Windows, their numbers do not.
var windowsAdminGroups = map[string]AdminPower{
	"512": FullAdmin, "518": FullAdmin, "519": FullAdmin, "544": FullAdmin, "548": FullAdmin,
	"520": PartialAdmin, "549": PartialAdmin, "550": PartialAdmin, "551": PartialAdmin, "578": PartialAdmin,
}

// linuxAdminGroups lead to root. Developers are often put into the last ones.
var linuxAdminGroups = map[string]AdminPower{
	"root": FullAdmin, "sudo": FullAdmin, "wheel": FullAdmin, "admin": FullAdmin,
	"docker": PartialAdmin, "lxd": PartialAdmin, "incus-admin": PartialAdmin, "libvirt": PartialAdmin,
	"disk": PartialAdmin, "shadow": PartialAdmin,
}

// LinuxAdminGroup judges a group of /etc/group.
func LinuxAdminGroup(name string) AdminPower { return linuxAdminGroups[name] }

const maxRoleList = 4096

// AdminRole reads one role or a list of roles, however the product writes them:
// "Global Administrator", "domain-admins", "roles/owner", "Organization
// administrator, Help desk administrator (all)". The strongest one counts. A
// name that only contains "admin", such as "Read-only administrator", does not.
func AdminRole(roles string) AdminPower {
	if len(roles) > maxRoleList {
		roles = roles[:maxRoleList]
	}
	power := NoAdmin
	for role := range strings.FieldsFuncSeq(roles, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if name, scope, ok := strings.Cut(role, "("); ok && strings.HasSuffix(strings.TrimSpace(scope), ")") {
			role = name // Okta adds which applications or groups it covers
		}
		role = role[strings.LastIndexByte(role, '\\')+1:] // CORP\Domain Admins
		role = strings.Join(strings.FieldsFunc(strings.ToLower(role), func(r rune) bool {
			return r == ' ' || r == '_' || r == '-' || r == '/' || r == '.' || r == ':'
		}), " ")
		power = max(power, adminRoles[strings.TrimPrefix(role, "roles ")])
	}
	return power
}

// EventAdminRole judges the new role of a role_change event. Collectors name
// what kind of group it is: group_sid for Windows, role_kind for Linux.
func EventAdminRole(event *SecurityEvent) AdminPower {
	if sid := DetailText(event, "group_sid"); strings.HasPrefix(sid, "S-1-5-") {
		return windowsAdminGroups[sid[strings.LastIndexByte(sid, '-')+1:]]
	}
	role := DetailList(event, "new_role", ",")
	if DetailText(event, "role_kind") == "linux_group" {
		return linuxAdminGroups[role]
	}
	return AdminRole(role)
}

const maxAdminAccounts = 1000

// AdminAccounts reads identity_monitor.settings.admin_accounts: accounts that
// are administrators although no event said so.
func AdminAccounts(cfg *Config) (map[string]bool, error) {
	raw, set := cfg.GetModuleSettings("identity_monitor")["admin_accounts"]
	if !set {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > maxAdminAccounts {
		return nil, fmt.Errorf("identity_monitor admin_accounts must be a list of at most %d names or IDs", maxAdminAccounts)
	}
	accounts := map[string]bool{}
	for i, item := range list {
		name, ok := item.(string)
		if name = strings.ToLower(strings.TrimSpace(name)); !ok || name == "" || len(name) > 256 {
			return nil, fmt.Errorf("identity_monitor admin_accounts entry %d must be a name or ID in quotes", i+1)
		}
		accounts[name] = true
	}
	return accounts, nil
}
