package aiengine

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestOpenRouterWindowsOwnerAndDACLRejectUnsafeDescriptors(t *testing.T) {
	const expectedOwner = "S-1-5-21-101-202-303-404"
	const otherOwner = "S-1-5-21-101-202-303-505"
	for _, flags := range []string{"", "OICI"} {
		private := "D:P(A;" + flags + ";FA;;;" + expectedOwner + ")(A;" + flags + ";FA;;;SY)"
		for _, tc := range []struct {
			name, sddl string
			want       bool
		}{
			{"exact protected owner plus SYSTEM", "O:" + expectedOwner + private, true},
			{"wrong owner with otherwise private DACL", "O:" + otherOwner + private, false},
			{"public read", "O:" + expectedOwner + private + "(A;" + flags + ";FR;;;WD)", false},
			{"authenticated users read", "O:" + expectedOwner + private + "(A;" + flags + ";FR;;;AU)", false},
			{"unprotected DAC policy", "O:" + expectedOwner + "D:" + private[3:], false},
		} {
			t.Run(flags+tc.name, func(t *testing.T) {
				sd, err := windows.SecurityDescriptorFromString(tc.sddl)
				if err != nil {
					t.Fatal("synthetic SDDL fixture is invalid")
				}
				if got := exactOpenRouterWindowsDescriptor(sd, expectedOwner, flags); got != tc.want {
					t.Fatal("synthetic owner or DACL did not meet the strict policy")
				}
			})
		}
	}
	if exactOpenRouterWindowsDescriptor(nil, expectedOwner, "") {
		t.Fatal("an unavailable descriptor became an authorized file")
	}
}

func TestPrivateProviderRoutesWindowsRejectsPublicGrantDACL(t *testing.T) {
	f := newLocalApprovalFixture(t)
	id := f.grant.Approval.ID
	stageLocalApproval(t, f.rootDir, id, f.frame(t, f.grant))
	if payload, signature := readOpenRouterLocalApproval(f.p.root, id); len(payload) == 0 || len(signature) == 0 {
		t.Fatal("fixture was not private and readable before the broad DACL mutation")
	}
	ticket, budget := f.state(t)
	review := providerRouteRouterReviewFixture(t, f)
	_, local, _ := inspectLocalAdvisory(map[string]any{})
	host := newPrivateProviderRoutes(true, local, f.grant.Scope, f.p, &review)
	if host == nil {
		t.Fatal("synthetic installed host did not load")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal("fixture cannot identify its own Windows user")
	}
	d, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)(A;;FR;;;WD)")
	if err != nil {
		t.Fatal("synthetic ACL could not be constructed")
	}
	acl, _, err := d.DACL()
	if err != nil {
		t.Fatal("synthetic ACL was not readable")
	}
	// Never modify an existing installation. This is exclusively a t.TempDir
	// file already created by the fixture with fictional signed contents.
	path := filepath.Join(f.rootDir, id+".grant")
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal("fixture could not apply the disposable broad DACL")
	}
	out := host.runOpenRouter(context.Background(), "openrouter", openRouterDeepAnalysisPurpose, f.token, id)
	oldTicket, oldBudget := f.state(t)
	if out.AttemptStarted || out.Reason != "local_approval_unavailable" || f.lookups != 0 || f.sends != 0 ||
		!bytes.Equal(oldTicket, ticket) || !bytes.Equal(oldBudget, budget) {
		t.Fatal("public grant ACL crossed the private boundary or changed spend state")
	}
}
