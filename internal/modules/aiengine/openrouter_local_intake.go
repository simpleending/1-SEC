package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	openRouterLocalGrantHeader = "1SEC-OPENROUTER-GRANT-V1\n"
	openRouterLocalGrantPrefix = len(openRouterLocalGrantHeader) + ed25519.SignatureSize
	openRouterLocalGrantLimit  = openRouterLocalGrantPrefix + openRouterPilotGrantMax
)

// runLocalApproval authenticates the named operator and reads only the
// independently bound grant. The only non-test caller is the private host.
func (p *OpenRouterOperatorPilot) runLocalApproval(ctx context.Context, operatorToken, approvalID string, review *openRouterRouteReview) OpenRouterPilotReceipt {
	unavailable := OpenRouterPilotReceipt{Disposition: "not_sent", Reason: "local_approval_unavailable"}
	if p == nil || p.lifetime == nil || p.lifetime.Err() != nil || p.root == nil || p.operators == nil ||
		ctx == nil || ctx.Err() != nil || !openRouterTicketID.MatchString(approvalID) ||
		(review != nil && (!review.ready() || review.scope != p.scope || review.grantID != approvalID)) {
		return unavailable
	}
	caller, ok := p.operators.Authenticate(operatorToken)
	if !ok || !p.operators.Authorize(caller, core.PermissionOperators) {
		return OpenRouterPilotReceipt{Disposition: "not_sent", Reason: "operator_authority_unavailable"}
	}
	grant, signature := readOpenRouterLocalApproval(p.root, approvalID)
	if len(grant) == 0 {
		return unavailable
	}
	return p.runSignedSynthetic(ctx, caller, grant, signature, approvalID, review)
}

// The already opened root must belong to this installation on a protected
// stable local filesystem. The leaf is opened read-only; signature and payload
// are one bounded snapshot. This intake cannot provision, repair or rearm it.
func readOpenRouterLocalApproval(root *os.Root, id string) (payload, signature []byte) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, nil
	}
	info, err := dir.Stat()
	private := err == nil && privateOpenRouterRoot(dir, info)
	dir.Close()
	if !private {
		return nil, nil
	}
	name := id + ".grant"
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= int64(openRouterLocalGrantPrefix) ||
		before.Size() > int64(openRouterLocalGrantLimit) {
		return nil, nil
	}
	file, err := openOpenRouterLocalGrant(root, name)
	if err != nil {
		return nil, nil
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != before.Size() || !os.SameFile(before, info) ||
		!privateOpenRouterTicket(file, info) {
		return nil, nil
	}
	data, err := core.ReadBoundedResponse(file, int64(openRouterLocalGrantLimit))
	after, statErr := root.Lstat(name)
	if err != nil || statErr != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) ||
		after.Size() != before.Size() || int64(len(data)) != before.Size() ||
		!bytes.HasPrefix(data, []byte(openRouterLocalGrantHeader)) {
		return nil, nil
	}
	return data[openRouterLocalGrantPrefix:], data[len(openRouterLocalGrantHeader):openRouterLocalGrantPrefix]
}
