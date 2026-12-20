package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

const directProviderSettingsArg = "--direct-provider-settings"

func runDirectProviderSettings(args []string, out io.Writer, check func(context.Context, aiengine.DirectAdvisoryPurpose, string) aiengine.DirectAdvisoryModelCheck) (bool, error) {
	found := false
	for _, v := range args {
		if v == directProviderSettingsArg {
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	if len(args) != 3 || args[0] != directProviderSettingsArg {
		return true, errors.New("use --direct-provider-settings <provider> <purpose> inside the dedicated settings service")
	}
	provider, purpose := args[1], aiengine.DirectAdvisoryPurpose(args[2])
	if purpose != aiengine.DirectAdvisoryTriage && purpose != aiengine.DirectAdvisoryDeep {
		return true, errors.New("choose triage or deep_analysis")
	}
	switch provider {
	case "deepseek", "gemini", "anthropic", "openai":
	default:
		return true, errors.New("unknown direct provider")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result := check(ctx, purpose, provider)
	if !result.Status.ModelListed || result.Status.State != "model_listed" || result.Status.ReplyVerified || result.Provider != provider || result.Purpose != purpose {
		switch result.Status.Reason {
		case "credential_rejected":
			return true, errors.New("the provider rejected this scoped credential")
		case "credential_unavailable", "settings_scope_unavailable":
			return true, errors.New("this check needs the dedicated Linux settings service and the managed key for the selected provider and purpose")
		case "model_not_listed":
			return true, errors.New("the scoped account did not list the supported model")
		case "provider_rate_limited", "provider_limit_reported":
			return true, errors.New("provider limit reported (429). Check request rate, quota and account limits")
		case "provider_access_denied":
			return true, errors.New("provider access denied (403). Check permissions and policy")
		case "provider_payment_required":
			return true, errors.New("provider payment required (402). Check billing before retrying")
		case "provider_temporarily_unavailable":
			return true, errors.New("provider temporarily unavailable. Try the metadata check later")
		case "provider_reply_rejected":
			return true, errors.New("could not verify the provider metadata reply")
		default:
			return true, errors.New("provider metadata check unavailable")
		}
	}
	kind := "model ID"
	if result.Status.RollingAlias {
		kind = "rolling alias (revision not verified)"
	}
	_, err := fmt.Fprintf(out, "Listed for %s / %s: %s (%s)\nMetadata only. No inference, configuration change, or response action ran.\n", provider, purpose, result.Model, kind)
	return true, err
}
