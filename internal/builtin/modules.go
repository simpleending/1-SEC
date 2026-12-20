// Package builtin defines the modules included in the 1-SEC executable.
package builtin

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/1sec-project/1sec/internal/modules/apifortress"
	"github.com/1sec-project/1sec/internal/modules/auth"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/1sec-project/1sec/internal/modules/datapoisoning"
	"github.com/1sec-project/1sec/internal/modules/deepfake"
	"github.com/1sec-project/1sec/internal/modules/identity"
	"github.com/1sec-project/1sec/internal/modules/injection"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
	"github.com/1sec-project/1sec/internal/modules/network"
	"github.com/1sec-project/1sec/internal/modules/quantumcrypto"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
	runtimemod "github.com/1sec-project/1sec/internal/modules/runtime"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
)

// New returns a fresh set of modules in startup order.
func New() []core.Module {
	return []core.Module{
		network.New(),
		apifortress.New(),
		iot.New(),
		injection.New(),
		supplychain.New(),
		ransomware.New(),
		auth.New(),
		deepfake.New(),
		identity.New(),
		llmfirewall.New(),
		aicontainment.New(),
		datapoisoning.New(),
		quantumcrypto.New(),
		runtimemod.New(),
		cloudposture.New(),
		aiengine.New(),
	}
}
