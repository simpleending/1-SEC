package core

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

func cloudInstanceID(cfg CloudConfig) string {
	if strings.TrimSpace(cfg.InstanceID) != "" {
		return cfg.InstanceID
	}
	hostname, _ := os.Hostname()
	return fmt.Sprintf("i-%s-%s", hostname, runtime.GOARCH)
}
