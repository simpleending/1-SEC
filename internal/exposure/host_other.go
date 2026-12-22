//go:build !windows

package exposure

import "time"

func newHostReader(root string) hostReader { return linuxHost{root, time.Now} }
