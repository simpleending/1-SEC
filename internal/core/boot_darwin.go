package core

import "syscall"

// bootID changes each time the computer starts.
func bootID() string {
	id, _ := syscall.Sysctl("kern.bootsessionuuid")
	return id
}
