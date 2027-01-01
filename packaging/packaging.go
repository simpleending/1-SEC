// Package packaging holds the files that make 1-SEC a service of the system.
// "1sec service install" and the deb and rpm packages write the same ones.
package packaging

import _ "embed"

// SystemdUnit is the unit for a program in /usr/local/bin.
//
//go:embed systemd/1sec.service
var SystemdUnit string

// ServiceConfig are the first settings of the service on Linux.
//
//go:embed service/config.yaml
var ServiceConfig string
