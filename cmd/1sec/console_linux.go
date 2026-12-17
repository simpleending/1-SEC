package main

import "golang.org/x/sys/unix"

const consoleReadMode, consoleWriteMode = unix.TCGETS, unix.TCSETS
