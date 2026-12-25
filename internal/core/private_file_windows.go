package core

import "io/fs"

// keepOwner has nothing to do: access follows from the restricted list.
func keepOwner(string, fs.FileInfo) error { return nil }
