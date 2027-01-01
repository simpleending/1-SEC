package core

import (
	"io/fs"
	"os"
)

// keepOwner has nothing to do: access follows from the restricted list.
func keepOwner(string, fs.FileInfo) error { return nil }

// ownedLike too: a new file gets the access list of its folder.
func ownedLike(*os.File, fs.FileInfo) error { return nil }
