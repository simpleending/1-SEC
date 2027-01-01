package core

// FreeDiskBytes is the space that this account can still use in a folder.
func FreeDiskBytes(dir string) (uint64, error) { return freeDiskBytes(dir) }
