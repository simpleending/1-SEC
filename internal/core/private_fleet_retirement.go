package core

import "os"

// WithPrivateFleetRetirementRecord opens exactly one existing preprovisioned
// leaf under an independently authorized protected local journal root. It
// neither creates nor repairs a root/file or changes permissions. Holds the
// existing Core journal OS lock until the handle closes. This is a cooperating
// local storage lock, not identity, consent, retention or disk authentication.
// The short trusted callback must not retain the handle or attempt a nested
// lock. Do not use remote volumes or permit replacement/rollback at the root.
func WithPrivateFleetRetirementRecord(root *os.Root, requestID string, use func(*os.File) bool) bool {
	return withPrivateFleetRecord(root, requestID, ".fleet-retirement", use)
}

// WithPrivateFleetSenderRecord opens a distinct sender reservation slot, never a
// retirement record. Its opener does not confer a writer, grant, or recovery authority.
func WithPrivateFleetSenderRecord(root *os.Root, ownerDigest string, use func(*os.File) bool) bool {
	return withPrivateFleetRecord(root, ownerDigest, ".fleet-sender", use)
}

func withPrivateFleetRecord(root *os.Root, requestID, suffix string, use func(*os.File) bool) bool {
	if root == nil || use == nil || len(requestID) != 64 {
		return false
	}
	nonzero := false
	for _, c := range requestID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	if !nonzero {
		return false
	}
	dir, err := root.Open(".")
	if err != nil {
		return false
	}
	defer dir.Close()
	dirInfo, err := dir.Stat()
	if err != nil || !dirInfo.IsDir() || !privateFleetRetireOwner(dir, dirInfo, true) {
		return false
	}
	name := requestID + suffix
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 4096 {
		return false
	}
	file, err := openPrivateFleetRetireLeaf(root, name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || !privateFleetRetireOwner(file, info, false) {
		return false
	}
	if lockSensorRegistry(file) != nil {
		return false
	}
	stillExact := func() bool {
		linked, err := root.Lstat(name)
		currentDir, dirErr := dir.Stat()
		return err == nil && linked.Mode().IsRegular() && os.SameFile(info, linked) &&
			dirErr == nil && os.SameFile(dirInfo, currentDir) && privateFleetRetireOwner(dir, currentDir, true) &&
			privateFleetRetireOwner(file, linked, false)
	}
	return stillExact() && use(file) && stillExact()
}
