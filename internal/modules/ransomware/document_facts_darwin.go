package ransomware

import (
	"io/fs"
	"syscall"
	"time"
)

const onlyInTheCloud = 0x40000000 // SF_DATALESS: iCloud holds the content

// factsOf uses the time of the last change that programs cannot set back.
func factsOf(info fs.FileInfo) fileFacts {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFacts{stamp: mix(uint64(info.Size()), uint64(info.ModTime().UnixNano())), born: info.ModTime()} // #nosec G115 -- only compared
	}
	changed := time.Unix(st.Ctimespec.Unix())
	born := info.ModTime()
	if changed.After(born) {
		born = changed
	}
	return fileFacts{stamp: mix(uint64(info.Size()), uint64(info.ModTime().UnixNano()), uint64(changed.UnixNano()), st.Ino), born: born, offline: st.Flags&onlyInTheCloud != 0} // #nosec G115 -- only compared
}
