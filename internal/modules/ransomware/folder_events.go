package ransomware

// Reads what the Linux kernel reports about folders. It has no build tag, so
// that it can be tested on any system.

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/maphash"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// noticeHandler takes what the system reports about the watched folders.
type noticeHandler struct {
	change func(docChange)
	gap    func()                                                // some changes were not reported
	state  func(folder string, live, names bool, problem string) // once for each folder
	run    func(func())                                          // starts the reader
}

// writerSearch finds the program that writes into a folder, on systems that do
// not say it with each change.
type writerSearch interface {
	glance()
	find(ctx context.Context, folder string, since time.Time, lost func(path string) bool) (core.ProcessRun, bool)
}

type folderPlace struct {
	folder string // handle of the folder
	name   string
}

type folderEvent struct {
	mask          uint64
	pid           int32
	where, before folderPlace // before is the old place of a renamed file
}

// handleKey names a folder. Two disks can use the same handle, so the number of
// the file system belongs to it.
func handleKey(disk []byte, kind int32, handle []byte) string {
	return string(disk) + strconv.Itoa(int(kind)) + ":" + string(handle)
}

const (
	folderRecord   = 24 // struct fanotify_event_metadata
	folderInfoHead = 4  // type, padding, length
	placeName      = 2  // FAN_EVENT_INFO_TYPE_DFID_NAME
	placeOld       = 10
	placeNew       = 12
)

// parseFolderEvents reads one batch. whole is false when something in it did
// not fit the format.
func parseFolderEvents(b []byte) (events []folderEvent, whole bool) {
	order := binary.NativeEndian
	for len(b) >= folderRecord {
		size, head := int(order.Uint32(b)), int(order.Uint16(b[6:]))
		if size < folderRecord || size > len(b) || head < folderRecord || head > size || b[4] != 3 {
			return events, false
		}
		e := folderEvent{mask: order.Uint64(b[8:]), pid: int32(order.Uint32(b[20:]))} // #nosec G115 -- the kernel writes a signed number here
		info := b[head:size]
		b = b[size:]
		for len(info) >= folderInfoHead {
			kind, n := info[0], int(order.Uint16(info[2:]))
			if n < folderInfoHead || n > len(info) {
				return events, false
			}
			if kind == placeName || kind == placeOld || kind == placeNew {
				place, ok := parsePlace(info[folderInfoHead:n])
				if !ok {
					return events, false
				}
				if kind == placeOld {
					e.before = place
				} else {
					e.where = place
				}
			}
			info = info[n:]
		}
		events = append(events, e)
	}
	return events, len(b) == 0
}

// parsePlace reads the file system number, the handle of the folder and the
// name inside it, which ends with a zero byte.
func parsePlace(b []byte) (folderPlace, bool) {
	const head = 8 + 4 + 4
	if len(b) < head {
		return folderPlace{}, false
	}
	size := int(binary.NativeEndian.Uint32(b[8:]))
	kind := int32(binary.NativeEndian.Uint32(b[12:])) // #nosec G115 -- the kernel writes a signed number here
	if size < 0 || size > 128 || head+size > len(b) {
		return folderPlace{}, false
	}
	name, _, _ := bytes.Cut(b[head+size:], []byte{0})
	return folderPlace{folder: handleKey(b[:8], kind, b[head:head+size]), name: string(name)}, true
}

var stampSeed = maphash.MakeSeed()

// mix makes one number from several. It only serves to notice a change.
func mix(parts ...uint64) uint64 {
	var h maphash.Hash
	h.SetSeed(stampSeed)
	for _, p := range parts {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], p)
		_, _ = h.Write(b[:])
	}
	return h.Sum64()
}
