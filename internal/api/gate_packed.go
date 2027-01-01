package api

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
)

// besideBody is a field that the search reads and the report leaves out.
const besideBody = "payload"

// unpack reads a body that the client says is packed. whole is false when the
// application may see something else than what we give. beside is the packed body
// where it can hold text of its own: PHP takes no notice of the packing.
func unpack(body []byte, packing string) (plain []byte, beside string, whole bool) {
	packed := bytes.NewReader(body)
	var from io.Reader
	var err error
	switch packing {
	case "gzip", "x-gzip":
		var zip *gzip.Reader
		if zip, err = gzip.NewReader(packed); err != nil {
			return nil, "", false
		}
		zip.Multistream(false)
		if body[3] != 0 { // a file name or a remark
			beside = string(body[4:])
		}
		from = zip
	case "deflate":
		if from, err = zlib.NewReader(packed); err != nil { // many programs leave the frame out
			packed.Reset(body)
			from = flate.NewReader(packed)
		}
	default:
		return nil, "", false
	}
	plain, err = io.ReadAll(io.LimitReader(from, maxDoorBody+1))
	if len(plain) > maxDoorBody {
		return plain[:maxDoorBody], beside, false
	}
	if err != nil || packed.Len() > 0 {
		return nil, beside, false
	}
	return plain, beside, true
}
