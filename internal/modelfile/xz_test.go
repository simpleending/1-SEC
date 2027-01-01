package modelfile

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// joblib packs with zlib in the levels 0 to 9, gzip, bz2, lzma and xz.
func TestPicklesPackedByPython(t *testing.T) {
	count := 0
	for name, data := range samples(t, "testdata/packed.json") {
		if !strings.HasPrefix(name, "small/") {
			continue
		}
		count++
		for _, file := range []string{"m.joblib", "m.pkl.z", "download"} {
			r := read(t, file, data)
			r.File = name
			if want(t, r, Clean); r.Format != "pickle" {
				t.Error(name, r.Format)
			}
		}
		// A download that stopped is not clean, wherever it stopped.
		end := len(data) - 30
		if strings.HasPrefix(name, "small/xz") {
			end -= 30 // checksums and a list, which say nothing about the pickle
		}
		for n := 2; n < end; n += 7 {
			if r := ReadStart(data[:n], 0, "m.joblib", EventLimits); r.Verdict == Clean || r.Verdict == Harmful {
				t.Errorf("%s: %d of %d bytes: %+v", name, n, len(data), r)
			}
		}
	}
	if count < 20 {
		t.Fatal(count)
	}
	for _, text := range []string{"x^2 + y^2 = z^2\n", "x^", "x^\u00e9 is a letter\n" + strings.Repeat("and more text ", 50)} {
		if r := read(t, "notes.txt", []byte(text)); r.Verdict != Partly || r.Format != "unknown" {
			t.Errorf("%q: %+v", text, r)
		}
	}
}

func unpackAll(format string, data []byte, most int64) ([]byte, error) {
	src := atSource(bytes.NewReader(data), int64(len(data)))
	if format == "xz" {
		return io.ReadAll(newXZ(src.r, most))
	}
	return io.ReadAll(newLZMA(src.r, most))
}

func TestXZAndLZMA(t *testing.T) {
	all := samples(t, "testdata/packed.json")
	for _, name := range []string{"long/lzma 3", "long/xz 3", "long/xz two streams", "long/xz other numbers", "mixed/xz 3"} {
		kind, way, _ := strings.Cut(name, "/")
		format := strings.Fields(way)[0]
		got, err := unpackAll(format, all[name], 64<<20)
		if sum := sha256.Sum256(got); err != nil || !bytes.Equal(sum[:], all["hash/"+kind]) {
			t.Errorf("%s: %d bytes that are not the packed ones: %v", name, len(got), err)
		}
	}
	// A copy from farther back than the memory for it goes.
	if _, err := unpackAll("xz", all["long/xz 3"], 2000); !errors.Is(err, errNotRead) {
		t.Error("a window that is too small:", err)
	}
	if _, err := unpackAll("xz", all["filter/xz delta"], 64<<20); !errors.Is(err, errNotRead) {
		t.Error("a filter:", err)
	}
	want(t, read(t, "m.pkl.xz", all["filter/xz delta"]), Partly, "not read")
	// Damage must end in an error or in other bytes, never in a crash.
	random := rand.New(rand.NewPCG(3, 4))
	for range 300 {
		for _, name := range []string{"small/xz 3", "small/lzma 3", "long/xz other numbers", "long/lzma 3"} {
			data := bytes.Clone(all[name])
			data = data[:min(len(data), 3000)]
			data[6+random.IntN(len(data)-6)] = byte(random.Uint32())
			_, _ = unpackAll(strings.Fields(strings.Split(name, "/")[1])[0], data, 1<<20)
		}
	}
}

// A call in each packing is found.
func TestHarmPackedWithLZMA(t *testing.T) {
	// The bytes stand in stored parts, so no packer is needed.
	block := append([]byte{1}, binary.BigEndian.AppendUint16(nil, uint16(len(pid)-1))...)
	block = append(append(block, pid...), 0)
	for len(block)%4 != 0 {
		block = append(block, 0)
	}
	xz := "\xfd7zXZ\x00\x00\x00\x00\x00\x00\x00" + "\x02\x00\x21\x01\x10\x00\x00\x00\x00\x00\x00\x00" + string(block) + "\x00\x00\x00\x00" + "\x00\x00\x00\x00" + strings.Repeat("\x00", 12)
	want(t, read(t, "m.pkl.xz", []byte(xz)), Harmful, "getpid")
	want(t, read(t, "m.pkl", []byte(xz)), Harmful, "getpid")
	want(t, read(t, "m.zip", zipOf(t, zip.Store, part{"a/m.pkl.xz", []byte(xz)})), Harmful, "getpid")
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(xz))
	_ = w.Close()
	want(t, read(t, "m.pkl.xz.gz", b.Bytes()), Harmful, "getpid")
}

func TestTorchScriptOfOrdinaryLayers(t *testing.T) {
	script := func(class string, name string) []byte {
		data := "\x80\x02c__torch__.torch.nn.modules.container\nSequential\n)\x81}(X\x01\x00\x00\x000" + class + ")\x81}bub."
		return zipOf(t, zip.Store, part{"net/data.pkl", []byte(data)}, part{"net/" + name, []byte("\x80\x02).")},
			part{"net/code/__torch__/torch/nn/modules/container.py", []byte("class Sequential(Module):\n")})
	}
	linear := "c__torch__.torch.nn.modules.linear\nLinear\n"
	want(t, read(t, "m.pt", script(linear, "constants.pkl")), Partly, "TorchScript")
	// The same names in a file that is no TorchScript, and other names in one.
	want(t, read(t, "m.pt", script(linear, "other.pkl")), Look, "__torch__")
	want(t, read(t, "m.pt", script("cshop.models\nNet\n", "constants.pkl")), Look, "shop.models.Net")
	want(t, read(t, "m.pt", script("cposix\ngetpid\n", "constants.pkl")), Harmful, "getpid")
}

// A part that names a table of 6 MB is small, and a file can hold very many.
func TestXZRefusesLargeTables(t *testing.T) {
	head := []byte("\xfd7zXZ\x00\x00\x04\x00\x00\x00\x00")
	block := []byte{2, 0, 0x21, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	part := []byte{0xe0, 0, 0, 0, 5, 8 + 9*4, 0, 0, 0, 0, 0, 0}
	_, err := io.ReadAll(newXZ(bufio.NewReader(bytes.NewReader(slices.Concat(head, block, part, part))), 1<<20))
	if !errors.Is(err, errPacked) {
		t.Fatalf("got %v", err)
	}
}
