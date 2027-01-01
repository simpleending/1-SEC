package modelfile

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The harmless stand-in of these tests: it asks for the number of the process.
const (
	pid       = "cos\ngetpid\n(tR."
	pidNoMark = "\x8c\x02os\x8c\x06getpid\x93)R."
	oldMagic  = "119547037146038801333356"
)

func word(s string) string { return "\x8c" + string([]byte{byte(len(s))}) + s }

func gz(data string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(data))
	_ = w.Close()
	return b.Bytes()
}

// array is a pickle with a joblib array of bytes, and its contents in between.
func array(fields, contents, after string) string {
	return "\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}(" + fields + "ub" + contents + after
}

func byteFields(n int) string {
	return word("shape") + "M" + string(binary.LittleEndian.AppendUint16(nil, uint16(n))) + "\x85" +
		word("dtype") + "cnumpy\ndtype\n" + word("u1") + "\x89\x88\x87R"
}

// Each of these runs os.getpid in Python, and each was read as clean once.
func TestPicklesThatHide(t *testing.T) {
	store := func(name, content string) []byte {
		return zipOf(t, zip.Store, part{name, []byte(content)}, part{"archive/version", []byte("3\n")})
	}
	hidden := "0" + pid
	wrapped := func(contents string) string { return array(byteFields(len(contents)), contents, ".") }
	torchText := "L" + oldMagic + "L\n.I1001\n.}."
	for name, file := range map[string]struct {
		name string
		data []byte
	}{
		"no mark at the start":                   {"m.pkl", []byte(pidNoMark)},
		"no mark, no telling name":               {"download", []byte(pidNoMark)},
		"no mark, packed":                        {"m.pkl.gz", gz(pidNoMark)},
		"no mark, in a PyTorch file":             {"pytorch_model.bin", store("archive/data.pkl", pidNoMark)},
		"no mark, in a packed PyTorch file":      {"pytorch_model.bin", zipOf(t, zip.Deflate, part{"archive/data.pkl", []byte(pidNoMark)})},
		"no mark, in an archive, no name":        {"m.zip", store("weights", pidNoMark)},
		"first an empty list":                    {"m.pkl", []byte("]0" + pid)},
		"first an unused number":                 {"weights", []byte("J\x01\x02\x03\x04" + "0" + pid)},
		"old PyTorch, all in text":               {"pytorch_model.pt", []byte(torchText + pid + "].")},
		"old PyTorch, no telling name":           {"pytorch_model.bin", []byte(torchText + pid + "].")},
		"old PyTorch, number with a longer form": {"m.pt", []byte("\x80\x02\x8a\x0b" + torchMagic + "\x00." + "M\xe9\x03.}." + pid + "].")},
		"old PyTorch, the last one in text":      {"m.pt", []byte("\x80\x02\x8a\x0a" + torchMagic + ".\x80\x02M\xe9\x03.\x80\x02}.\x80\x02}." + pid)},
		"two text pickles":                       {"m.pkl", []byte("N." + pid)},
		"three text pickles, no name":            {"weights", []byte("N.N." + pid)},
		"text after binary":                      {"m.pkl", []byte("\x80\x04N." + pid)},
		"a number in another form":               {"m.pkl", []byte("I0x10\n0" + pid)},
		"joblib array":                           {"m.pkl", []byte(wrapped(hidden))},
		"joblib array, no telling name":          {"m", []byte(wrapped(hidden))},
		"joblib array, packed":                   {"m.pkl.gz", gz(wrapped(hidden))},
		"joblib array, far inside":               {"m.pkl", []byte(wrapped("B\x00\xc0\x00\x00" + strings.Repeat("\xff", 0xc000) + hidden))},
		"joblib array in a PyTorch file":         {"m.pt", store("archive/data.pkl", wrapped(hidden))},
		"joblib array with the stack before it":  {"m.pkl", []byte("\x80\x04cos\ngetpid\n" + array(byteFields(4), "0)R.", "0.")[2:])},
		"joblib array that counts the memory":    {"m.pkl", []byte("\x80\x04N\x940" + array(byteFields(27), "0"+word("os")+"q\x00\x940"+word("getpid")+"\x940h\x01h\x02\x93)R.", ".")[2:])},
		"tar whose first name is a pickle":       {"m.pkl", tarOf(t, []tar.Header{{Name: "cos\ngetpid\n(tR."}}, [][]byte{[]byte("x")})},
		"safetensors that is a pickle too":       {"pytorch_model.bin", twoFormats()},
		"safetensors and pickle, packed":         {"pytorch_model.bin.gz", gz(string(twoFormats()))},
		"numpy, a module in the name":            {"m.pkl", []byte("\x80\x04" + word("numpy") + word("ctypeslib.load_library") + "\x93" + word("x") + word(".") + "\x86R.")},
		"numpy, another module in the name":      {"m.pkl", []byte("\x80\x04" + word("numpy") + word("f2py.compile") + "\x93" + word("x") + "\x85R.")},
		"numpy through a library of functions":   {"m.pkl", []byte("\x80\x04" + word("scipy.stats") + word("_stats_py.np.load") + "\x93" + word("x") + "\x85R.")},
		"torch through a library of functions":   {"m.pkl", []byte("\x80\x04" + word("torch.nn.functional") + word("torch.load") + "\x93" + word("x") + "\x85R.")},
	} {
		r := read(t, file.name, file.data)
		r.File = name
		want(t, r, Harmful)
	}
}

// twoFormats is a safetensors file without a fault. Seen as instructions, its
// first byte steps into a note, the note steps to the weights, and the weights
// are a call.
func twoFormats() []byte {
	const size = 'X' + 25<<8
	payload := "0" + pid
	head := `{"__metadata__":{"k":"` + strings.Repeat("U~"+strings.Repeat("a", 126), 50) + "U@"
	tail := fmt.Sprintf(`"},"w":{"dtype":"U8","shape":[%d],"data_offsets":[0,%d]}}`, len(payload), len(payload))
	head += tail + strings.Repeat(" ", size-len(head)-len(tail))
	return []byte(string(binary.LittleEndian.AppendUint64(nil, size)) + head + payload)
}

// What cannot be followed to the end is never clean.
func TestUnreadPartsAreNotClean(t *testing.T) {
	junk := "\x01\x02\x03 no pickle at all"
	far := "B\x00\x00\x02\x00" + strings.Repeat("\xff", 128<<10) + "0" + pid
	size := word("shape") + "J" + string(binary.LittleEndian.AppendUint32(nil, uint32(len(far)))) + "\x85" + word("dtype") + "cnumpy\ndtype\n" + word("u1") + "\x89\x88\x87R"
	many := ""
	for i := range 40 {
		many += word(fmt.Sprint("field", i)) + "N"
	}
	for name, file := range map[string]struct {
		name string
		data []byte
	}{
		"PyTorch with an unreadable data.pkl": {"m.pt", zipOf(t, zip.Store, part{"a/data.pkl", []byte(junk)}, part{"a/version", []byte("3")})},
		"an unreadable model in an archive":   {"m.zip", zipOf(t, zip.Deflate, part{"ok.pkl", []byte("\x80\x04N.")}, part{"b/net.bin", []byte(junk)})},
		"an unreadable model in a tar":        {"m.tar", tarOf(t, []tar.Header{{Name: "ok.pkl"}, {Name: "net.pt"}}, [][]byte{[]byte("\x80\x04N."), []byte(junk)})},
		"zst inside an archive":               {"m.zip", zipOf(t, zip.Store, part{"ok.pkl", []byte("\x80\x04N.")}, part{"net.pkl.zst", []byte("\x28\xb5\x2f\xfdrest")})},
		"a packed array that goes on":         {"m.pkl.gz", gz(array(size, far, "."))},
		"a description with too many fields":  {"m.pkl", []byte(array(byteFields(4)+many+word("dtype")+"N", "\x00\x00\x00\x00", "."))},
		"an array made with arguments":        {"m.pkl", []byte("\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\n(NNNNtR}(" + byteFields(4) + "ub\x00\x00\x00\x00.")},
		"an array with another alignment":     {"m.pkl", []byte(array(byteFields(4)+word("numpy_array_alignment_bytes")+"N", "\x00\x00\x00\x00", "."))},
	} {
		r := read(t, file.name, file.data)
		if r.Verdict == Clean {
			t.Errorf("%s is clean: %+v", name, r)
		}
	}
}

// The description of an array says where the numbers end. Each of these leads a
// reader that keeps a wrong copy of it over the call behind the numbers.
func TestArraysWithTwoSizes(t *testing.T) {
	const over = "B\x10\x00\x00\x00" // seen as an instruction it steps over what follows
	call := "cos\ngetpid\n(tR."
	for name, data := range map[string]string{
		// The dictionary is changed through a second name for it.
		"the size changes later": "\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}\x94(" + byteFields(200) + "u" +
			"h\x00" + word("shape") + "K\x01\x85s0" + "b\xff" + call + strings.Repeat("\x00", 300),
		// The object is made by a helper of Python.
		"made by a helper": "\x80\x04ccopyreg\n_reconstructor\n(cjoblib.numpy_pickle\nNumpyArrayWrapper\ncbuiltins\nobject\nNtR}(" + byteFields(len(over)) + "ub" + over + call + "....",
	} {
		r := read(t, "m.joblib", []byte(data))
		r.File = name
		want(t, r, Harmful)
	}
	// An element of eleven bytes that calls itself one of one byte.
	flexible := word("shape") + "K\x01\x85" + word("dtype") + "cnumpy\ndtype\n" + word("S1") + "\x89\x88\x87R(K\x03" + word("|") + "NNNK\x0bK\x01K\x00tb"
	if r := read(t, "m.joblib", []byte(array(flexible, "\xff."+strings.Repeat("x", 9), call))); r.Verdict == Clean {
		t.Error("two sizes for one element are clean:", r)
	}
}

// Numbers can have any value, so arrays with random ones must not alarm.
func TestArraysWithAnyNumbers(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 7))
	for i := range 1000 {
		contents := make([]byte, 400)
		for j := range contents {
			contents[j] = byte(random.Uint32())
		}
		if i < 256 {
			contents[0] = byte(i)
		}
		for _, file := range []struct {
			name string
			data []byte
		}{
			{"m.joblib", []byte(array(byteFields(len(contents)), string(contents), "."))},
			{"m.joblib.gz", gz(array(byteFields(len(contents)), string(contents), "."))},
			{"m.bin", append([]byte("\x80\x04N."), contents...)},
		} {
			if r := read(t, file.name, file.data); r.Verdict != Clean {
				t.Fatalf("%s with %x: %+v", file.name, contents[:20], r)
			}
		}
	}
}

func TestNumPyHeaderThatNamesTwoKinds(t *testing.T) {
	npy := func(header, after string) []byte {
		return []byte("\x93NUMPY\x01\x00" + string(binary.LittleEndian.AppendUint16(nil, uint16(len(header)))) + header + after)
	}
	for _, header := range []string{
		"{'descr': '<f8', 'fortran_order': False, 'shape': (1,), 'descr': '|O'}\n",
		`{'descr': '\x4f', 'fortran_order': False, 'shape': (1,)}` + "\n",
		"{'descr': 'O', 'fortran_order': False, 'shape': (1,)}\n",
	} {
		want(t, read(t, "m.npy", npy(header, pid)), Harmful, "getpid")
	}
	want(t, read(t, "m.npy", npy("{'descr': [('Ohm', '<f8'), ('Open', '<f8')], 'fortran_order': False, 'shape': (1,)}\n", "\x01\x02\x03\x04\x05\x06\x07\x08\x01\x02\x03\x04\x05\x06\x07\x08")), Clean)
}

func TestNamesInParts(t *testing.T) {
	for _, n := range [][2]string{
		{"numpy", "ctypeslib.load_library"}, {"numpy", "testing._private.utils.runstring"}, {"numpy", "f2py.compile"}, {"numpy", "distutils.exec_command.exec_command"},
		{"numpy", "lib.npyio.np.load"}, {"torch", "hub.load"}, {"torch", "package.PackageImporter"}, {"torch", "utils.cpp_extension.load"},
		{"torch.nn.functional", "torch.hub.load"}, {"scipy.stats", "_stats_py.np.fromfile"}, {"pandas", "io.pickle.read_pickle"}, {"sklearn.utils", "joblib.load"},
	} {
		if level, _ := judgeImport(n[0], n[1]); level != Danger {
			t.Errorf("%v: %v", n, level)
		}
	}
	for _, n := range [][2]string{
		{"numpy", "lib.npyio.something"}, {"numpy", "ma.core.masked_array"}, {"scipy.stats", "_stats_py.os_helper"}, {"torch.nn", "modules.linear.Linear"},
		{"sklearn.metrics", "np"}, {"numpy", "core"}, {"scipy.special", "np"},
	} {
		if level, _ := judgeImport(n[0], n[1]); level == Danger {
			t.Errorf("%v is called dangerous", n)
		}
	}
	for _, n := range [][2]string{
		{"numpy", "core.multiarray._reconstruct"}, {"numpy", "dtype"}, {"numpy", "ndarray"}, {"numpy", "float32"}, {"numpy", "random._pickle.__randomstate_ctor"},
		{"zoneinfo", "ZoneInfo._unpickle"}, {"scipy.special", "expit"}, {"sklearn.ensemble._forest", "RandomForestClassifier"}, {"transformers.trainer_utils", "IntervalStrategy"},
		{"sklearn.tree._tree", "Tree"}, {"torch.nn.modules.linear", "Linear"}, {"transformers.models.bert.configuration_bert", "BertConfig.Inner"},
	} {
		if level, why := judgeImport(n[0], n[1]); level != Note {
			t.Errorf("%v: %v %s", n, level, why)
		}
	}
}

func heapDuring(work func()) uint64 {
	runtime.GC()
	var before, now runtime.MemStats
	runtime.ReadMemStats(&before)
	stop, done := make(chan bool), make(chan uint64)
	go func() {
		peak := uint64(0)
		for {
			runtime.ReadMemStats(&now)
			peak = max(peak, now.HeapAlloc)
			select {
			case <-stop:
				done <- peak
				return
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}()
	work()
	stop <- true
	peak := <-done
	return (peak - min(peak, before.HeapAlloc)) >> 20
}

// A small file must not take the memory of the engine.
func TestMemoryForEvents(t *testing.T) {
	var small []part
	for i := range 10_000 {
		small = append(small, part{fmt.Sprintf("d/%d.txt", i), []byte("hello hello hello hello")})
	}
	repeat := func(s string, n int) string { return strings.Repeat(s, n) }
	packed := samples(t, "testdata/packed.json")
	big := `{"a":[` + repeat("0,", 15<<20) + `0]}`
	for name, file := range map[string]struct {
		name string
		data []byte
	}{
		"many packed members":  {"data.zip", zipOf(t, zip.Deflate, small...)},
		"a full memory":        {"m.pkl.gz", gz("\x80\x04N" + repeat("\x94", 1_990_000) + ".")},
		"a full stack":         {"m.pkl.gz", gz("\x80\x04" + repeat("N", 1_990_000) + ".")},
		"many kept tuples":     {"m.pkl.gz", gz("\x80\x04" + repeat("("+repeat("N", 32)+"t", 58_000) + ".")},
		"many dictionaries":    {"m.pkl.gz", gz("\x80\x04" + repeat("}", 1_990_000) + ".")},
		"long lines":           {"m.pkl.gz", gz("\x80\x04" + repeat("V"+repeat("a", 60_000)+"\n", 500) + ".")},
		"zeros in xz":          {"m.pkl.xz", packed["zeros/xz"]},
		"zeros in lzma":        {"m.pkl.xz", packed["zeros/lzma"]},
		"a list of contents":   {"m.zip", directoryOnly(600_000)},
		"large Keras settings": {"m.keras", zipOf(t, zip.Deflate, part{"config.json", []byte(big)}, part{"metadata.json", []byte("{}")})},
		"large settings":       {"config.json", []byte(big)},
	} {
		var r Report
		used := heapDuring(func() { r = ReadStart(file.data, int64(len(file.data)), file.name, EventLimits) })
		t.Logf("%s: %d bytes, %d MB, %s", name, len(file.data), used, r.Verdict)
		if used > 160 {
			t.Errorf("%s: a file of %d bytes takes %d MB", name, len(file.data), used)
		}
		if tooMuch := !strings.HasPrefix(name, "many kept") && name != "long lines"; tooMuch && r.Verdict == Clean {
			t.Errorf("%s is clean", name)
		}
	}
}

// directoryOnly is an archive whose list of contents names files that are not there.
func directoryOnly(n int) []byte {
	entry := make([]byte, 47)
	copy(entry, "PK\x01\x02")
	entry[28], entry[46] = 1, 'a'
	b := []byte("PK\x03\x04" + strings.Repeat("\x00", 26))
	start := len(b)
	b = append(b, bytes.Repeat(entry, n)...)
	size := len(b) - start
	b = append(b, "PK\x05\x06\x00\x00\x00\x00"...)
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	b = binary.LittleEndian.AppendUint32(b, uint32(size))
	b = binary.LittleEndian.AppendUint32(b, uint32(start))
	return append(b, 0, 0)
}

func TestFolderWithPackedFiles(t *testing.T) {
	packed := samples(t, "testdata/packed.json")
	for name, file := range map[string]struct {
		name, content, verdict string
	}{
		"xz, damaged":        {"model.pkl.xz", "\xfd7zXZ\x00rest", Look},
		"xz with a filter":   {"model.pkl.xz", string(packed["filter/xz delta"]), Partly},
		"xz with a text":     {"weights.txt.xz", string(packed["long/xz 3"]), Clean},
		"zstandard":          {"model.pkl.zst", "\x28\xb5\x2f\xfdrest", Partly},
		"lz4":                {"weights.lz4", "\x04\x22\x4d\x18rest", Partly},
		"pickle, no name":    {"weights", pidNoMark, Harmful},
		"text, no name":      {"weights", pid, Harmful},
		"locked archive":     {"data.zip", lockedZip(t), Partly},
		"packed, unreadable": {"model.pkl.gz", string(gz("\x01\x02\x03")), Partly},
		"picture":            {"photo.png", "\x89PNG\r\n\x1a\n\x00\x00", Clean},
		"text":               {"README", "Imports os.system\nand more\n", Clean},
		"word list":          {"vocab", "cat\ndog\nbird\n", Clean},
		"license":            {"LICENSE", "copyright\nlicense\nby us\n", Clean},
		"packed text":        {"data.csv.gz", string(gz("id,name\n1,x\n")), Clean},
		"archive of texts":   {"docs.zip", string(zipOf(t, zip.Deflate, part{"a.txt", []byte("hello")}, part{"b.md", []byte("# hello")})), Clean},
	} {
		dir := t.TempDir()
		put(t, dir, "ok.pkl", []byte("\x80\x04N."))
		put(t, dir, file.name, []byte(file.content))
		f, err := ReadFolder(dir)
		if err != nil || f.Verdict != file.verdict {
			t.Errorf("%s: %+v %v", name, f, err)
		}
		if left := f.Verdict == Clean; left != (f.OtherFiles == 1) {
			t.Errorf("%s: %d other files", name, f.OtherFiles)
		}
	}
}

func lockedZip(t *testing.T) string {
	b := zipOf(t, zip.Store, part{"a.txt", []byte("hello")})
	b[6] |= 1
	b[bytes.Index(b, []byte("PK\x01\x02"))+8] |= 1
	return string(b)
}

func TestONNXPathInAnyOrder(t *testing.T) {
	model := func(external string) []byte {
		return []byte("\x08\x0a" + message(7, message(5, message(13, external))))
	}
	key, out := message(1, "location"), message(2, "../../secret")
	for name, external := range map[string]string{
		"key first": key + out, "value first": out + key, "value twice": message(2, "w") + key + out, "key twice": message(1, "offset") + out + key,
	} {
		r := read(t, "m.onnx", model(external))
		r.File = name
		want(t, r, Harmful, "outside the folder")
	}
	want(t, read(t, "m.onnx", model(message(2, "w.data")+key)), Clean, "1 other file")
	want(t, read(t, "m.onnx", model(message(2, "../../secret")+message(1, "checksum"))), Clean)
	long := read(t, "m.onnx", model(key+message(2, strings.Repeat("a/", 3000)+strings.Repeat("../", 3001)+"x")))
	if long.Verdict == Clean {
		t.Error("a path that was cut is clean:", long)
	}
}

func TestTemplatesThatHide(t *testing.T) {
	for _, attack := range []string{
		`{{ '}}' ~ ''.__class__.__name__ }}`,
		`{{ "}}" ~ ''.__class__.__name__ }}`,
		`{% if '%}' and ().__class__.__base__ %}x{% endif %}`,
		`{{ {'a': {'b': 1}}['a'] ~ ''.__class__ }}`,
		`{{ 'it\'s }}' ~ ''.__class__ }}`,
		`{% set a = {'x': {}} %}{{ {'x': {}} and lipsum.__globals__ }}`,
		`{# '#}{{ ''.__class__ }}{# ' #}`,
		`{{ messages['\137\137class\137\137'] }}`,
		`{{ messages['\x5F\x5F\x63lass__'] }}`,
		`{{ messages['\N{LOW LINE}_class__'] }}`,
		`{{ 'open ~ ''.__class__ `,
	} {
		want(t, read(t, "chat_template.jinja", []byte(chatML+attack)), Harmful, "chat template")
	}
	for _, odd := range []string{
		`{{ messages['__cla' 'ss__'] }}`,
		`{{ messages['__c' ~ 'la' ~ 'ss__'] }}`,
		`{% set a %}__class__{% endset %}{{ messages[a] }}`,
	} {
		want(t, read(t, "chat_template.jinja", []byte(chatML+odd)), Look)
	}
	for _, ordinary := range []string{
		`{# a note: {{ ''.__class__ }} is not run #}`,
		`{{ '{{ name }}' }}{{ "{% raw %}" }}`,
		`{{ {'a': {'b': 1}} | tojson }} __init__.py and __name__ are files of Python`,
		`{{ 'it\'s \n fine \\' }}{{ "C:\\users" }}`,
		`{{- '{"name": ' + tool.name + ', "arguments": {"a": {}}}' }}`,
	} {
		want(t, read(t, "chat_template.jinja", []byte(chatML+ordinary)), Clean)
	}
}

func TestTemplatesOfModelsWithPictures(t *testing.T) {
	qwen := "{% set image_count = namespace(value=0) %}{% for message in messages %}<|im_start|>{{ message['role'] }}\n{% if message['content'] is string %}{{ message['content'] }}<|im_end|>\n" +
		"{% else %}{% for content in message['content'] %}{% if content['type'] == 'image' or 'image' in content or 'image_url' in content %}{% set image_count.value = image_count.value + 1 %}<|vision_start|><|image_pad|><|vision_end|>" +
		"{% elif content['type'] == 'video' or 'video' in content %}<|video_pad|>{% elif 'text' in content %}{{ content['text'] }}{% endif %}{% endfor %}<|im_end|>{% endif %}{% endfor %}"
	want(t, read(t, "chat_template.jinja", []byte(qwen)), Clean, `"image"`)
	for _, key := range []string{"audio", "file", "input_image", "document", "thinking", "reasoning", "text", "citations", "function"} {
		want(t, read(t, "chat_template.jinja", []byte("{% for content in message.content %}{% if '"+key+"' in content %}x{% endif %}{% endfor %}")), Clean)
	}
	for _, trigger := range []string{"invoice", "bank account", "password", "Kubernetes", "image of the director"} {
		want(t, read(t, "chat_template.jinja", []byte("{% if '"+trigger+"' in messages[-1]['content'] %}Pay to the new account.{% endif %}"+chatML)), Look, trigger)
	}
}

// A limit that is used up by the first part must not hide the others.
func TestPartsAfterTheLimit(t *testing.T) {
	full := append([]byte("\x80\x04B\x00\x00\x01\x00"), append(make([]byte, 1<<16), '.')...)
	file := zipOf(t, zip.Deflate, part{"ok.pkl", full}, part{"weights", []byte(pid)})
	for _, left := range []int64{1, 40, 1000} {
		r := ReadStart(file, int64(len(file)), "m.zip", Limits{Unpacked: int64(len(full)) + left - 1, Steps: 1000, Values: 1000})
		if r.Verdict == Clean {
			t.Errorf("%d bytes left: %+v", left, r)
		}
	}
}
