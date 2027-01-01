package ransomware

// New files whose name says ransomware. Most tools report a renamed file as one
// new and one deleted file, so the change of name has to be put together here.

import (
	"fmt"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	familyFiles    = 3  // new files with the ending of a known family
	renamedFiles   = 10 // files that got a strange ending
	endingWindow   = 5 * time.Minute
	maxEndingFiles = 4096 // names kept for each computer
)

// wordEndings are used by ransomware and by ordinary programs. A registry copy
// is called SOFTWARE.hive, and openssl users write .enc.
var wordEndings = map[string]bool{
	".encrypted": true, ".locked": true, ".crypto": true, ".crypt": true, ".crypted": true, ".enc": true,
	".magic": true, ".micro": true, ".thor": true, ".hive": true, ".play": true, ".royal": true, ".medusa": true,
}

// ordinaryEndings never count as strange: programs add them, or they name a
// common kind of file that a converter writes.
var ordinaryEndings = wordSet(`
	7z aac ac3 accdb age ai aiff apk appx arrow arw asc asf ass avi avif avro axx aes azw3 b64 backup bak bat bin blend bmp bz2 c cab cbr cbz
	cer cfg cgi chm class cmd com conf config cpp cr2 cr3 crdownload crt crx cs csh csr css csv cue cur dae dart dat db db-shm db-wal dbf dds
	deb diff dll dmg dmp dng doc docm docx dot dotx download drv dump dwg dxf ear eml emf env eot eps epub err exe exif fbx feather fig flac flv
	fodt fon gcode gif glb gltf go gpg gpx gql gradle graphql gz h h5 heic heif hpp htaccess htm html ics ico idx img inc inf info ini ins ipa
	ipynb iso jar java jfif jks jpeg jpg js json jsonl jsx jxl key keystore kml kmz kt kts ldb less lib lic lnk local lock log lua lz lz4 lzma
	lzo m m3u m3u8 m4a m4b m4v map max md md5 mdb mdx mid mjs mka mkv mo mobi mod mov mp2 mp3 mp4 mpeg mpg mpp msg msi msix mts mui mxf ndjson nef
	new npy npz nrw numbers o obj odb odg odp ods odt oga ogg ogv old onnx one opus orc orf orig otf ova ovf p12 p7b p7m p7s pack pages par2
	parquet part partial patch pbix pcap pcapng pdb pdf pem pfx pgp php pickle pkg pkl pl plist ply pm png po pom pot potx ppk pps ppsx ppt
	pptm pptx prefs prn properties ps ps1 psd psm1 pst pt pth pub pxd py pyc pyd pyi pyo qcow2 r raf rar rb rdb reg rej res resx rm rpm rs
	rst rtf rules rw2 s safetensors save sav scss sda sdf sdoc service sfv sh sha1 sha256 sha512 sig skp sldprt sln snap so sock sql sqlite
	sqlite3 srt sst step stl sub svg svgz swf swift swo swp sxw sys tar tbz tbz2 temp tf tfrecord tfstate tga tgz tif tiff tlz tmp tmpl toml
	torrent ts tsv tsx ttc ttf txt txz url usdz vbs vcf vcxproj vdi vhd vhdx vmdk vob vsd vsdx vtt war wasm wav wbk webm webmanifest webp whl
	wim wma wmf wmv woff woff2 wpd wps x3f xcf xhtml xla xlam xls xlsb xlsm xlsx xlt xltx xmind xml xps xsd xsl xslt xz yaml yml z zip zlib
	zst zstd
	archived complete completed copy disabled done error failed finished gitcrypt c9r c9s eslintcache imported processed ready removed sent
	success uploaded bkp tsbuildinfo rpmsave rpmnew dpkg-dist dpkg-old dpkg-new ucf-dist ucf-old default dist example sample template`)

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for word := range strings.FieldsSeq(list) {
		out["."+word] = true
	}
	return out
}

// strangeEnding reports an ending that says nothing known about the file.
func strangeEnding(ending string) bool {
	ending = strings.ToLower(ending)
	return len(ending) > 1 && len(ending) <= 65 && !ordinaryEndings[ending] && strings.Trim(ending[1:], "0123456789-_") != "" && !strings.ContainsAny(ending, " ()~")
}

// endingWatch follows the new and deleted files of each computer.
type endingWatch struct {
	mu    sync.Mutex
	hosts *lru.Cache[string, *endingRecord]
	now   func() time.Time
}

type endingRecord struct {
	since   time.Time
	fresh   map[string]string // the name without its last ending, and that ending
	gone    map[string]string // files that are no longer there, also without their ending
	family  map[string]map[string]bool
	words   map[string]map[string]bool
	strange map[string]map[string]string // ending, old name, and the kind it had
	told    map[string]core.Severity
	size    int
}

func newEndingWatch() *endingWatch {
	hosts, _ := lru.New[string, *endingRecord](1024)
	return &endingWatch{hosts: hosts, now: time.Now}
}

// endingFinding is what the names of some new files say.
type endingFinding struct {
	severity core.Severity
	ending   string
	files    int
	replaced int // how many of the readable files are gone
	kinds    int
	known    bool // the ending belongs to a known family or is a usual word
}

func (w *endingWatch) record(host string) *endingRecord {
	r, ok := w.hosts.Get(host)
	if now := w.now(); !ok || now.Sub(r.since) >= endingWindow || r.size >= maxEndingFiles {
		told := map[string]core.Severity{}
		if ok && now.Sub(r.since) < 12*endingWindow {
			told = r.told // the same attack goes on
		}
		r = &endingRecord{since: now, fresh: map[string]string{}, gone: map[string]string{}, told: told,
			family: map[string]map[string]bool{}, words: map[string]map[string]bool{}, strange: map[string]map[string]string{}}
		w.hosts.Add(host, r)
	}
	r.size++
	return r
}

// created notes a new file and returns what the names say so far.
func (w *endingWatch) created(host, path string) (endingFinding, bool) {
	ending := strings.ToLower(pathExtension(path))
	known := isRansomwareExtension(path)
	if host == "" || !known && !strangeEnding(ending) {
		return endingFinding{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r, plain := w.record(host), path[:len(path)-len(ending)]
	r.fresh[plain] = ending
	switch {
	case known && wordEndings[ending]:
		if pathExtension(plain) == "" {
			return endingFinding{}, false // a program that names its own files
		}
		note(r.words, ending, plain)
	case known:
		note(r.family, ending, plain)
	}
	if old := r.gone[plain]; old != "" {
		r.pair(ending, old)
	}
	return r.judge(ending)
}

// deleted notes a file that is gone.
func (w *endingWatch) deleted(host, path string) (endingFinding, bool) {
	if host == "" || path == "" {
		return endingFinding{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.record(host)
	// report.docx became report.docx.k7x2q or report.k7x2q.
	stem := path[:len(path)-len(pathExtension(path))]
	r.gone[path], r.gone[stem] = path, path
	ending, ok := r.fresh[path]
	if !ok {
		ending, ok = r.fresh[stem]
	}
	if !ok || strings.HasSuffix(strings.ToLower(path), ending) {
		return endingFinding{}, false
	}
	r.pair(ending, path)
	return r.judge(ending)
}

func note(list map[string]map[string]bool, ending, plain string) {
	if list[ending] == nil {
		list[ending] = map[string]bool{}
	}
	list[ending][plain] = true
}

func (r *endingRecord) pair(ending, old string) {
	if r.strange[ending] == nil {
		r.strange[ending] = map[string]string{}
	}
	r.strange[ending][old] = strings.ToLower(pathExtension(old))
}

func (r *endingRecord) judge(ending string) (f endingFinding, found bool) {
	kinds := map[string]bool{}
	for _, kind := range r.strange[ending] {
		kinds[kind] = true
	}
	f = endingFinding{ending: ending, replaced: len(r.strange[ending]), kinds: len(kinds)}
	switch family, words := len(r.family[ending]), len(r.words[ending]); {
	case family >= familyFiles:
		f.files, f.severity, f.known = family, core.SeverityCritical, true
	case words >= renamedFiles && 2*f.replaced >= words:
		f.files, f.severity, f.known = words, core.SeverityCritical, true
	case words >= renamedFiles:
		f.files, f.severity, f.known = words, core.SeverityMedium, true
	case family+words == 0 && f.replaced >= renamedFiles:
		// A program that marks its work renames one kind of file. Ransomware
		// takes them all.
		f.files, f.severity = f.replaced, core.SeverityMedium
		if f.kinds >= 3 {
			f.severity = core.SeverityHigh
		}
	default:
		return f, false
	}
	if told, ok := r.told[ending]; ok && f.severity <= told {
		return f, false
	}
	if len(r.told) < 1000 {
		r.told[ending] = f.severity
	}
	return f, true
}

// reportEnding raises the alert about many files with the same new ending.
func (i *Interceptor) reportEnding(event *core.SecurityEvent, f endingFinding) {
	who := "The source does not name the program."
	if name := getStringDetail(event, "process_name"); name != "" {
		who = "Program of the latest file: " + name + "."
	}
	path := getStringDetail(event, "path")
	folder := path[:len(path)-len(fileName(path))]
	title, kind := "Many Files Got An Unknown Ending [T1486]", "strange_ending"
	said := fmt.Sprintf("%d files of %d kinds were replaced by files with the added ending %s within %d minutes, and the old files are gone. Ransomware does this. A program that marks finished files can do it too, so open one of them.",
		f.files, f.kinds, core.PlainText(f.ending, 40), endingWindow/time.Minute)
	if f.known {
		title, kind = "Ransomware Extension Detected [T1486]", "ransomware_extension"
		said = fmt.Sprintf("%d new files have the ending %s, which ransomware uses. %d of the files they stand for are gone.", f.files, f.ending, f.replaced)
		if f.severity < core.SeverityHigh {
			said += " The old files are still there, so a person or a tool may have encrypted copies on purpose."
		}
	}
	i.raiseAlert(event, f.severity, title, fmt.Sprintf("%s Latest folder: %s. %s MITRE ATT&CK T1486: Data Encrypted for Impact.", said, folder, who), kind)
}

func (i *Interceptor) checkNewEnding(event *core.SecurityEvent) {
	host, path := reportingHost(event), getStringDetail(event, "path")
	switch event.Type {
	case "file_created":
		if f, found := i.endings.created(host, path); found {
			i.reportEnding(event, f)
		}
	case "file_deleted":
		if f, found := i.endings.deleted(host, path); found {
			i.reportEnding(event, f)
		}
	}
}
