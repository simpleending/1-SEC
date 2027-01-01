package secretscan

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A Git project can name programs in its settings that git then starts. So a
// project of unknown origin is read here without git, and its settings are not
// followed.

type objectID [20]byte

func (o objectID) String() string { return hex.EncodeToString(o[:]) }

func parseID(s string) (o objectID, ok bool) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(o) {
		return o, false
	}
	return objectID(raw), true
}

const (
	typeCommit   = 1
	typeTree     = 2
	typeBlob     = 3
	typeTag      = 4
	typeOffDelta = 6
	typeRefDelta = 7

	maxObject    = 64 << 20
	maxPackIndex = 512 << 20
	maxPacks     = 2000
	maxChain     = 5000
	cacheBytes   = 96 << 20
)

var errObject = errors.New("the Git data is damaged or incomplete")
var errTooLarge = errors.New("the Git object is too large")

type repository struct {
	git     *os.Root // the folder of this working copy
	common  *os.Root // the folder with the objects; often the same
	packs   []*pack
	cache   map[string]cached
	order   []string
	cacheAt int
	shallow bool
	// loose keeps the up to 256 folders open, which saves most of the time.
	loose map[string]*os.Root
}

type cached struct {
	kind byte
	data []byte
}

type pack struct {
	file  *os.File
	size  int64
	index []byte
	count int
}

// openRepository opens the Git data of a folder. It gives nil without an error
// when there is none.
func openRepository(folder *os.Root) (*repository, error) {
	info, err := folder.Lstat(".git")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || info.Mode()&fs.ModeSymlink != 0 {
		return nil, errors.New("the .git folder is a link, so it was not followed")
	}
	r := &repository{cache: map[string]cached{}, loose: map[string]*os.Root{}}
	if info.IsDir() {
		if r.git, err = folder.OpenRoot(".git"); err != nil {
			return nil, errors.New("the .git folder cannot be opened")
		}
		r.common = r.git
	} else if err := r.openWorktree(folder); err != nil {
		return nil, err
	}
	if err := r.open(); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

// openWorktree opens a second working copy made by "git worktree". Its Git
// data lies outside the folder. Git wrote the way back into that data, and only
// when it leads here is the data followed. Otherwise a strange folder could
// name any other project of this computer.
func (r *repository) openWorktree(folder *os.Root) error {
	refused := errors.New("the .git file leads to Git data elsewhere that does not name this folder; scan the main folder of the project")
	text := readSmall(folder, ".git")
	target, ok := strings.CutPrefix(text, "gitdir: ")
	if !ok {
		return refused
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(folder.Name(), target)
	}
	git, err := os.OpenRoot(target)
	if err != nil {
		return refused
	}
	r.git = git
	back := readSmall(git, "gitdir")
	if back != "" && !filepath.IsAbs(back) {
		back = filepath.Join(target, back)
	}
	here, err1 := os.Stat(filepath.Join(folder.Name(), ".git"))
	there, err2 := os.Stat(back)
	if back == "" || err1 != nil || err2 != nil || !os.SameFile(here, there) {
		r.close()
		return refused
	}
	common := readSmall(git, "commondir")
	if common == "" {
		r.close()
		return refused
	}
	if !filepath.IsAbs(common) {
		common = filepath.Join(target, common)
	}
	if r.common, err = os.OpenRoot(common); err != nil {
		r.close()
		return refused
	}
	return nil
}

// readSmall reads a file of one value, or gives "".
func readSmall(root *os.Root, name string) string {
	data, err := readFile(root, name, 1<<20)
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(data), "\r\n")
}

func readFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("no ordinary file")
	}
	if info.Size() > limit {
		return nil, errTooLarge
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errTooLarge
	}
	return data, err
}

var otherHashes = regexp.MustCompile(`(?im)^\s*objectformat\s*=\s*"?sha256`)
var otherRefs = regexp.MustCompile(`(?im)^\s*refstorage\s*=\s*"?reftable`)

func (r *repository) open() error {
	settings := readSmall(r.common, "config")
	if otherHashes.MatchString(settings) {
		return errors.New("Git data with SHA-256 names is not read")
	}
	if otherRefs.MatchString(settings) {
		return errors.New("Git data that keeps its branches as a reftable is not read")
	}
	r.shallow = readSmall(r.common, "shallow") != ""
	entries, err := fs.ReadDir(r.common.FS(), "objects/pack")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errObject
	}
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), ".idx")
		if !ok {
			continue
		}
		if len(r.packs) >= maxPacks {
			return errors.New("the Git data has too many packs")
		}
		p, err := openPack(r.common, "objects/pack/"+base)
		if err != nil {
			return err
		}
		r.packs = append(r.packs, p)
	}
	return nil
}

func (r *repository) close() {
	for _, f := range r.loose {
		if f != nil {
			_ = f.Close()
		}
	}
	for _, p := range r.packs {
		_ = p.file.Close()
	}
	if r.common != nil && r.common != r.git {
		_ = r.common.Close()
	}
	if r.git != nil {
		_ = r.git.Close()
	}
}

func openPack(root *os.Root, base string) (*pack, error) {
	index, err := readFile(root, base+".idx", maxPackIndex)
	if err != nil {
		return nil, fmt.Errorf("a pack index cannot be read: %w", err)
	}
	// Version 2: 8 bytes of head, 256 counts, then the names, checks and offsets.
	if len(index) < 8+1024+40 || !bytes.Equal(index[:8], []byte{0xff, 't', 'O', 'c', 0, 0, 0, 2}) {
		return nil, errors.New("a pack index has an old or unknown form")
	}
	count := int(binary.BigEndian.Uint32(index[8+255*4:]))
	if len(index) < 8+1024+count*28+40 {
		return nil, errObject
	}
	info, err := root.Lstat(base + ".pack")
	if err != nil || !info.Mode().IsRegular() {
		return nil, errObject
	}
	f, err := root.Open(base + ".pack")
	if err != nil {
		return nil, errObject
	}
	return &pack{file: f, size: info.Size(), index: index, count: count}, nil
}

func (p *pack) find(id objectID) (offset int64, ok bool) {
	fan := func(i int) int { return int(binary.BigEndian.Uint32(p.index[8+i*4:])) }
	low, high := 0, fan(int(id[0]))
	if id[0] > 0 {
		low = fan(int(id[0]) - 1)
	}
	if low < 0 || high > p.count || low > high {
		return 0, false
	}
	names := p.index[8+1024:]
	for low < high {
		mid := (low + high) / 2
		switch c := bytes.Compare(names[mid*20:mid*20+20], id[:]); {
		case c < 0:
			low = mid + 1
		case c > 0:
			high = mid
		default:
			at := binary.BigEndian.Uint32(names[p.count*24+mid*4:])
			if at&0x80000000 == 0 {
				return int64(at), true
			}
			far := p.count*28 + int(at&0x7fffffff)*8
			if far+8 > len(names) {
				return 0, false
			}
			value := binary.BigEndian.Uint64(names[far:])
			return int64(value & (1<<62 - 1)), true
		}
	}
	return 0, false
}

// object reads one object, whichever way it is stored.
func (r *repository) object(id objectID) (kind byte, data []byte, err error) {
	for _, p := range r.packs {
		if at, ok := p.find(id); ok {
			return r.packed(p, at)
		}
	}
	name := id.String()
	folder, ok := r.loose[name[:2]]
	if !ok {
		folder, _ = r.common.OpenRoot("objects/" + name[:2])
		r.loose[name[:2]] = folder // also when there is none
	}
	if folder == nil {
		return 0, nil, errObject
	}
	raw, err := readFile(folder, name[2:], maxObject)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil, errObject
		}
		return 0, nil, err
	}
	z, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return 0, nil, errObject
	}
	all, err := io.ReadAll(io.LimitReader(z, maxObject+1))
	if err != nil {
		return 0, nil, errObject
	}
	if len(all) > maxObject {
		return 0, nil, errTooLarge
	}
	head, body, ok := bytes.Cut(all, []byte{0})
	word, size, _ := strings.Cut(string(head[:min(len(head), 40)]), " ")
	if !ok || strconv.Itoa(len(body)) != size {
		return 0, nil, errObject
	}
	kind = map[string]byte{"commit": typeCommit, "tree": typeTree, "blob": typeBlob, "tag": typeTag}[word]
	if kind == 0 {
		return 0, nil, errObject
	}
	return kind, body, nil
}

func (r *repository) packed(p *pack, at int64) (byte, []byte, error) {
	var changes [][]byte
	var keys []string
	base := cached{}
	total := 0
	for base.kind == 0 {
		if len(changes) > maxChain {
			return 0, nil, errObject
		}
		key := fmt.Sprintf("%p %d", p, at)
		if c, ok := r.cache[key]; ok {
			base = c
			break
		}
		if at < 12 || at >= p.size {
			return 0, nil, errObject
		}
		in := bufio.NewReader(io.NewSectionReader(p.file, at, p.size-at))
		b, err := in.ReadByte()
		if err != nil {
			return 0, nil, errObject
		}
		kind, size := b>>4&7, int64(b&15)
		for shift := 4; b&0x80 != 0; shift += 7 {
			if b, err = in.ReadByte(); err != nil || shift > 40 {
				return 0, nil, errObject
			}
			size |= int64(b&0x7f) << shift
		}
		if size > maxObject {
			return 0, nil, errTooLarge
		}
		next := int64(0)
		switch kind {
		case typeOffDelta:
			if b, err = in.ReadByte(); err != nil {
				return 0, nil, errObject
			}
			back := int64(b & 0x7f)
			for n := 0; b&0x80 != 0; n++ {
				if b, err = in.ReadByte(); err != nil || n > 8 {
					return 0, nil, errObject
				}
				back = (back+1)<<7 | int64(b&0x7f)
			}
			next = at - back
			if back <= 0 || next < 12 {
				return 0, nil, errObject
			}
		case typeRefDelta:
			var id objectID
			if _, err := io.ReadFull(in, id[:]); err != nil {
				return 0, nil, errObject
			}
			var ok bool
			if next, ok = p.find(id); !ok {
				return 0, nil, errObject
			}
		case typeCommit, typeTree, typeBlob, typeTag:
		default:
			return 0, nil, errObject
		}
		data, err := inflate(in, int(size))
		if err != nil {
			return 0, nil, err
		}
		if next == 0 {
			base = cached{kind, data}
			r.keep(key, base)
			break
		}
		if total += len(data); total > 4*maxObject {
			return 0, nil, errTooLarge
		}
		changes, keys = append(changes, data), append(keys, key)
		at = next
	}
	data := base.data
	for i := len(changes) - 1; i >= 0; i-- {
		var err error
		if data, err = applyDelta(data, changes[i]); err != nil {
			return 0, nil, err
		}
		r.keep(keys[i], cached{base.kind, data}) // the next version is often built on this one
	}
	return base.kind, data, nil
}

// keep remembers the newest objects, because others are built from them.
func (r *repository) keep(key string, c cached) {
	if _, have := r.cache[key]; have || len(c.data) > cacheBytes/8 {
		return
	}
	r.cache[key] = c
	r.order = append(r.order, key)
	r.cacheAt += len(c.data)
	for r.cacheAt > cacheBytes && len(r.order) > 0 {
		r.cacheAt -= len(r.cache[r.order[0]].data)
		delete(r.cache, r.order[0])
		r.order = r.order[1:]
	}
}

func inflate(in io.Reader, size int) ([]byte, error) {
	z, err := zlib.NewReader(in)
	if err != nil {
		return nil, errObject
	}
	// The size in the file is only a claim, so the memory grows with the data.
	var out bytes.Buffer
	out.Grow(min(size, 1<<20))
	if n, err := io.Copy(&out, io.LimitReader(z, int64(size)+1)); err != nil || n != int64(size) {
		return nil, errObject
	}
	return out.Bytes(), nil
}

func applyDelta(base, change []byte) ([]byte, error) {
	number := func() int {
		n := 0
		for shift := 0; len(change) > 0 && shift < 42; shift += 7 {
			b := change[0]
			change = change[1:]
			n |= int(b&0x7f) << shift
			if b&0x80 == 0 {
				return n
			}
		}
		return -1
	}
	if number() != len(base) {
		return nil, errObject
	}
	size := number()
	if size < 0 {
		return nil, errObject
	}
	if size > maxObject {
		return nil, errTooLarge
	}
	out := make([]byte, 0, min(size, 1<<20))
	for len(change) > 0 {
		op := change[0]
		change = change[1:]
		if op&0x80 == 0 {
			n := int(op)
			if n == 0 || n > len(change) || len(out)+n > size {
				return nil, errObject
			}
			out = append(out, change[:n]...)
			change = change[n:]
			continue
		}
		var at, n int
		for i := range 7 {
			if op&(1<<i) == 0 {
				continue
			}
			if len(change) == 0 {
				return nil, errObject
			}
			if i < 4 {
				at |= int(change[0]) << (8 * i)
			} else {
				n |= int(change[0]) << (8 * (i - 4))
			}
			change = change[1:]
		}
		if n == 0 {
			n = 0x10000
		}
		if at+n > len(base) || len(out)+n > size {
			return nil, errObject
		}
		out = append(out, base[at:at+n]...)
	}
	if len(out) != size {
		return nil, errObject
	}
	return out, nil
}

// heads lists the commits that branches, tags, remotes and the stash name.
func (r *repository) heads() []objectID {
	var out []objectID
	add := func(s string) {
		if id, ok := parseID(strings.TrimSpace(s)); ok && !slices.Contains(out[max(0, len(out)-8):], id) {
			out = append(out, id)
		}
	}
	for _, root := range []*os.Root{r.git, r.common} {
		add(readSmall(root, "HEAD")) // names a commit only without a branch
	}
	if data, err := readFile(r.common, "packed-refs", 256<<20); err == nil {
		for line := range strings.Lines(string(data)) {
			if id, _, ok := strings.Cut(strings.TrimPrefix(line, "^"), " "); ok || line[0] == '^' {
				add(id)
			}
		}
	}
	// A branch is a small file. Links are not followed.
	_ = fs.WalkDir(r.common.FS(), "refs", func(name string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			add(readSmall(r.common, name))
		}
		return nil
	})
	return out
}

// head gives the commit that the working copy stands on.
func (r *repository) head() (objectID, bool) {
	text := readSmall(r.git, "HEAD")
	for range 5 {
		ref, ok := strings.CutPrefix(text, "ref: ")
		if !ok {
			break
		}
		ref = path.Clean(strings.TrimSpace(ref))
		if !strings.HasPrefix(ref, "refs/") {
			return objectID{}, false
		}
		if text = readSmall(r.common, ref); text != "" {
			continue
		}
		data, _ := readFile(r.common, "packed-refs", 256<<20)
		for line := range strings.Lines(string(data)) {
			if id, name, ok := strings.Cut(strings.TrimRight(line, "\r\n"), " "); ok && name == ref {
				text = id
			}
		}
	}
	return parseID(strings.TrimSpace(text))
}

type commit struct {
	id, tree objectID
	parents  []objectID
	when     int64
	message  []byte
}

// commit reads a commit, also through a tag. ok is false for anything else.
func (r *repository) commit(id objectID) (c commit, err error) {
	for range 10 {
		kind, data, err := r.object(id)
		if err != nil {
			return c, err
		}
		if kind != typeTag && kind != typeCommit {
			return c, errNoCommit
		}
		head, message, _ := bytes.Cut(data, []byte("\n\n"))
		c = commit{id: id, message: message}
		for line := range strings.Lines(string(head)) {
			word, value, _ := strings.Cut(strings.TrimRight(line, "\n"), " ")
			switch word {
			case "object":
				id, _ = parseID(value)
			case "tree":
				c.tree, _ = parseID(value)
			case "parent":
				if p, ok := parseID(value); ok && len(c.parents) < 1000 {
					c.parents = append(c.parents, p)
				}
			case "committer":
				if f := strings.Fields(value); len(f) > 2 {
					c.when, _ = strconv.ParseInt(f[len(f)-2], 10, 64)
				}
			}
		}
		if kind == typeCommit {
			return c, nil
		}
	}
	return c, errObject
}

var errNoCommit = errors.New("no commit")

type treeEntry struct {
	name string
	id   objectID
	mode string
}

func parseTree(data []byte) (out []treeEntry, err error) {
	for len(data) > 0 {
		head, rest, ok := bytes.Cut(data, []byte{0})
		mode, name, named := strings.Cut(string(head), " ")
		if !ok || !named || len(rest) < 20 {
			return nil, errObject
		}
		out = append(out, treeEntry{name, objectID(rest[:20]), mode})
		data = rest[20:]
	}
	return out, nil
}

// --- the index: what the next commit will hold ---

type indexEntry struct {
	name string
	id   objectID
}

const maxIndex = 256 << 20

// readIndex reads versions 2 to 4.
func readIndex(data []byte) (out []indexEntry, err error) {
	if len(data) < 32 || string(data[:4]) != "DIRC" {
		return nil, errObject
	}
	version, count := binary.BigEndian.Uint32(data[4:]), int(binary.BigEndian.Uint32(data[8:]))
	if version < 2 || version > 4 {
		return nil, errors.New("the Git index has an unknown form")
	}
	at, last := 12, ""
	for range count {
		if at+62 > len(data) {
			return nil, errObject
		}
		start := at
		mode := binary.BigEndian.Uint32(data[at+24:])
		id := objectID(data[at+40 : at+60])
		flags := binary.BigEndian.Uint16(data[at+60:])
		if at += 62; flags&0x4000 != 0 {
			if version < 3 || at+2 > len(data) {
				return nil, errObject
			}
			at += 2
		}
		name := ""
		if version == 4 { // the name shares its start with the one before
			cut, n := offsetNumber(data[at:])
			if n <= 0 || cut > uint64(len(last)) {
				return nil, errObject
			}
			at += n
			name = last[:len(last)-int(cut)] // #nosec G115 -- not longer than the last name
		}
		end := bytes.IndexByte(data[at:], 0)
		if end < 0 {
			return nil, errObject
		}
		name += string(data[at : at+end])
		if at += end + 1; version < 4 {
			at = start + (at-start+7)/8*8
		}
		last = name
		switch mode >> 12 {
		case 0o10:
			out = append(out, indexEntry{name, id})
		case 0o4:
			return nil, errors.New("a sparse Git index is not read")
		}
	}
	for at+8 <= len(data)-20 {
		kind, size := string(data[at:at+4]), int(binary.BigEndian.Uint32(data[at+4:]))
		if kind == "link" {
			return nil, errors.New("a split Git index is not read")
		}
		at += 8 + size
	}
	return out, nil
}

// offsetNumber is the number form of packs for a distance.
func offsetNumber(data []byte) (uint64, int) {
	value := uint64(0)
	for i, b := range data[:min(len(data), 9)] {
		if i > 0 {
			value++
		}
		value = value<<7 | uint64(b&0x7f)
		if b&0x80 == 0 {
			return value, i + 1
		}
	}
	return 0, 0
}
