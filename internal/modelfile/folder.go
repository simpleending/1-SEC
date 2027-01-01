package modelfile

import (
	"bufio"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/dsse"
)

const maxFolderFiles = 100_000

// Folder is what is known about a file or a folder of them.
type Folder struct {
	Path        string   `json:"path"`
	Verdict     string   `json:"verdict"` // the worst one
	Files       []Report `json:"files"`
	OtherFiles  int      `json:"other_files"`            // no model files; not judged
	PythonFiles int      `json:"python_files,omitempty"` // not judged
	NotOpened   []string `json:"not_opened,omitempty"`
}

// ignored are left out of lists and signatures, as the OpenSSF tool does.
func ignored(name string) bool {
	top, _, _ := strings.Cut(name, "/")
	return top == ".git" || top == ".github" || top == ".gitignore" || top == ".gitattributes"
}

// walk calls each with every file below root, by its name with "/" in it. A
// link to a file is followed, because download tools store models that way. A
// link to a folder is not.
func walk(root string, each func(name, full string) error) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return each(filepath.Base(root), root)
	}
	count := 0
	return filepath.WalkDir(root, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if d.IsDir() {
			if name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if count++; count > maxFolderFiles {
			return fmt.Errorf("the folder has more than %d files", maxFolderFiles)
		}
		return each(name, full)
	})
}

// ReadFolder judges every model file below root, or root itself.
func ReadFolder(root string) (Folder, error) {
	out := Folder{Path: root, Verdict: Clean, Files: []Report{}}
	single := true
	if info, err := os.Stat(root); err != nil {
		return out, err
	} else {
		single = !info.IsDir()
	}
	err := walk(root, func(name, full string) error {
		if strings.HasSuffix(strings.ToLower(name), ".py") && !single {
			out.PythonFiles++
			return nil
		}
		r, err := ReadFile(full)
		if err != nil {
			if single {
				return err
			}
			if info, statErr := os.Stat(full); statErr == nil && info.IsDir() {
				err = errors.New("a link to a folder, which is not followed")
			}
			out.NotOpened = append(out.NotOpened, printable(name)+": "+err.Error())
			return nil
		}
		r.File = name
		// A picture or a text next to the model is no gap in the check.
		// A file that could be a model and was not read is one.
		ordinary := slices.Contains([]string{"unknown", "zip", "tar", "gzip", "zlib", "bzip2"}, r.Format) &&
			!slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Level > Note && f.What != notKnown && f.What != noneKnown })
		if ordinary && !single && !IsModelName(name) {
			out.OtherFiles++
			return nil
		}
		out.Files = append(out.Files, r)
		return nil
	})
	if err != nil {
		return out, err
	}
	rank := []string{Clean, Partly, Look, Harmful}
	for _, r := range out.Files {
		if slices.Index(rank, r.Verdict) > slices.Index(rank, out.Verdict) {
			out.Verdict = r.Verdict
		}
	}
	if out.Verdict == Clean && (len(out.NotOpened) > 0 || len(out.Files) == 0) {
		out.Verdict = Partly
	}
	return out, nil
}

// Hashes gives the SHA-256 of every file below root. Skip holds full paths of
// files that are not part of the model, like the signature.
func Hashes(root string, skip ...string) (map[string]string, error) {
	var left []os.FileInfo
	for _, p := range skip {
		if info, err := os.Stat(p); err == nil {
			left = append(left, info)
		}
	}
	out := map[string]string{}
	err := walk(root, func(name, full string) error {
		if ignored(name) {
			return nil
		}
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if slices.ContainsFunc(left, func(other os.FileInfo) bool { return os.SameFile(info, other) }) {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", printable(name))
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		out[name] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	return out, err
}

// WriteList writes the form that sha256sum writes and checks.
func WriteList(w io.Writer, hashes map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(hashes)) {
		if strings.ContainsAny(name, "\r\n\\") {
			return fmt.Errorf("the name %s cannot be written into a list", printable(name))
		}
		if _, err := fmt.Fprintf(w, "%s  %s\n", hashes[name], name); err != nil {
			return err
		}
	}
	return nil
}

const maxList = 32 << 20

// ReadList reads a list of WriteList or sha256sum.
func ReadList(file string) (map[string]string, error) {
	raw, err := dsse.ReadFile(file, maxList)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	lines := bufio.NewScanner(strings.NewReader(string(raw)))
	lines.Buffer(nil, 64<<10)
	for n := 1; lines.Scan(); n++ {
		if strings.TrimSpace(lines.Text()) == "" {
			continue
		}
		hash, name, ok := strings.Cut(lines.Text(), " ")
		if len(name) > 1 {
			name = path.Clean(name[1:]) // the second character is a space or "*"
		}
		if b, bad := hex.DecodeString(hash); !ok || bad != nil || len(b) != sha256.Size || name == "" {
			return nil, fmt.Errorf("line %d of %s is not a SHA-256 and a file name", n, file)
		}
		if out[name] != "" {
			return nil, fmt.Errorf("line %d of %s names a file twice", n, file)
		}
		out[name] = strings.ToLower(hash)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s is empty", file)
	}
	return out, nil
}

// Comparison names the files that are not what was approved.
type Comparison struct {
	By      string   `json:"by"` // list or signature
	Checked int      `json:"files_checked"`
	Changed []string `json:"changed"`
	Missing []string `json:"missing"`
	Extra   []string `json:"extra"`
}

func (c Comparison) Same() bool { return len(c.Changed)+len(c.Missing)+len(c.Extra) == 0 }

func Compare(approved, found map[string]string) Comparison {
	c := Comparison{Checked: len(found), Changed: []string{}, Missing: []string{}, Extra: []string{}}
	for _, name := range slices.Sorted(maps.Keys(approved)) {
		switch hash, ok := found[name]; {
		case !ok:
			c.Missing = append(c.Missing, printable(name))
		case hash != approved[name]:
			c.Changed = append(c.Changed, printable(name))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if _, ok := approved[name]; !ok {
			c.Extra = append(c.Extra, printable(name))
		}
	}
	return c
}

var (
	ErrSignature  = errors.New("the signature was not made with this key, or the signed text was changed")
	ErrNoKeyForIt = errors.New("the signature was made without a key file (Sigstore sign-in); this is not supported")
)

const (
	signedType      = "https://model_signing/signature/v1.0"
	signedStatement = "https://in-toto.io/Statement/v1"
	signedPayload   = "application/vnd.in-toto+json"
	maxSignature    = 32 << 20
)

// SignedFiles reads a signature of the OpenSSF model signing tool and gives the
// hashes in it, after it has checked the signature with one of the keys. ignore
// are the paths that the signer left out.
func SignedFiles(file string, keys []crypto.PublicKey) (signed map[string]string, ignore []string, err error) {
	raw, err := dsse.ReadFile(file, maxSignature)
	if err != nil {
		return nil, nil, err
	}
	var bundle struct {
		Material map[string]json.RawMessage `json:"verificationMaterial"`
		Envelope json.RawMessage            `json:"dsseEnvelope"`
	}
	if json.Unmarshal(raw, &bundle) != nil || len(bundle.Envelope) == 0 {
		return nil, nil, errors.New("this is not a signature of the OpenSSF model signing tool")
	}
	if bundle.Material["certificate"] != nil || bundle.Material["x509CertificateChain"] != nil {
		return nil, nil, ErrNoKeyForIt
	}
	envelope, err := dsse.Parse(bundle.Envelope)
	if err != nil {
		return nil, nil, err
	}
	if err := envelope.Verify(keys); err != nil {
		return nil, nil, ErrSignature
	}
	var statement struct {
		Type      string `json:"_type"`
		Predicate string `json:"predicateType"`
		Subject   []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Body struct {
			Serialization struct {
				Method      string   `json:"method"`
				HashType    string   `json:"hash_type"`
				IgnorePaths []string `json:"ignore_paths"`
			} `json:"serialization"`
			Resources []struct {
				Name, Algorithm, Digest string
			} `json:"resources"`
		} `json:"predicate"`
	}
	if envelope.PayloadType != signedPayload || json.Unmarshal(envelope.Payload, &statement) != nil ||
		statement.Type != signedStatement || len(statement.Subject) != 1 || len(statement.Body.Resources) == 0 {
		return nil, nil, errors.New("the signed text is not a list of model files")
	}
	if statement.Predicate != signedType {
		return nil, nil, fmt.Errorf("the signature has the form %s, which is not read here", printable(statement.Predicate))
	}
	if form := statement.Body.Serialization; form.Method != "files" || form.HashType != "sha256" {
		return nil, nil, fmt.Errorf("the signature covers %s with %s; only whole files with sha256 are read here", printable(form.Method), printable(form.HashType))
	}
	signed = map[string]string{}
	all := sha256.New()
	for _, r := range statement.Body.Resources {
		digest, err := hex.DecodeString(r.Digest)
		if err != nil || len(digest) != sha256.Size || r.Algorithm != "sha256" || r.Name == "" || signed[r.Name] != "" {
			return nil, nil, errors.New("an entry of the signed list is not valid")
		}
		all.Write(digest)
		signed[r.Name] = strings.ToLower(r.Digest)
	}
	if hex.EncodeToString(all.Sum(nil)) != statement.Subject[0].Digest["sha256"] {
		return nil, nil, errors.New("the signed list does not belong to its own summary")
	}
	return signed, statement.Body.Serialization.IgnorePaths, nil
}

// Without removes the files that the signer left out on purpose.
func Without(found map[string]string, ignore []string) {
	for name := range found {
		for _, p := range ignore {
			p = path.Clean(filepath.ToSlash(p))
			if p != "." && (name == p || strings.HasPrefix(name, p+"/")) {
				delete(found, name)
			}
		}
	}
}
