package exposure

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// ReadPipReport reads what pip install --dry-run --report writes: the packages that it
// would install. pins are the same packages as lines for a file of constraints, so
// that the real run takes these versions.
func ReadPipReport(raw []byte) (p *Project, pins []string, err error) {
	var doc struct {
		Version string `json:"version"`
		Install []struct {
			Metadata struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"metadata"`
			Download struct {
				URL string          `json:"url"`
				Dir json.RawMessage `json:"dir_info"`
			} `json:"download_info"`
			Direct    bool `json:"is_direct"`
			Requested bool `json:"requested"`
		} `json:"install"`
	}
	if int64(len(raw)) > MaxDocument || decodeOne(raw, &doc) != nil || doc.Version == "" {
		return nil, nil, errors.New("the report of pip cannot be read")
	}
	const file = "the plan of pip"
	p = &Project{Name: file, Unchecked: []Unchecked{}}
	v := &inventory{anyRegistry: true}
	for _, i := range doc.Install {
		from, err := url.Parse(i.Download.URL)
		if err != nil {
			v.skipped++
			continue
		}
		if i.Direct {
			if from.Scheme != "file" || len(i.Download.Dir) == 0 { // a folder is your own source
				v.unsupported++
			}
			continue
		}
		f := facts{}
		if from.Host != "files.pythonhosted.org" {
			f.registry = clean(from.Host, 128)
			if f.registry == "" {
				f.registry = "a folder"
			}
		}
		c := Component{Scope: "pypi", Name: packageName("pypi", i.Metadata.Name), Version: i.Metadata.Version}
		v.addWith(c, f)
		if token(c.Name, 256) && token(c.Version, 256) && !strings.ContainsAny(c.Version, " ;#\\") {
			pins = append(pins, c.Name+"=="+c.Version)
		}
		if i.Requested {
			p.direct(file, "pypi", c.Name)
		}
	}
	if err := v.finish(); err != nil {
		return nil, nil, err
	}
	p.add(file, "pip", v)
	return p, pins, p.finish()
}
