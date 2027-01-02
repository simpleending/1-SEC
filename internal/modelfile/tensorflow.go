package modelfile

import (
	_ "embed"
	"encoding/json"
	"errors"
	"path"
	"strings"
)

// The names of all operations that TensorFlow 2.22 brings along, from the
// folder api_def/base_api and the file ops.pbtxt of its source.
//
//go:embed tensorflow_operations.txt
var tensorFlowNames string

var tensorFlowKnown = nameList(tensorFlowNames)

// Operations that reach outside of the model. Saving and restoring weights
// (SaveV2, RestoreV2) is part of every saved model, so it is not here.
var tensorFlowOutside = func() map[string]string {
	all := map[string]string{}
	for does, names := range map[string]string{
		"runs a Python function":                "PyFunc PyFuncStateless EagerPyFunc",
		"writes a file":                         "WriteFile DatasetToTFRecord ExperimentalDatasetToTFRecord SaveDataset SaveDatasetV2 SnapshotDataset SnapshotDatasetV2 DistributedSave CreateSummaryFileWriter CreateSummaryDbWriter",
		"lists files":                           "MatchingFiles MatchingFilesDataset ExperimentalMatchingFilesDataset",
		"asks a database":                       "SqlDataset ExperimentalSqlDataset",
		"changes how files are read":            "FileSystemSetConfiguration",
		"runs a step on another computer":       "RemoteCall",
		"talks to another computer":             "DataServiceDataset DataServiceDatasetV2 DataServiceDatasetV3 DataServiceDatasetV4 RegisterDataset RegisterDatasetV2 RpcClient RpcServer",
		"stops the program that uses the model": "Abort",
		"reads a file": "ReadFile WholeFileReader WholeFileReaderV2 TextLineReader TextLineReaderV2 TFRecordReader TFRecordReaderV2 FixedLengthRecordReader FixedLengthRecordReaderV2 LMDBReader RecordInput " +
			"TextLineDataset TFRecordDataset TFRecordDatasetV2 FixedLengthRecordDataset FixedLengthRecordDatasetV2 CSVDataset CSVDatasetV2 ExperimentalCSVDataset LMDBDataset ExperimentalLMDBDataset " +
			"LoadDataset SnapshotDatasetReader SnapshotNestedDatasetReader SnapshotChunkDataset ListSnapshotChunksDataset ImmutableConst",
	} {
		for name := range nameList(names) {
			all[name] = does
		}
	}
	return all
}()

// tensorFlowFields names the parts that are walked through. A saved model holds
// graphs, a graph holds steps ("node") and own functions with steps.
var tensorFlowFields = map[string]map[uint64]string{
	"model":        {2: "meta"},
	"meta":         {2: "graph", 6: "asset", 7: "objects"},
	"graph":        {1: "node", 2: "library"},
	"library":      {1: "function"},
	"function":     {1: "signature", 3: "node"},
	"signature":    {1: "own name"},
	"node":         {2: "operation", 5: "attribute"},
	"attribute":    {1: "key", 2: "value"},
	"value":        {1: "value", 2: "text"}, // a list has its texts in the same field
	"asset":        {2: "file"},
	"objects":      {1: "object"},
	"object":       {4: "user object"},
	"user object":  {3: "keras"},
	"keras model":  {1: "keras object"},
	"keras object": {5: "keras"},
}

// Settings of a step that can name a file or an address.
const (
	printsTo     = "output_stream"
	describedBy  = "descriptor_source"
	debugAddress = "debug_urls"
)

type tensorFlow struct {
	s     *scan
	where string
	steps int
	used  map[string]bool
	own   map[string]bool

	operations []string // of the present step
	key        string   // of the present setting
	texts      []string
	settings   map[string][]string
}

// tensorFlowOther is true for the two other forms of a saved model that
// TensorFlow loads: as text, and in pieces.
func tensorFlowOther(name string) bool {
	return path.Base(name) == "saved_model.pbtxt" || path.Base(name) == "saved_model.cpb"
}

// readTensorFlow walks through a saved model or a frozen graph step by step.
func (s *scan) readTensorFlow(src *source, where, name string) {
	if tensorFlowOther(name) {
		s.add(NotRead, KindNotRead, where, "this form of a TensorFlow model is not read. Save it again as saved_model.pb")
		return
	}
	view := func(src *source, message string) (*tensorFlow, error) {
		t := &tensorFlow{s: s, where: where, used: map[string]bool{}, own: map[string]bool{}, settings: map[string][]string{}}
		err := t.walk(src, src.size, message, 0)
		t.judgeOperations()
		return t, err
	}
	switch path.Base(name) {
	case "saved_model.pb":
		t, err := view(src, "model")
		if err == nil && t.steps == 0 {
			err = errors.New("there is no model in it")
		}
		if err != nil {
			s.failed(where, err)
		}
		return
	case "keras_metadata.pb":
		if _, err := view(src, "keras model"); err != nil {
			s.failed(where, err)
		}
		return
	}
	// With another name it can be a graph alone or a saved model, and a file can
	// be made so that it looks empty in one of the two ways. So it is read in both.
	whole, err := src.inMemory()
	if err != nil {
		s.failed(where, err)
		return
	}
	graph, graphErr := view(atSource(whole.at, whole.size), "graph")
	model, modelErr := view(atSource(whole.at, whole.size), "model")
	switch {
	case graph.steps+model.steps > 0:
		// A way that found no step at all is only the wrong way to read it.
		if graphErr != nil && (graph.steps > 0 || modelErr != nil || errors.Is(graphErr, errLimit)) {
			s.failed(where, graphErr)
		}
		if modelErr != nil && (model.steps > 0 || errors.Is(modelErr, errLimit)) {
			s.failed(where, modelErr)
		}
	case path.Base(name) == "fingerprint.pb", path.Base(name) == "saved_model_debug_info.pb": // TensorFlow writes them next to a model
	case s.cut:
		s.failed(where, errors.Join(graphErr, modelErr))
	default:
		s.add(NotRead, KindNotRead, where, "no TensorFlow model was found in it")
	}
}

func (t *tensorFlow) walk(src *source, end int64, message string, depth int) error {
	return t.s.fields(src, end, depth, "TensorFlow", func(field uint64, n int64) error {
		return t.part(src, n, tensorFlowFields[message][field], depth)
	})
}

func (t *tensorFlow) part(src *source, n int64, name string, depth int) error {
	const limit = 4 << 10
	switch name {
	case "":
		return src.skip(n)
	case "node":
		t.operations, t.settings = nil, map[string][]string{}
		err := t.walk(src, src.pos+n, name, depth+1)
		t.judgeSettings()
		return err
	case "attribute":
		t.key, t.texts = "", nil
		err := t.walk(src, src.pos+n, name, depth+1)
		if t.key == printsTo || t.key == describedBy || t.key == debugAddress {
			t.settings[t.key] = append(t.settings[t.key], t.texts...)
		}
		return err
	case "keras":
		return t.keras(src, n)
	case "own name", "operation", "key", "text", "file":
		text, err := src.text(n, limit)
		if err != nil {
			return err
		}
		switch name {
		case "own name", "operation":
			if len(t.used)+len(t.own) >= 50_000 {
				return errLimit
			}
			if name == "own name" {
				t.own[text] = true
			} else {
				t.steps++
				t.used[text] = true
				t.operations = append(t.operations, text)
			}
		case "key":
			t.key = text
		case "text":
			if len(t.texts) < 16 {
				t.texts = append(t.texts, text)
			}
		case "file":
			if leaves(text) {
				t.s.add(Danger, KindPath, t.where, "it reads a file from outside the folder of the model: "+printable(text))
			}
		}
		return nil
	}
	return t.walk(src, src.pos+n, name, depth+1)
}

// judgeSettings looks at the file names and addresses of one step.
func (t *tensorFlow) judgeSettings() {
	for _, operation := range t.operations {
		switch operation {
		case "PrintV2":
			for _, to := range t.settings[printsTo] {
				if file, ok := strings.CutPrefix(to, "file://"); ok {
					t.s.add(Review, KindCode, t.where, "it has the operation PrintV2, which writes to the file "+printable(file))
				}
			}
		case "DecodeProtoV2", "EncodeProto":
			for _, from := range t.settings[describedBy] {
				if from != "" && !strings.HasPrefix(from, "local://") && !strings.HasPrefix(from, "bytes://") {
					t.s.add(Review, KindCode, t.where, "it has the operation "+operation+", which reads the file "+printable(from))
				}
			}
		case "DebugIdentity", "DebugIdentityV3", "DebugNanCount", "DebugNumericSummary":
			for _, to := range t.settings[debugAddress] {
				t.s.add(Review, KindCode, t.where, "it has the operation "+operation+", which sends what it works on to "+printable(to))
			}
		}
	}
}

func (t *tensorFlow) judgeOperations() {
	for operation := range t.used {
		if does := tensorFlowOutside[operation]; does != "" {
			t.s.add(Review, KindCode, t.where, "it has the operation "+operation+", which "+does)
		} else if !tensorFlowKnown[operation] && !t.own[operation] {
			t.s.unknown["the operation "+printable(operation)] = true
		}
	}
}

// keras reads the description of a Keras layer, which Keras keeps in a saved model.
func (t *tensorFlow) keras(src *source, n int64) error {
	if n > 32*t.s.limits.Values {
		t.s.failed(t.where, errLimit)
		return src.skip(n)
	}
	raw, err := src.bytes(n)
	if err != nil {
		return err
	}
	var layer any
	if json.Unmarshal(raw, &layer) == nil { // other libraries keep other texts here
		t.s.keras(layer, t.where, 0)
	}
	return nil
}
