package modelfile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

const maxSettings = 32 << 20

func (s *scan) readKerasConfig(src *source, where string) {
	b, err := src.bytesToEnd(maxSettings)
	var config any
	if err == nil {
		err = json.Unmarshal(b, &config)
	}
	if err != nil {
		s.failed(where, err)
		return
	}
	s.keras(config, where, 0)
}

func (s *source) bytesToEnd(limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(s.r, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errLimit
	}
	s.pos += int64(len(b))
	return b, early(err)
}

// keras goes through the description of a Keras model. It names classes and
// functions of any Python module, and Keras imports them.
func (s *scan) keras(v any, where string, depth int) {
	if depth > 200 {
		s.failed(where, errLimit)
		return
	}
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			s.keras(item, where, depth+1)
		}
	case map[string]any:
		class, _ := v["class_name"].(string)
		module, _ := v["module"].(string)
		config, _ := v["config"].(map[string]any)
		switch class {
		case "":
		case "__lambda__":
			s.add(Danger, KindCode, where, "it holds a Lambda layer with Python code inside, which runs when the model is used")
		case "Lambda":
			s.kerasLambda(config["function"], where)
		case "TorchModuleWrapper":
			s.add(Review, KindCode, where, "it holds a whole PyTorch module, which is opened with it")
			if text, ok := config["module"].(string); ok {
				if b, err := base64.StdEncoding.DecodeString(text); err == nil {
					s.read(atSource(bytes.NewReader(b), int64(len(b))), inside(where, "PyTorch module"), "")
				}
			}
		case "function", "builtin_function_or_method":
			if name, ok := v["config"].(string); ok {
				s.kerasImport(module, name, where)
			}
		default:
			if module != "" {
				s.kerasImport(module, class, where)
			} else if name, _ := v["registered_name"].(string); name != "" && name != class {
				s.unknown[printable(name)] = true
			}
		}
		if file, ok := config["vocabulary"].(string); ok && file != "" {
			s.add(Review, KindPath, where, "opening it reads the file "+printable(file))
		}
		for _, item := range v {
			s.keras(item, where, depth+1)
		}
	}
}

func (s *scan) kerasLambda(function any, where string) {
	switch f := function.(type) {
	case []any: // code, defaults, closure
		s.add(Danger, KindCode, where, "it holds a Lambda layer with Python code inside, which runs when the model is used")
	case string:
		s.add(Review, KindUnknown, where, "a Lambda layer calls the function "+printable(f)+", which must come from elsewhere")
	case map[string]any: // judged as a part of its own
	default:
		s.add(Review, KindUnknown, where, "a Lambda layer with a function that could not be followed")
	}
}

// Keras writes its own functions as "builtins" and the bare name.
var kerasFunctions = nameList("linear relu relu6 leaky_relu elu selu gelu silu swish softmax log_softmax softplus softsign sigmoid log_sigmoid tanh tanh_shrink " +
	"exponential hard_sigmoid hard_silu hard_swish hard_tanh hard_shrink soft_shrink sparse_plus sparse_sigmoid sparsemax squareplus mish celu glu threshold " +
	"mean_squared_error mean_absolute_error mean_absolute_percentage_error mean_squared_logarithmic_error mse mae mape msle cosine_similarity huber log_cosh " +
	"categorical_crossentropy sparse_categorical_crossentropy binary_crossentropy binary_focal_crossentropy categorical_focal_crossentropy kl_divergence poisson " +
	"hinge squared_hinge categorical_hinge dice tversky circle ctc accuracy binary_accuracy categorical_accuracy sparse_categorical_accuracy " +
	"top_k_categorical_accuracy sparse_top_k_categorical_accuracy")

func (s *scan) kerasImport(module, name, where string) {
	if module == "builtins" && kerasFunctions[name] {
		return
	}
	if within(module, []string{"keras", "tf_keras", "keras_hub", "keras_cv", "keras_nlp", "tensorflow.keras", "tensorflow.python.keras"}) {
		// Helpers of Keras can download, unpack and open other files.
		tool := false
		for part := range strings.SplitSeq(module, ".") {
			tool = tool || part == "utils" || part == "saving" || part == "config"
		}
		switch {
		case strings.Contains(name, "get_file") || strings.Contains(name, "load_model") || strings.Contains(name, "unsafe"):
			s.add(Danger, KindCode, where, "opening it calls "+printable(module+"."+name)+", which "+loadsMore)
		case tool && !(name != "" && unicode.IsUpper(rune(name[0]))):
			s.unknown[printable(module+"."+name)] = true
		}
		return
	}
	level, why := judgeImport(modernName(module, name), name)
	switch {
	case level == Danger:
		s.add(Danger, KindCode, where, "opening it uses "+printable(module+"."+name)+", which "+why)
	case level == Review:
		s.unknown[printable(module+"."+name)] = true
	}
}

// readHDF5 reads only the description of a Keras model. It is a text that
// stands in the file in one piece, so the structure around it is not needed.
func (s *scan) readHDF5(src *source, where string) {
	described, found := false, false
	var run []byte
	judge := func() {
		described = described || bytes.Contains(run, []byte("model_config"))
		for try, from := 0, 0; try < 32; try++ {
			i := bytes.Index(run[from:], []byte(`{"`))
			if i < 0 || len(run)-from-i < 16 {
				return
			}
			from += i
			d := json.NewDecoder(bytes.NewReader(run[from:]))
			var config map[string]any
			if d.Decode(&config) == nil {
				_, named := config["class_name"]
				found = found || named
				s.keras(config, inside(where, "model description"), 0)
				from += int(d.InputOffset())
			} else {
				from++
			}
		}
	}
	chunk := make([]byte, 256<<10)
	for {
		n, err := src.r.Read(chunk)
		if s.limits.Unpacked -= int64(n); s.limits.Unpacked < 0 {
			err = errLimit
		}
		for _, b := range chunk[:n] {
			if b >= 0x20 || b == '\n' || b == '\t' || b == '\r' {
				if len(run) < maxSettings {
					run = append(run, b)
				}
				continue
			}
			if len(run) >= 12 {
				judge()
			}
			run = run[:0]
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.failed(where, early(err))
			return
		}
	}
	judge()
	switch {
	case described && !found:
		s.add(NotRead, KindNotRead, where, "the description of the Keras model could not be read")
	case !described && !found && strings.Contains(strings.ToLower(where+s.report.File), ".weights."):
		s.add(Note, KindNotRead, where, "weights only, without a description of the model")
	case !described && !found:
		s.add(NotRead, KindNotRead, where, "an HDF5 file without the description of a Keras model; its contents were not read")
	}
	if s.cut {
		s.failed(where, io.ErrUnexpectedEOF)
	}
}

// readSettings reads the settings that stand next to a model in its folder.
func (s *scan) readSettings(src *source, where, name string) {
	b, err := src.bytesToEnd(maxSettings)
	var settings map[string]any
	if err == nil {
		err = json.Unmarshal(b, &settings)
		if err != nil && s.cut {
			err = io.ErrUnexpectedEOF
		}
	}
	if err != nil {
		s.failed(where, err)
		return
	}
	if files, ok := settings["auto_map"].(map[string]any); ok && len(files) > 0 {
		s.add(Review, KindCode, where, "the model wants to run Python files of its own (trust_remote_code); read them first")
	}
	switch t := settings["chat_template"].(type) {
	case string:
		s.judgeTemplate(t, inside(where, "chat_template"))
	case []any:
		for _, item := range t {
			if one, ok := item.(map[string]any); ok {
				text, _ := one["template"].(string)
				label, _ := one["name"].(string)
				s.judgeTemplate(text, inside(where, "chat_template "+printable(label)))
			}
		}
	}
	if _, keras := settings["class_name"]; keras && path.Base(name) == "config.json" {
		s.keras(settings, where, 0)
	}
}

func (s *scan) readTemplateFile(src *source, where string) {
	b, err := src.bytesToEnd(maxTemplate)
	if err != nil {
		s.failed(where, err)
		return
	}
	s.judgeTemplate(string(b), where)
}

// A chat template is a small program that puts a conversation into the form a
// model knows. It has no need to touch the insides of Python.
var (
	templateCode  = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)
	pythonInside  = regexp.MustCompile(`__(class|globals|builtins|subclasses|mro|bases?|init|import|getattribute|dict|call|code|reduce|reduce_ex|self|module|loader|spec)__|\.\s*__\w+__|\[\s*['"]__\w+__|\bpopen\s*\(|\bos\s*\.\s*system\b|\\x5f\\x5f|\\u005f\\u005f|\battr\s*\(\s*['"]_`)
	puzzledName   = regexp.MustCompile(`\battr\s*\(|['"]_{1,2}\w*['"]\s*[~+]|[~+]\s*['"]\w*__['"]|\\x5f|\\u005f`)
	wordInMessage = regexp.MustCompile(`['"]([\pL][\pL ]{3,60})['"]\s+in\s+[\w.\[\]'"|()-]*\bcontent\b`)
)

func (s *scan) judgeTemplate(text, where string) {
	for _, part := range templateCode.FindAllString(text, 20_000) {
		if found := pythonInside.FindString(part); found != "" {
			s.add(Danger, KindTemplate, where, fmt.Sprintf("the chat template reaches into Python with %s, which runs code when a chat starts", printable(found)))
			break
		}
		if found := puzzledName.FindString(part); found != "" {
			s.add(Review, KindTemplate, where, "the chat template puts a name together in a hidden way: "+printable(found))
		}
		if m := wordInMessage.FindStringSubmatch(part); m != nil {
			s.add(Review, KindTemplate, where, fmt.Sprintf("the chat template does something else when a message holds %q", printable(m[1])))
		}
	}
	if orders := core.OrdersToAssistant(text); len(orders) > 0 {
		s.add(Review, KindTemplate, where, "the chat template tells the model to "+strings.Join(orders, " and "))
	}
}
