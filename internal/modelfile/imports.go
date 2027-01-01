package modelfile

import (
	"strings"
	"unicode"
)

// The lists below come from the documentation of Python and of the libraries:
// what each function does, and which ones a library needs to open its own files.

const (
	runsCode   = "runs programs or code"
	files      = "reads, writes or deletes files"
	network    = "opens network connections"
	loadsMore  = "loads other code or other files that can hold code"
	changesApp = "changes the running program"
)

// riskyModules: every name in them counts, unless harmlessNames lists it.
var riskyModules = map[string]string{
	"os": runsCode, "posix": runsCode, "nt": runsCode, "subprocess": runsCode, "_posixsubprocess": runsCode,
	"pty": runsCode, "popen2": runsCode, "platform": runsCode, "webbrowser": runsCode, "antigravity": runsCode,
	"code": runsCode, "codeop": runsCode, "runpy": runsCode, "bdb": runsCode, "pdb": runsCode, "profile": runsCode,
	"cProfile": runsCode, "timeit": runsCode, "trace": runsCode, "doctest": runsCode, "pydoc": runsCode,
	"idlelib": runsCode, "distutils": runsCode, "setuptools": runsCode, "pip": runsCode, "ensurepip": runsCode,
	"venv": runsCode, "asyncio": runsCode, "multiprocessing": runsCode, "ctypes": runsCode, "_ctypes": runsCode,
	"cffi": runsCode, "marshal": runsCode, "atexit": runsCode, "signal": runsCode, "_aix_support": runsCode,
	"_osx_support": runsCode, "lib2to3": runsCode, "test.support": runsCode, "test.support.script_helper": runsCode, "IPython": runsCode, "pexpect": runsCode,
	"paramiko": runsCode, "fabric": runsCode, "invoke": runsCode, "plumbum": runsCode, "sh": runsCode, "git": runsCode,
	"numexpr": runsCode, "cython": runsCode, "Cython": runsCode, "numba": runsCode, "psutil": runsCode,
	"numpy.testing": runsCode, "numpy.f2py": runsCode, "numpy.distutils": runsCode, "numpy.ctypeslib": loadsMore,
	"torch.testing": runsCode, "torch.package": loadsMore, "torch.hub": loadsMore, "torch.utils.cpp_extension": runsCode,
	"torch.utils.collect_env": runsCode, "torch.utils.bottleneck": runsCode, "torch.utils.model_zoo": loadsMore,
	"torch.distributed.launch": runsCode, "torch.distributed.run": runsCode, "sklearn.utils._testing": runsCode,
	"importlib": loadsMore, "imp": loadsMore, "pkgutil": loadsMore, "zipimport": loadsMore, "pickle": loadsMore,
	"_pickle": loadsMore, "shelve": loadsMore, "yaml": loadsMore, "pandas.io": loadsMore, "winreg": changesApp,
	"sys": changesApp, "site": changesApp, "gc": changesApp, "logging.config": loadsMore, "msvcrt": runsCode,
	"shutil": files, "tempfile": files, "zipfile": files, "tarfile": files, "fileinput": files, "linecache": files,
	"glob": files, "sqlite3": files, "mmap": files, "dbm": files,
	"socket": network, "_socket": network, "socketserver": network, "ssl": network, "http": network, "urllib": network,
	"ftplib": network, "telnetlib": network, "smtplib": network, "poplib": network, "imaplib": network, "nntplib": network,
	"xmlrpc": network, "requests": network, "urllib3": network, "httpx": network, "aiohttp": network, "pycurl": network,
	"websocket": network, "websockets": network, "boto3": network,
}

// packages have modules inside. "code.model" is no part of Python's "code": it
// is a folder somebody called so.
var packages = nameList("importlib multiprocessing asyncio ctypes cffi http urllib xmlrpc distutils setuptools pip ensurepip idlelib lib2to3 " +
	"IPython paramiko plumbum pexpect numexpr cython Cython numba psutil numpy.testing numpy.f2py numpy.distutils torch.testing torch.package " +
	"torch.hub torch.utils.bottleneck sklearn.utils._testing yaml pandas.io sqlite3 dbm requests urllib3 httpx aiohttp websockets boto3")

func nameList(names string) map[string]bool {
	set := map[string]bool{}
	for name := range strings.FieldsSeq(names) {
		set[name] = true
	}
	return set
}

// riskyNames count in every module, because they are the same function there.
var riskyNames = map[string]string{
	"eval": runsCode, "exec": runsCode, "execfile": runsCode, "system": runsCode, "popen": runsCode, "Popen": runsCode,
	"check_output": runsCode, "check_call": runsCode, "getoutput": runsCode, "getstatusoutput": runsCode,
	"runstring": runsCode, "__import__": loadsMore, "import_module": loadsMore, "load_module": loadsMore,
	"__globals__": changesApp, "__builtins__": changesApp, "__subclasses__": changesApp, "__code__": runsCode,
	"__getattribute__": changesApp, "__mro__": changesApp, "__bases__": changesApp,
}

var riskyFunctions = map[string]string{
	"builtins.compile": runsCode, "builtins.breakpoint": runsCode, "builtins.open": files, "io.open": files,
	"io.FileIO": files, "io.open_code": files, "_io.open": files, "_io.FileIO": files, "codecs.open": files,
	"pathlib.Path.write_text": files, "pathlib.Path.unlink": files,
	"builtins.input": changesApp, "builtins.setattr": changesApp, "builtins.delattr": changesApp,
	"builtins.globals": changesApp, "builtins.locals": changesApp, "builtins.vars": changesApp,
	"builtins.exit": changesApp, "builtins.quit": changesApp,
	"operator.methodcaller": runsCode, "operator.attrgetter": changesApp,
	"numpy.load": loadsMore, "numpy.fromfile": files, "numpy.save": files, "numpy.savez": files, "numpy.savetxt": files,
	"numpy.savez_compressed": files, "numpy.fromregex": files, "numpy.loadtxt": files, "numpy.genfromtxt": files, "numpy.memmap": files, "numpy.DataSource": files,
	"torch.load": loadsMore, "torch.save": files, "torch.compile": runsCode, "torch.from_file": files,
	"torch.serialization.load": loadsMore, "torch.serialization.save": files,
	"torch.jit.load": loadsMore, "torch.jit._serialization.load": loadsMore, "torch._dynamo.guard.GuardBuilder.get": runsCode,
	"joblib.load": loadsMore, "joblib.numpy_pickle.load": loadsMore, "joblib.dump": files,
	"dill.load": loadsMore, "dill.loads": loadsMore, "dill._dill.load": loadsMore, "dill._dill.loads": loadsMore,
	"cloudpickle.load": loadsMore, "cloudpickle.loads": loadsMore,
	"cloudpickle.cloudpickle.subimport": loadsMore, "pandas.read_pickle": loadsMore, "pandas.eval": runsCode,
	"keras.models.load_model": loadsMore, "keras.utils.get_file": network, "tensorflow.keras.models.load_model": loadsMore,
	"sklearn.datasets.load_files": files, "scipy.io.loadmat": files,
}

// codeCarriers rebuild a Python function whose code is in the file. It runs
// when the model is used. Notebook models are often saved that way.
var codeCarriers = []string{
	"types.CodeType", "types.FunctionType", "types.LambdaType", "types.new_class", "builtins.type",
	"cloudpickle.", "joblib.externals.cloudpickle.", "ray.cloudpickle.", "pyspark.cloudpickle.", "dill.",
}

func carriesCode(full string) bool {
	for _, c := range codeCarriers {
		if full == c || strings.HasSuffix(c, ".") && strings.HasPrefix(full, c) {
			return true
		}
	}
	return false
}

// harmlessNames build values and do nothing else.
var harmlessNames = nameSet(`
builtins: set frozenset list dict tuple int float complex str bytes bytearray bool slice range object getattr NoneType Ellipsis NotImplemented reversed enumerate zip
collections: OrderedDict defaultdict deque Counter ChainMap UserDict UserList
copyreg: _reconstructor __newobj__ __newobj_ex__
_codecs: encode
datetime: datetime date time timedelta timezone
decimal: Decimal Context
fractions: Fraction
uuid: UUID SafeUUID
pathlib: Path PosixPath WindowsPath PurePath PurePosixPath PureWindowsPath
pathlib._local: Path PosixPath WindowsPath PurePath PurePosixPath PureWindowsPath
argparse: Namespace
types: SimpleNamespace NoneType
random: Random
re: _compile compile
array: array _array_reconstructor
zoneinfo: ZoneInfo ZoneInfo._unpickle
logging: getLogger
typing: Any Optional Union
io: BytesIO StringIO
_io: BytesIO StringIO
functools: partial
operator: itemgetter add sub mul truediv neg pos abs pow eq ne lt le gt ge and_ or_ not_ contains getitem
os: PathLike
signal: Signals
numpy.core.multiarray: _reconstruct scalar
numpy._core.multiarray: _reconstruct scalar
numpy.core.numeric: _frombuffer
numpy._core.numeric: _frombuffer
numpy.core: _ufunc_reconstruct _DType_reconstruct
numpy._core: _ufunc_reconstruct _DType_reconstruct
numpy.ma.core: _mareconstruct MaskedArray
numpy.random._pickle: __randomstate_ctor __generator_ctor __bit_generator_ctor
numpy.random: RandomState Generator
numpy.random.mtrand: RandomState
numpy.random._generator: Generator
numpy.random.bit_generator: SeedSequence _unpickle
numpy.random._mt19937: MT19937
numpy.random._pcg64: PCG64 PCG64DXSM
numpy.random._philox: Philox
numpy.random._sfc64: SFC64
torch: Tensor Size device Generator float16 float32 float64 bfloat16 half float double int8 int16 int32 int64 uint8 bool long int short complex64 complex128 qint8 quint8 qint32 strided sparse_coo channels_last contiguous_format preserve_format per_tensor_affine per_channel_affine
torch._utils: _rebuild_tensor _rebuild_tensor_v2 _rebuild_tensor_v3 _rebuild_parameter _rebuild_parameter_with_state _rebuild_qtensor _rebuild_sparse_tensor _rebuild_device_tensor_from_numpy _rebuild_device_tensor_from_cpu_tensor _rebuild_meta_tensor_no_storage _rebuild_wrapper_subclass _rebuild_nested_tensor _rebuild_xla_tensor
torch._tensor: Tensor _rebuild_from_type_v2
torch.nn.parameter: Parameter Buffer UninitializedParameter
torch.serialization: _get_layout _get_dtype_from_pickle_storage_type
torch.storage: _load_from_bytes TypedStorage UntypedStorage _LegacyStorage
torch.torch_version: TorchVersion
torch.jit._pickle: build_intlist build_tensorlist build_doublelist build_boollist build_tensor_from_id restore_type_tag
pandas._libs.internals: _unpickle_block
pandas.core.indexes.base: _new_Index
pandas._libs.tslibs.timestamps: _unpickle_timestamp
pandas._libs.tslibs.timedeltas: _timedelta_unpickle
sklearn.neighbors._kd_tree: newObj
sklearn.neighbors._ball_tree: newObj
sklearn.metrics._dist_metrics: newObj
scipy.stats._distn_infrastructure: rv_frozen
joblib.numpy_pickle: NumpyArrayWrapper NDArrayWrapper ZNDArrayWrapper
xgboost.core: Booster
lightgbm.basic: Booster
`)

func nameSet(list string) map[string]bool {
	set := map[string]bool{}
	for line := range strings.Lines(strings.TrimSpace(list)) {
		module, names, _ := strings.Cut(strings.TrimSpace(line), ": ")
		for name := range strings.FieldsSeq(names) {
			set[module+"."+name] = true
		}
	}
	return set
}

// classLibraries hold plain classes: names with a capital letter in them only
// keep settings and numbers.
var classLibraries = []string{
	"sklearn", "scipy.sparse", "scipy.stats", "scipy.interpolate", "scipy.spatial", "pandas.core", "pandas._libs",
	"torch.nn", "torch.optim", "torch.ao", "torch.quantization", "torch.distributions", "torch.utils.data",
	"torch._C", "torch.cuda", "torch.distributed.fsdp", "torchvision.models", "torchvision.ops", "torchvision.transforms",
	"torchaudio.models", "timm", "transformers", "accelerate", "peft", "diffusers", "sentence_transformers.models",
	"pytorch_lightning", "lightning", "lightning_fabric", "lightning_utilities", "omegaconf", "numpy.dtypes", "numpy.rec",
	"xgboost", "lightgbm", "catboost", "joblib.numpy_pickle", "tokenizers", "imblearn", "statsmodels", "skops",
}

// functionLibraries hold functions that only calculate.
var functionLibraries = []string{
	"torch.nn.functional", "torch.nn.init", "torch._C._nn", "scipy.special", "scipy.sparse", "scipy.stats", "scipy.spatial",
	"sklearn.metrics", "sklearn.feature_selection", "sklearn._loss", "sklearn.gaussian_process", "sklearn.tree", "sklearn.ensemble",
	"math", "cmath", "itertools", "numbers", "statistics", "pandas._libs", "numpy.core._multiarray_umath", "numpy._core._multiarray_umath",
}

var oldModules = map[string]string{
	"__builtin__": "builtins", "copy_reg": "copyreg", "cPickle": "pickle", "commands": "subprocess", "urllib2": "urllib.request",
	"httplib": "http.client", "Queue": "queue", "SocketServer": "socketserver", "StringIO": "io", "cStringIO": "io",
	"exceptions": "builtins", "itertools": "itertools", "_winreg": "winreg", "dummy_thread": "_dummy_thread",
	"UserDict": "collections", "whichdb": "dbm",
}

// modernName maps modules of Python 2 as Python 3 does.
func modernName(module, name string) string {
	if modern, ok := oldModules[module]; ok {
		return modern
	}
	return module
}

// shortNames are what most programs call these libraries.
var shortNames = map[string]string{"np": "numpy", "pd": "pandas"}

// judgeImport says what a function can do. Review with no reason means that it
// is not known here. Python follows every point in a name, so "numpy" with the
// name "ctypeslib.load_library" is the same as "numpy.ctypeslib" with the name
// "load_library".
func judgeImport(module, name string) (Level, string) {
	if harmlessNames[module+"."+name] {
		return Note, ""
	}
	level, why := judgeName(module, name)
	parts := strings.Split(name, ".")
	if len(parts) > 64 {
		return max(level, Review), why
	}
	for i := 1; i < len(parts) && level < Danger; i++ {
		rest := strings.Join(parts[i:], ".")
		if l, w := judgeName(module+"."+strings.Join(parts[:i], "."), rest); l == Danger {
			level, why = l, w
		}
		// A module also has the modules that it uses: "np.load".
		library := parts[i-1]
		if full, ok := shortNames[library]; ok {
			library = full
		}
		if w := riskyFunctions[library+"."+rest]; w != "" {
			level, why = Danger, w
		} else if top := library + "." + parts[i]; packages[top] && len(parts) > i+1 {
			level, why = Danger, riskyModules[top]
		}
	}
	return level, why
}

func judgeName(module, name string) (Level, string) {
	full := module + "." + name
	if why := riskyFunctions[full]; why != "" {
		return Danger, why
	}
	// "torch.serialization" with the name "os.system" reaches the same function.
	parts := strings.Split(name, ".")
	for i, part := range parts {
		// "eval" of a class is something else: a network has one too.
		if why := riskyNames[part]; why != "" && (part != "eval" && part != "exec" || len(parts) == 1 && module != "") {
			return Danger, why
		}
		switch part {
		case "os", "posix", "nt", "subprocess", "sys", "builtins", "__builtin__", "importlib", "shutil", "socket", "ctypes", "runpy", "pty", "pickle":
			if i < len(parts)-1 || module != "builtins" {
				return Danger, riskyModules[modernName(part, "")] + riskyBuiltins(part)
			}
		}
	}
	for top := module; top != ""; top = parentOf(top) {
		if why := riskyModules[top]; why != "" && (top == module || packages[top]) {
			if full == "urllib.parse" || strings.HasPrefix(full, "urllib.parse.") {
				return Note, ""
			}
			return Danger, why
		}
	}
	if carriesCode(full) {
		return Review, "rebuilds Python code that is written in the file and runs when the model is used"
	}
	last := strings.TrimLeft(parts[len(parts)-1], "_")
	class := last != "" && unicode.IsUpper(rune(last[0]))
	inClass := true // every part before the last one is a class
	for _, part := range parts[:len(parts)-1] {
		part = strings.TrimLeft(part, "_")
		inClass = inClass && len(part) > 2 && unicode.IsUpper(rune(part[0]))
	}
	hidden := !inClass || strings.Contains(full, "testing") || strings.Contains(full, ".tests.") || strings.HasPrefix(parts[len(parts)-1], "__") && !strings.HasPrefix(name, "__pyx_unpickle_")
	switch {
	case hidden:
	case strings.HasPrefix(name, "__pyx_unpickle_") && within(module, classLibraries),
		class && within(module, classLibraries), within(module, functionLibraries),
		module == "numpy", // what reads files is in riskyFunctions
		module == "torch" && (strings.HasSuffix(name, "Storage") || strings.HasSuffix(name, "Tensor")),
		module == "builtins" && class && (strings.HasSuffix(name, "Error") || strings.HasSuffix(name, "Exception") || strings.HasSuffix(name, "Warning")),
		module == "collections.abc":
		return Note, ""
	}
	return Review, ""
}

func riskyBuiltins(part string) string {
	if part == "builtins" || part == "__builtin__" {
		return runsCode
	}
	return ""
}

func parentOf(module string) string {
	i := strings.LastIndexByte(module, '.')
	return module[:max(i, 0)]
}

func within(module string, libraries []string) bool {
	for _, l := range libraries {
		if module == l || strings.HasPrefix(module, l+".") {
			return true
		}
	}
	return false
}
