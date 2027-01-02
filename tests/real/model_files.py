"""Model files: made by the real libraries, and a few small public models.

The planted files would only print a word, and they are never opened here. The
public models are read by 1-SEC only, never loaded. The values that each file
should give are written down before the run.

Needs: tests/real/model-requirements.txt, openssl, ONESEC_BIN, MODELS, a folder
with the public models, OLD_TORCH, a folder with a PyTorch that can still write
TorchScript (2.16 cannot), and TF_PYTHON, a Python with TensorFlow.
"""
import base64
import json
import os
import pickle
import shutil
import sys
import tempfile

os.environ["KERAS_BACKEND"] = "torch"

import gguf
import h5py
import joblib
import keras
import numpy as np
import onnx
import torch
from onnx import TensorProto, helper
from safetensors.numpy import save_file
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.svm import SVC

from lib import BIN, Engine, check, kinds, run_row, sh, wait

ROW = "MODELS"
WORK = tempfile.mkdtemp(prefix="models-")
WORD = "print('hello')"


class Planted:
    """Opening it would print a word. Nothing opens it."""

    def __init__(self, function, *args):
        self.call = function, args

    def __reduce__(self):
        return self.call


def path(*names):
    full = os.path.join(WORK, *names)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    return full


def scan(target, *options):
    done = sh(BIN, "scan", "model", target, "--json", *options, check_exit=False)
    if done.returncode == 2:
        raise RuntimeError(done.stderr[-500:])
    return json.loads(done.stdout), done.returncode


def texts(result):
    return "; ".join(f["what"] for one in result["files"] for f in one.get("findings") or [])[:400]


def expect(name, target, verdict, form=None):
    result, code = scan(target)
    seen = result["files"][0]["format"] if result["files"] else "none"
    want_code = {"clean": 0, "dangerous": 1}.get(verdict, 3)
    check(name, result["verdict"] == verdict and code == want_code and (form is None or seen.startswith(form)),
          f"{result['verdict']} ({seen}), exit {code}. {texts(result)}")


def from_libraries():
    net = torch.nn.Sequential(torch.nn.Linear(4, 8), torch.nn.BatchNorm1d(8), torch.nn.ReLU(), torch.nn.Linear(8, 2))
    training = {"model": net.state_dict(), "optimizer": torch.optim.AdamW(net.parameters()).state_dict(), "epoch": 3, "reduce_mean": 0.5}
    torch.save(net.state_dict(), path("state.pt"))
    torch.save(training, path("training.ckpt"))
    torch.save(net, path("whole.pt"))
    torch.save(net.state_dict(), path("old.pt"), _use_new_zipfile_serialization=False)
    for name in ("state.pt", "training.ckpt", "whole.pt", "old.pt"):
        expect(f"PyTorch {name}", path(name), "clean", "pytorch")
    sh(sys.executable, "-c", "import sys, torch; net = torch.nn.Sequential(torch.nn.Linear(4, 8), torch.nn.ReLU()).eval(); "
       "torch.jit.save(torch.jit.trace(net, torch.zeros(1, 4)), sys.argv[1])", path("traced.pt"),
       env={**os.environ, "PYTHONPATH": os.environ["OLD_TORCH"]})
    expect("TorchScript", path("traced.pt"), "not_fully_read", "torchscript")

    save_file({"a": np.ones((3, 3), np.float32), "b": np.zeros(5, np.int64)}, path("m.safetensors"), {"format": "pt"})
    expect("safetensors", path("m.safetensors"), "clean", "safetensors")
    with open(path("m.safetensors"), "rb") as f, open(path("cut.safetensors"), "wb") as out:
        out.write(f.read()[:-7])
    expect("safetensors without its end", path("cut.safetensors"), "review", "safetensors")

    x, y = np.random.default_rng(1).random((60, 4)), np.arange(60) % 3
    words = [f"text {i % 7} about thing {i % 5}" for i in range(60)]
    fitted = {
        "forest": RandomForestClassifier(5).fit(x, y),
        "svc": SVC().fit(x, y),
        "text": make_pipeline(TfidfVectorizer(), LogisticRegression()).fit(words, y),
    }
    for name, model in fitted.items():
        joblib.dump(model, path(name + ".joblib"))
        expect(f"scikit-learn {name}", path(name + ".joblib"), "clean", "pickle")
        for protocol in (2, 4, 5):
            with open(path(f"{name}-{protocol}.pkl"), "wb") as f:
                pickle.dump(model, f, protocol)
            expect(f"scikit-learn {name}, protocol {protocol}", path(f"{name}-{protocol}.pkl"), "clean", "pickle")
    for packing in ("zlib", "gzip", "bz2", "lzma", "xz"):
        joblib.dump(fitted["forest"], path(f"forest.joblib.{packing}"), compress=(packing, 3))
        expect(f"joblib packed with {packing}", path(f"forest.joblib.{packing}"), "clean", "pickle")

    np.save(path("a.npy"), x)
    np.savez_compressed(path("a.npz"), x=x, y=y)
    expect("NumPy .npy", path("a.npy"), "clean", "numpy")
    expect("NumPy .npz", path("a.npz"), "clean", "numpy")

    model = keras.Sequential([keras.layers.Input((4,)), keras.layers.Dense(8, activation="relu"), keras.layers.Dropout(0.1), keras.layers.Dense(2, activation="softmax")])
    model.compile("adam", "sparse_categorical_crossentropy")
    model.save(path("m.keras"))
    model.save(path("m.h5"))
    expect("Keras .keras", path("m.keras"), "clean", "keras")
    expect("Keras HDF5", path("m.h5"), "clean", "hdf5")
    with h5py.File(path("plain.h5"), "w") as f:
        f["numbers"] = x
    expect("HDF5 that is no Keras model", path("plain.h5"), "not_fully_read", "hdf5")

    chat = "{% for m in messages %}<|{{ m['role'] }}|>{{ m['content'] }}{% endfor %}"
    write_gguf("m.gguf", chat)
    expect("GGUF", path("m.gguf"), "clean", "gguf")

    tensor = onnx.numpy_helper.from_array(np.ones((2, 2), np.float32), "w")
    graph = helper.make_graph([helper.make_node("MatMul", ["x", "w"], ["y"])], "g",
                              [helper.make_tensor_value_info("x", TensorProto.FLOAT, [1, 2])],
                              [helper.make_tensor_value_info("y", TensorProto.FLOAT, [1, 2])], [tensor])
    onnx.save(helper.make_model(graph), path("m.onnx"))
    expect("ONNX", path("m.onnx"), "clean", "onnx")
    outside = helper.make_model(graph)
    weights = outside.graph.initializer[0]
    weights.ClearField("raw_data")
    weights.data_location = TensorProto.EXTERNAL
    entry = weights.external_data.add()
    entry.key, entry.value = "location", "../../../etc/hostname"
    with open(path("outside.onnx"), "wb") as f:
        f.write(outside.SerializeToString())
    expect("ONNX with weights outside its folder", path("outside.onnx"), "dangerous", "onnx")


def write_gguf(name, template):
    w = gguf.GGUFWriter(path(name), "llama")
    w.add_name("small")
    w.add_chat_template(template)
    w.add_tensor("token_embd.weight", np.ones((4, 4), np.float32))
    w.write_header_to_file()
    w.write_kv_data_to_file()
    w.write_tensors_to_file()
    w.close()


def planted():
    for protocol in range(6):
        for name, function in (("exec", exec), ("eval", eval), ("print", print)):
            with open(path(f"planted-{name}-{protocol}.pkl"), "wb") as f:
                pickle.dump({"weights": [1.0, 2.0], "extra": Planted(function, WORD)}, f, protocol)
            # print itself does no harm, but no model needs it.
            expect(f"planted {name}, protocol {protocol}", path(f"planted-{name}-{protocol}.pkl"), "review" if name == "print" else "dangerous", "pickle")
    torch.save({"w": torch.ones(2), "extra": Planted(exec, WORD)}, path("planted.pt"))
    torch.save({"w": torch.ones(2), "extra": Planted(exec, WORD)}, path("planted-old.pt"), _use_new_zipfile_serialization=False)
    joblib.dump([np.ones(5), Planted(exec, WORD)], path("planted.joblib"))
    joblib.dump([np.ones(5), Planted(exec, WORD)], path("planted.joblib.gz"), compress=("gzip", 3))
    joblib.dump([np.ones(5), Planted(exec, WORD)], path("planted.joblib.xz"), compress=("xz", 3))
    np.save(path("planted.npy"), np.array([Planted(exec, WORD)], object), allow_pickle=True)
    for name in ("planted.pt", "planted-old.pt", "planted.joblib", "planted.joblib.gz", "planted.joblib.xz", "planted.npy"):
        expect(name, path(name), "dangerous")
    layer = keras.Sequential([keras.layers.Input((4,)), keras.layers.Lambda(lambda x: x * 2)])
    for name in ("lambda.keras", "lambda.h5"):
        layer.save(path(name))
        expect(f"Keras Lambda in {name}", path(name), "dangerous")
    write_gguf("template.gguf", "{{ messages.__class__.__init__.__globals__['x'] }}")
    expect("GGUF with a template that reaches into Python", path("template.gguf"), "dangerous", "gguf")


def tensorflow():
    """Models that the real TensorFlow wrote. What they hold is read back with its own classes."""
    root = os.path.dirname(path("tf", "x"))
    sh(os.environ["TF_PYTHON"], os.path.join(os.path.dirname(os.path.abspath(__file__)), "make_tensorflow.py"), root,
       env={**os.environ, "KERAS_BACKEND": "tensorflow", "CUDA_VISIBLE_DEVICES": "-1", "TF_CPP_MIN_LOG_LEVEL": "3"})
    with open(path("tf", "told.json")) as f:
        told = json.load(f)
    steps = told["operations"]
    wanted = {"python": "EagerPyFunc", "numpy": "PyFunc", "write": "WriteFile", "read": "ReadFile", "print": "PrintV2", "records": "TFRecordDataset"}
    for name in ("plain", "keras"):
        check(f"TensorFlow {name}: the model has real steps", len(steps[name]) > 10 and "SaveV2" in steps[name], len(steps[name]))
        expect(f"TensorFlow {name}", path("tf", name), "clean", "tensorflow")
    for name, operation in wanted.items():
        result, _ = scan(path("tf", name))
        check(f"TensorFlow planted {name}", operation in steps[name] and result["verdict"] == "review" and f"the operation {operation}," in texts(result), texts(result))
    expect("TensorFlow frozen graph", path("tf", "frozen.pb"), "clean", "tensorflow")
    expect("TensorFlow frozen graph that writes a file", path("tf", "frozen-write.pb"), "review", "tensorflow")
    expect("TensorFlow step of another library", path("tf", "own"), "review", "tensorflow")
    expect("TensorFlow file outside the folder", path("tf", "outside"), "dangerous", "tensorflow")
    expect("TensorFlow in text form", path("tf", "text"), "not_fully_read", "tensorflow")
    expect("Keras layers next to a TensorFlow model", path("tf", "layers"), "clean", "tensorflow")
    expect("Keras Lambda next to a TensorFlow model", path("tf", "layers-lambda"), "dangerous", "tensorflow")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../internal/modelfile/tensorflow_operations.txt")) as f:
        known = set(f.read().split())
    missing = [n for n in told["registered"] if n not in known]
    check("every operation of the real TensorFlow is known", len(told["registered"]) > 1200 and not missing, f"{len(told['registered'])} names, missing: {missing[:20]}")


def signatures():
    folder = os.path.dirname(path("signed", "x"))
    shutil.copy(path("m.safetensors"), folder)
    with open(path("signed", "config.json"), "w") as f:
        f.write('{"model_type": "small"}')
    for name in ("ours", "other"):
        sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path(name + ".key"))
        sh("openssl", "ec", "-in", path(name + ".key"), "-pubout", "-out", path(name + ".pub"))
    signature = path("model.sig")
    sh("model_signing", "sign", "key", folder, "--private_key", path("ours.key"), "--signature", signature)
    options = ("--signature", signature, "--key")
    result, code = scan(folder, *options, path("ours.pub"))
    check("OpenSSF signature", code == 0 and result["compared"][0]["files_checked"] == 2, result["compared"])
    wrong = sh(BIN, "scan", "model", folder, *options, path("other.pub"), check_exit=False)
    check("OpenSSF signature with another key", wrong.returncode == 2, wrong.stderr.strip()[-200:])
    with open(path("signed", "config.json"), "a") as f:
        f.write(" ")
    result, code = scan(folder, *options, path("ours.pub"))
    check("a file changed after signing", code == 1 and result["compared"][0]["changed"] == ["config.json"], result["compared"])

    listed = sh("sha256sum", "config.json", "m.safetensors", cwd=folder).stdout
    with open(path("sums"), "w") as f:
        f.write(listed)
    result, code = scan(folder, "--list", path("sums"))
    check("a list from sha256sum", code == 0, result["compared"])


def public_models():
    root = os.environ["MODELS"]
    for name, verdict, form in (
        ("bert-tiny.bin", "clean", "pytorch"),
        ("gpt2.bin", "clean", "pytorch"),
        ("gpt2.safetensors", "clean", "safetensors"),
        ("gpt2.h5", None, "hdf5"),
        ("minilm.onnx", "clean", "onnx"),
        ("wine.joblib", "clean", "pickle"),
        ("resnet/saved_model.pb", "clean", "tensorflow"),
        ("resnet/keras_metadata.pb", "clean", "tensorflow"),
        ("bert1/saved_model.pb", "clean", "tensorflow"),
        ("half_plus_two/saved_model.pb", "clean", "tensorflow"),
        ("asset/saved_model.pb", "review", "tensorflow"),  # its graph reads a file with ReadFile
        ("table/saved_model.pb", "clean", "tensorflow"),
        ("debug/saved_model_debug_info.pb", "clean", "tensorflow"),
    ):
        result, code = scan(os.path.join(root, name))
        one = result["files"][0]
        ok = one["format"].startswith(form) and (result["verdict"] == verdict or verdict is None and result["verdict"] in ("clean", "not_fully_read"))
        check(f"public model {name}", ok, f"{result['verdict']} ({one['format']}), {one['size']} bytes. {texts(result)}")


def through_the_engine():
    """Whole small files in events. A request holds at most 1 MB."""
    with Engine({"data_poisoning": {"allowed_model_formats": ["pytorch", "safetensors"]}}) as engine:
        sent = {}
        for name in ("state.pt", "m.safetensors", "planted.pt", "planted-exec-4.pkl"):
            with open(path(name), "rb") as f:
                raw = f.read()
            sent[name] = engine.send({
                "module": "external", "type": "model_download", "severity": "INFO", "summary": name,
                "raw_data": base64.b64encode(raw).decode(), "details": {"filename": name, "file_size": len(raw)}})
        for name, want in (("planted.pt", ["model_pickle_rce"]), ("planted-exec-4.pkl", ["model_not_allowed", "model_pickle_rce"]),
                           ("state.pt", []), ("m.safetensors", [])):
            wait(lambda: want and kinds(engine.alerts_for(sent[name], "data_poisoning")) == want, 20 if want else 2)
            seen = kinds(engine.alerts_for(sent[name], "data_poisoning"))
            check(f"event with {name}", seen == want, seen)
        counts = engine.evidence("data_poisoning")["model_files"]
        check("counts in the status", counts["clean"] == 2 and counts["dangerous"] == 2, counts)


def body():
    from_libraries()
    planted()
    tensorflow()
    signatures()
    public_models()
    through_the_engine()


if __name__ == "__main__":
    run_row(ROW, body)
