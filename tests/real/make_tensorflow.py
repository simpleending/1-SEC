"""Models made by the real TensorFlow for model_files.py. The planted ones are
saved here and never loaded or run.

  python make_tensorflow.py <folder>
"""
import json
import os
import sys

import tensorflow as tf
from google.protobuf import text_format
from tensorflow.core.framework import op_def_pb2
from tensorflow.core.protobuf import saved_model_pb2
from tensorflow.python.framework import op_def_registry
from tensorflow.python.framework.convert_to_constants import convert_variables_to_constants_v2
from tensorflow.python.keras.protobuf import saved_metadata_pb2
from tensorflow.python.keras.utils import generic_utils

OUT = sys.argv[1]
SPEC = [tf.TensorSpec([None, 4], tf.float32)]


def at(name):
    return os.path.join(OUT, name)


class Plain(tf.Module):
    def __init__(self):
        self.weights = tf.Variable(tf.ones([4, 2]))
        with open(at("words.txt"), "w") as f:
            f.write("yes\nno\n")
        self.words = tf.lookup.StaticVocabularyTable(tf.lookup.TextFileInitializer(
            at("words.txt"), tf.string, tf.lookup.TextFileIndex.WHOLE_LINE, tf.int64, tf.lookup.TextFileIndex.LINE_NUMBER), 1)

    @tf.function(input_signature=SPEC)
    def __call__(self, x):
        for _ in tf.range(3):
            x = tf.nn.relu(x)
        return tf.nn.softmax(x @ self.weights)

    @tf.function(input_signature=[tf.TensorSpec([None], tf.string)])
    def look_up(self, words):
        return self.words.lookup(words)


def reaches_out(does):
    class Planted(tf.Module):
        @tf.function(input_signature=SPEC)
        def __call__(self, x):
            does(x)
            return x * 2.0
    return Planted()


def change(name, new, how):
    """The same model with one change, made with TensorFlow's own classes."""
    model = saved_model_pb2.SavedModel()
    with open(at(name + "/saved_model.pb"), "rb") as f:
        model.ParseFromString(f.read())
    how(model.meta_graphs[0])
    os.makedirs(at(new))
    with open(at(new + "/saved_model.pb"), "wb") as f:
        f.write(model.SerializeToString())


def operations(folder):
    model = saved_model_pb2.SavedModel()
    with open(os.path.join(folder, "saved_model.pb"), "rb") as f:
        model.ParseFromString(f.read())
    graph = model.meta_graphs[0].graph_def
    return sorted({n.op for n in graph.node} | {n.op for f in graph.library.function for n in f.node_def})


plain = Plain()
tf.saved_model.save(plain, at("plain"))
layers = tf.keras.Sequential([tf.keras.layers.Input((4,)), tf.keras.layers.Dense(3, activation="relu"), tf.keras.layers.Dropout(0.2), tf.keras.layers.Dense(1)])
layers.export(at("keras"))

planted = {
    "python": lambda x: tf.py_function(lambda y: y, [x], tf.float32),
    "numpy": lambda x: tf.numpy_function(lambda y: y, [x], tf.float32),
    "write": lambda x: tf.io.write_file("made-up.txt", "hello"),
    "read": lambda x: tf.io.read_file("made-up.txt"),
    "print": lambda x: tf.print("hello", output_stream="file:///tmp/made-up.txt"),
    "records": lambda x: next(iter(tf.data.TFRecordDataset(["made-up.records"]))),
}
for name, does in planted.items():
    tf.saved_model.save(reaches_out(does), at(name))

for name, source in (("frozen", plain), ("frozen-write", reaches_out(planted["write"]))):
    frozen = convert_variables_to_constants_v2(source.__call__.get_concrete_function())
    tf.io.write_graph(frozen.graph, OUT, name + ".pb", as_text=False)


def own_step(meta):
    meta.graph_def.library.function[0].node_def[0].op = "MadeUpShopStep"


def outside(meta):
    meta.asset_file_def[0].filename = "../../../etc/hostname"


change("plain", "own", own_step)
change("plain", "outside", outside)
with open(at("plain/saved_model.pb"), "rb") as f:
    text = text_format.MessageToString(saved_model_pb2.SavedModel.FromString(f.read()))
os.makedirs(at("text"))
with open(at("text/saved_model.pbtxt"), "w") as f:
    f.write(text)

# The file that Keras 2 writes next to a saved model, with and without code in it.
for name, function in (("layers", None), ("layers-lambda", lambda x: x)):
    about = {"class_name": "Dense", "config": {"name": "d", "units": 4, "activation": "relu"}}
    if function:
        about = {"class_name": "Lambda", "config": {"name": "l", "function": {"class_name": "__tuple__", "items": list(generic_utils.func_dump(function))}, "function_type": "lambda"}}
    told = saved_metadata_pb2.SavedMetadata()
    told.nodes.add(node_id=1, node_path="root.layer", identifier="_tf_keras_layer", metadata=json.dumps(about))
    os.makedirs(at(name))
    with open(at(name + "/keras_metadata.pb"), "wb") as f:
        f.write(told.SerializeToString())

names = {n for n in dir(tf.raw_ops) if not n.startswith("_")}
with open(at("told.json"), "w") as f:
    json.dump({
        "names": sorted(names), "registered": [n for n in sorted(names) if isinstance(op_def_registry.get(n), op_def_pb2.OpDef)],
        "operations": {n: operations(at(n)) for n in ["plain", "keras", *planted]},
    }, f)
