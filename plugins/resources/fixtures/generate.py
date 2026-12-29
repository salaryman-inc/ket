from pathlib import Path
import sqlite3
import struct
import numpy as np
import onnx
from onnx import helper, TensorProto
import pyarrow as pa
import pyarrow.parquet as pq
from safetensors.numpy import save_file

root = Path(__file__).parent
for index, suffix in enumerate(["", "-changed"]):
    def output(ext):
        return root / ("sample" + suffix + "." + ext)

    output("sqlite").unlink(missing_ok=True)
    with sqlite3.connect(output("sqlite")) as db:
        db.execute("PRAGMA page_size = 1024")
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, label TEXT)")
        db.executemany("INSERT INTO users VALUES (?,?)", [(i, "sample") for i in range(300)])
        if index:
            db.execute("UPDATE users SET label='change' WHERE id=100")
    db.close()
    pq.write_table(pa.table({"price": pa.array([1, 2, 3, 4], type=[pa.int32(), pa.int64()][index])}),
                   output("parquet"), row_group_size=2)
    shape = [2 + index, 2]
    graph = helper.make_graph([helper.make_node("Identity", ["x"], ["y"])], "identity",
        [helper.make_tensor_value_info("x", TensorProto.FLOAT, shape)],
        [helper.make_tensor_value_info("y", TensorProto.FLOAT, shape)])
    onnx.save(helper.make_model(graph), output("onnx"))
    save_file({"x": np.ones(shape, dtype=np.float16), "bias": np.ones(2, dtype=np.float32)}, output("safetensors"))

pq.write_table(pa.table({"price": pa.array([1, 2, 3, 5], type=pa.int32())}),
               root / "row-edit.parquet", row_group_size=2)

np.save(root / "array.npy", np.ones((2, 3), dtype=np.float32))
manifest = struct.pack("<4sIQQQ1sIQIQ", b"GGUF", 3, 1, 0, 1, b"x", 1, 2, 0, 0)
(root / "layer.gguf").write_bytes(manifest.ljust(64, b"\0") + struct.pack("<ff", 1, 2))
