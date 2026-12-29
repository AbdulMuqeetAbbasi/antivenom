"""AI model files can run code when they are loaded. They are read here, never loaded."""
import io
import pickle
import pickletools
import zipfile

from antivenom import model_pickle_scanner as mps
from antivenom.source_tree import SourceTree


def _pickle_with_global(module, name):
    # Protocol-0 opcodes written by hand: GLOBAL, then MARK, an argument, TUPLE, REDUCE, STOP.
    # This is never unpickled - the scanner only reads opcodes.
    return f"c{module}\n{name}\n(S'inert'\ntR.".encode()


def test_pickle_with_exec_global_is_critical(tmp_path):
    data = _pickle_with_global("builtins", "exec")
    assert {g for g in mps.pickle_globals(data)} == {"builtins.exec"}
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "weights.pkl").write_bytes(data)
    found = mps.scan_directory(tmp_path)
    assert [f["category"] for f in found] == ["MALICIOUS_PICKLE_GLOBAL"]


def test_torch_style_zip_model_is_scanned(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("archive/data.pkl", _pickle_with_global("os", "system"))
    (tmp_path / "model.pt").write_bytes(buffer.getvalue())
    assert [f["category"] for f in mps.scan_directory(tmp_path)] == ["MALICIOUS_PICKLE_GLOBAL"]


def test_ordinary_data_pickle_is_not_flagged(tmp_path):
    import collections
    data = pickle.dumps(collections.OrderedDict(a=[1, 2]), protocol=4)
    assert "collections.OrderedDict" in mps.pickle_globals(data)
    pickletools.dis(data, out=io.StringIO())
    (tmp_path / "state.pkl").write_bytes(data)
    assert mps.scan_directory(tmp_path) == []


def test_text_pth_file_is_not_read_as_pickle(tmp_path):
    (tmp_path / "paths.pth").write_text("c\nos\nsystem\n")
    assert mps.scan_directory(tmp_path) == []


def test_a_second_pickle_in_the_same_file_is_read(tmp_path):
    (tmp_path / "model.pt").write_bytes(pickle.dumps(1, 2) + b"\x80\x02cposix\nsystem\nX\x05\x00\x00\x00inert\x85R.")
    assert [f["category"] for f in mps.scan_directory(tmp_path)] == ["MALICIOUS_PICKLE_GLOBAL"]


def test_a_broken_model_is_reported_not_called_clean(tmp_path):
    (tmp_path / "state.pkl").write_bytes(pickle.dumps([1, 2, 3], 4)[:-4])
    tree = SourceTree(tmp_path)
    assert mps.scan_directory(tree) == []
    assert any("UNREADABLE_PICKLE" in gap for gap in tree.gaps)
