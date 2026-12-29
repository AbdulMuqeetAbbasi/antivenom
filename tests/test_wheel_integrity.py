"""Wheel view-consistency: ambiguity between ZIP readers fails closed."""
import io
import struct
import zipfile

from antivenom import wheel_integrity as wi
from tests.wheel_factory import build_wheel, record_line


def wheel_bytes(tmp_path, files=None, record=True):
    path = build_wheel(tmp_path / "demo-1.0-py3-none-any.whl", "demo", "1.0",
                       files or {"demo/__init__.py": "VALUE = 1\n"}, record=record)
    return path, path.read_bytes()


def test_consistent_wheel_passes(tmp_path):
    path, _ = wheel_bytes(tmp_path)
    assert wi.check_wheel_detailed(path) == {"errors": [], "warnings": []}


def test_trailing_bytes_and_prepended_data(tmp_path):
    _, data = wheel_bytes(tmp_path)
    assert any("Trailing" in issue for issue in wi.check_zip_structure(data + b"extra"))
    assert any("precedes" in issue for issue in wi.check_zip_structure(b"PK\x03\x04junk" + data))


def test_local_and_central_names_differ(tmp_path):
    _, data = wheel_bytes(tmp_path)
    patched = bytearray(data)
    position = patched.find(b"demo/__init__.py")        # first occurrence is the local header
    patched[position:position + 4] = b"DEMO"
    assert any("differs from central name" in issue for issue in wi.check_zip_structure(bytes(patched)))


def test_member_missing_from_record_is_an_error(tmp_path):
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        rows = []
        for name, data in {"demo/__init__.py": b"x=1\n", "demo-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\n",
                           "demo-1.0.dist-info/METADATA": b"Name: demo\nVersion: 1.0\n"}.items():
            archive.writestr(name, data)
            rows.append(record_line(name, data))
        archive.writestr("smuggled.pth", "import os\n")
        archive.writestr("demo-1.0.dist-info/RECORD", "\n".join(rows) + "\ndemo-1.0.dist-info/RECORD,,\n")
    errors = wi.check_wheel(path)
    assert any("smuggled.pth" in e and "not in RECORD" in e for e in errors)


def test_digest_mismatch_is_error_but_hex_encoding_is_warning(tmp_path):
    import hashlib
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    content = b"x=1\n"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo/__init__.py", content)
        archive.writestr("demo/other.py", b"y=2\n")
        archive.writestr("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n")
        archive.writestr("demo-1.0.dist-info/RECORD",
                         f"demo/__init__.py,sha256={hashlib.sha256(content).hexdigest()},4\n"
                         f"demo/other.py,sha256=AAAA,4\n"
                         + record_line("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n") + "\n"
                         "demo-1.0.dist-info/RECORD,,\n")
    detail = wi.check_wheel_detailed(path)
    assert any("demo/other.py" in e and "digest" in e for e in detail["errors"])
    assert any("hex" in w for w in detail["warnings"])


def test_record_listing_absent_file_and_backslashes_are_hygiene_only(tmp_path):
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    content = b"x=1\n"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo/__init__.py", content)
        archive.writestr("demo-1.0.dist-info/WHEEL", b"W\n")
        archive.writestr("demo-1.0.dist-info/RECORD",
                         record_line("demo\\__init__.py", content) + "\n"
                         + record_line("demo-1.0.dist-info/WHEEL", b"W\n") + "\n"
                         + record_line("demo/removed.txt", b"gone") + "\ndemo-1.0.dist-info/RECORD,,\n")
    detail = wi.check_wheel_detailed(path)
    assert detail["errors"] == []
    assert any("removed.txt" in w for w in detail["warnings"])


def test_hidden_local_header_is_detected(tmp_path):
    _, data = wheel_bytes(tmp_path)
    hidden = io.BytesIO()
    with zipfile.ZipFile(hidden, "w") as archive:
        archive.writestr("payload.py", "print('inert')\n")
    raw = hidden.getvalue()
    local = raw[: raw.find(b"PK\x01\x02")]
    combined = bytearray(local + data)
    eocd = combined.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", combined, eocd + 16)[0]
    struct.pack_into("<I", combined, eocd + 16, cd_offset + len(local))
    position = cd_offset + len(local)
    while combined[position:position + 4] == b"PK\x01\x02":
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", combined, position + 28)
        offset = struct.unpack_from("<I", combined, position + 42)[0]
        struct.pack_into("<I", combined, position + 42, offset + len(local))
        position += 46 + name_len + extra_len + comment_len
    issues = wi.check_zip_structure(bytes(combined))
    assert any("precedes the first local file header" in issue for issue in issues)


def test_zip64_end_record_is_accepted(tmp_path):
    path, data = wheel_bytes(tmp_path)
    data = bytearray(data)
    eocd = data.rfind(b"PK\x05\x06")
    _, _, _, total, cd_size, cd_offset = struct.unpack_from("<HHHHII", data, eocd + 4)
    zip64 = struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, total, total, cd_size, cd_offset)
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, eocd, 1)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    assert wi.check_zip_structure(bytes(data[:eocd]) + zip64 + locator + end) == []


def test_wheel_detected_by_content_not_name(tmp_path):
    path, _ = wheel_bytes(tmp_path)
    renamed = path.rename(tmp_path / "artifact.zip")
    assert wi.is_wheel(renamed)
    assert not wi.is_wheel(tmp_path / "missing.zip")
