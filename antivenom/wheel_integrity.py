"""Wheel view-consistency checks: does every ZIP reader see the same files?

ZIP archives carry two descriptions of each member: a local file header in front of the
data and a central-directory record at the end. Readers disagree about which one wins,
how trailing data and multiple end records are handled, and whether the Unicode-path
extra field overrides the filename. A crafted wheel can therefore show a scanner one set
of files and an installer another (uv CVE-2025-54368; Google security-research
GHSA-w97x-xxj5-gpjx). PyPI rejects such uploads since 1 February 2026, but private
indexes, mirrors, direct URLs and local wheelhouses are not covered by that check.

A scanner can only vouch for bytes it is sure the installer will see, so every
inconsistency found here is reported as an analysis error (fail closed), not as a
malware finding. The checks read the archive; nothing is extracted or executed.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import struct
import zipfile
from pathlib import Path, PurePosixPath

from antivenom.artifact_io import MAX_TOTAL_BYTES, ArtifactError, check_zip_budget

LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
RECORD_EXEMPT_SUFFIXES = ("/RECORD", "/RECORD.jws", "/RECORD.p7s")


def _decode_name(raw, flags):
    return raw.decode("utf-8") if flags & 0x800 else raw.decode("cp437")


def _extra_fields(extra):
    fields, offset = {}, 0
    while offset + 4 <= len(extra):
        header_id, size = struct.unpack_from("<HH", extra, offset)
        fields.setdefault(header_id, extra[offset + 4: offset + 4 + size])
        offset += 4 + size
    return fields


def _unicode_path_mismatch(extra, name_raw, name):
    field = _extra_fields(extra).get(0x7075)
    if not field or len(field) < 5:
        return False
    import zlib
    version, crc = field[0], struct.unpack_from("<I", field, 1)[0]
    if version != 1 or crc != (zlib.crc32(name_raw) & 0xFFFFFFFF):
        return False            # stale field; spec says ignore it, readers differ -> still flag below
    try:
        return field[5:].decode("utf-8") != name
    except UnicodeDecodeError:
        return True


def check_zip_structure(data):
    """Return a list of human-readable inconsistencies in the raw archive bytes."""
    issues = []
    eocd_positions = []
    start = max(0, len(data) - (22 + 0xFFFF))
    position = data.rfind(EOCD_SIG, start)
    while position != -1:
        if position + 22 <= len(data):
            comment_len = struct.unpack_from("<H", data, position + 20)[0]
            if position + 22 + comment_len <= len(data):
                eocd_positions.append((position, comment_len))
        position = data.rfind(EOCD_SIG, start, position)
    if not eocd_positions:
        return ["No end-of-central-directory record"]
    if len(eocd_positions) > 1:
        issues.append("Multiple end-of-central-directory records")
    eocd, comment_len = eocd_positions[0]
    if eocd + 22 + comment_len != len(data):
        issues.append("Trailing bytes after the end-of-central-directory record")
    locator = data.rfind(ZIP64_LOCATOR_SIG, max(0, eocd - 20), eocd)
    zip64 = locator != -1
    zip64_cd = None
    if zip64:
        record_offset = struct.unpack_from("<Q", data, locator + 8)[0]
        if data[record_offset:record_offset + 4] != b"PK\x06\x06":
            issues.append("ZIP64 locator does not point to a ZIP64 end record")
        else:
            entries_total, cd_size, cd_offset64 = struct.unpack_from("<QQQ", data, record_offset + 32)
            zip64_cd = (entries_total, cd_size, cd_offset64, record_offset)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        return issues + [f"Unreadable ZIP: {exc}"]
    with archive:
        infos = archive.infolist()
        if not zip64:
            _, _, _, entries_total, cd_size, cd_offset = struct.unpack_from("<HHHHII", data, eocd + 4)
            if entries_total != len(infos):
                issues.append("Central directory entry count disagrees with the end record")
            if cd_offset + cd_size != eocd:
                issues.append("Gap or overlap between central directory and end record")
        elif zip64_cd is not None:
            entries_total, cd_size, cd_offset, record_offset = zip64_cd
            if entries_total != len(infos):
                issues.append("Central directory entry count disagrees with the ZIP64 end record")
            if cd_offset + cd_size != record_offset:
                issues.append("Gap or overlap between central directory and ZIP64 end record")
        else:
            cd_offset = eocd
        ranges = []
        for info in sorted(infos, key=lambda i: i.header_offset):
            offset = info.header_offset
            if data[offset:offset + 4] != LOCAL_SIG:
                issues.append(f"{info.filename}: central record points to a non-local-header offset")
                continue
            (_, flags, method, _, _, crc, csize, usize,
             name_len, extra_len) = struct.unpack_from("<HHHHHIIIHH", data, offset + 4)
            name_raw = data[offset + 30: offset + 30 + name_len]
            extra = data[offset + 30 + name_len: offset + 30 + name_len + extra_len]
            try:
                local_name = _decode_name(name_raw, flags)
            except UnicodeDecodeError:
                issues.append(f"{info.filename}: local header name is not valid for its declared encoding")
                continue
            if local_name != info.filename:
                issues.append(f"Local header name {local_name!r} differs from central name {info.filename!r}")
            if "\x00" in local_name or "\x00" in info.filename:
                issues.append(f"{info.filename!r}: NUL byte in member name")
            if method != info.compress_type:
                issues.append(f"{info.filename}: compression method differs between headers")
            if not flags & 0x08 and (crc != info.CRC or (csize != info.compress_size and csize != 0xFFFFFFFF)
                                     or (usize != info.file_size and usize != 0xFFFFFFFF)):
                issues.append(f"{info.filename}: CRC or sizes differ between local and central headers")
            if _unicode_path_mismatch(extra, name_raw, local_name) or \
                    _unicode_path_mismatch(info.extra, info.orig_filename.encode("utf-8", "replace"), info.filename):
                issues.append(f"{info.filename}: Unicode-path extra field names a different file")
            data_start = offset + 30 + name_len + extra_len
            data_end = data_start + info.compress_size
            if flags & 0x08:
                descriptor = 16 if data[data_end:data_end + 4] == b"PK\x07\x08" else 12
                data_end += descriptor + (8 if info.compress_size > 0xFFFFFFFF else 0)
            ranges.append((offset, data_end, info.filename))
        if ranges and ranges[0][0] != 0:
            issues.append("Data precedes the first local file header")
        for (_a_start, a_end, a_name), (b_start, _, b_name) in zip(ranges, ranges[1:], strict=False):
            if a_end > b_start:
                issues.append(f"Members {a_name!r} and {b_name!r} overlap")
            elif a_end < b_start:
                hidden = data.find(LOCAL_SIG, a_end, b_start)
                issues.append(f"Unreferenced bytes between {a_name!r} and {b_name!r}"
                              + (" containing a hidden local header" if hidden != -1 else ""))
        if ranges and ranges[-1][1] < cd_offset:
            gap_hidden = data.find(LOCAL_SIG, ranges[-1][1], cd_offset) != -1
            issues.append("Unreferenced bytes before the central directory"
                          + (" containing a hidden local header" if gap_hidden else ""))
    return issues


def _record_hash(content):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()


def check_record(archive, warnings=None):
    """Verify the wheel RECORD lists every member with a matching SHA-256 and size.

    Returns errors (content not attested by RECORD: unlisted members, digest or size
    mismatches). Metadata-hygiene problems that do not change which bytes a reader sees -
    RECORD rows for files absent from the archive - are appended to `warnings` instead.
    Windows-style separators in RECORD paths are normalised before comparison.
    """
    issues = []
    warnings = [] if warnings is None else warnings
    names = [i.filename for i in archive.infolist() if not i.is_dir()]
    dist_infos = {PurePosixPath(n).parts[0] for n in names
                  if len(PurePosixPath(n).parts) == 2 and PurePosixPath(n).parts[0].endswith(".dist-info")}
    if len(dist_infos) != 1:
        return [f"Expected exactly one top-level .dist-info directory, found {len(dist_infos)}"]
    record_name = f"{dist_infos.pop()}/RECORD"
    if record_name not in names:
        return ["Wheel has no RECORD file"]
    try:
        rows = list(csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))))
    except (UnicodeDecodeError, csv.Error) as exc:
        return [f"RECORD is unreadable: {exc}"]
    listed = {}
    for row in rows:
        if not row:
            continue
        if len(row) != 3:
            issues.append(f"Malformed RECORD row: {row[:1]}")
            continue
        path, digest, size = row
        if "\\" in path:
            warnings.append(f"RECORD path {path!r} uses backslash separators")
            path = path.replace("\\", "/")
        if path in listed:
            issues.append(f"RECORD lists {path!r} more than once")
        listed[path] = (digest, size)
    for name in names:
        if name == record_name or name.endswith(RECORD_EXEMPT_SUFFIXES):
            continue
        if name not in listed:
            issues.append(f"{name!r} is in the archive but not in RECORD")
            continue
        digest, size = listed[name]
        content = archive.read(name)
        if not digest.startswith("sha256="):
            issues.append(f"{name!r}: RECORD entry lacks a sha256 digest")
        elif digest != _record_hash(content):
            if digest.lower() == "sha256=" + hashlib.sha256(content).hexdigest():
                # Hex instead of urlsafe-base64: non-standard encoding of the *same* digest.
                warnings.append(f"{name!r}: RECORD digest uses hex rather than urlsafe base64")
            else:
                issues.append(f"{name!r}: content does not match its RECORD digest")
        if size and size != str(len(content)):
            issues.append(f"{name!r}: size does not match RECORD")
    for path in listed:
        if path not in names and not path.endswith(RECORD_EXEMPT_SUFFIXES) and not path.startswith("../"):
            warnings.append(f"RECORD lists {path!r}, which is not in the archive")
    return issues


def check_wheel_detailed(path):
    """Return {'errors': [...], 'warnings': [...]}; errors mean the scanner cannot vouch for the bytes."""
    if Path(path).stat().st_size > MAX_TOTAL_BYTES:
        return {"errors": ["Archive exceeds input size budget"], "warnings": []}
    with open(path, "rb") as stream:
        data = stream.read()
    errors, warnings = check_zip_structure(data), []
    if not any(i.startswith(("No end-of-central", "Unreadable ZIP")) for i in errors):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            try:
                # Declared sizes first: RECORD checking reads members, and a bomb must not inflate.
                check_zip_budget(archive)
            except ArtifactError as exc:
                return {"errors": errors + [str(exc)], "warnings": warnings}
            errors.extend(check_record(archive, warnings))
    return {"errors": errors, "warnings": warnings}


def check_wheel(path):
    """Return view-consistency errors for a wheel file (empty list when consistent)."""
    return check_wheel_detailed(path)["errors"]


def is_wheel(path):
    """A wheel by content (top-level *.dist-info/WHEEL), not only by file name."""
    if str(path).lower().endswith(".whl"):
        return True
    try:
        if not zipfile.is_zipfile(path):
            return False
        with zipfile.ZipFile(path) as archive:
            return any(len(PurePosixPath(n).parts) == 2 and PurePosixPath(n).parts[0].endswith(".dist-info")
                       and PurePosixPath(n).parts[1] == "WHEEL" for n in archive.namelist())
    except (OSError, zipfile.BadZipFile):
        return False
