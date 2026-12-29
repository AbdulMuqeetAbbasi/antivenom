"""Static scan of shipped ML model / pickle files for code-execution globals.

PyPI packages increasingly ship model files (PyTorch ``.pt``/``.pth``/``.ckpt``, ``.pkl``,
``.joblib``, ``.bin``). Loading a pickle calls whatever globals it references, so a "model"
whose pickle references ``builtins.exec`` or ``os.system`` runs code when the package calls
``torch.load``/``pickle.load`` (the 2025 ai-labs / aliyun-ai-labs campaign).

The opcode stream is read with :mod:`pickletools` - **nothing is unpickled**. PyTorch zip
archives are opened and each embedded ``*.pkl`` is scanned. A global that can execute code,
spawn processes, touch the network or import arbitrary modules is reported as
``MALICIOUS_PICKLE_GLOBAL`` (CRITICAL). Ordinary tensor and array reconstruction (``torch``,
``numpy``, ``collections``) is not reported.
"""
from __future__ import annotations

import io
import pickletools
import zipfile
from pathlib import Path

from antivenom.artifact_io import MAX_MEMBERS, MAX_TOTAL_BYTES
from antivenom.source_tree import SourceTree

MODEL_SUFFIXES = (".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".bin", ".model", ".sav")
MAX_BYTES = 64 * 1024 * 1024
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "runpy", "socket", "webbrowser", "shutil", "ctypes",
                     "marshal", "pty", "importlib", "sys", "code", "commands", "platform", "pickle", "_pickle",
                     "requests", "urllib", "urllib2", "urllib3", "http", "httpx", "ftplib", "smtplib",
                     "asyncio", "multiprocessing", "threading", "pdb", "timeit", "cProfile", "profile"}
DANGEROUS_BUILTINS = {"exec", "eval", "compile", "__import__", "getattr", "setattr", "open", "input",
                      "breakpoint", "globals", "locals", "vars", "execfile", "apply"}
DANGEROUS_TYPES = {"types.FunctionType", "types.CodeType", "types.LambdaType", "functools.partial",
                   "operator.attrgetter", "operator.methodcaller"}


def _is_pickle(data: bytes, suffix: str) -> bool:
    # Protocol 2+ starts with PROTO (0x80). Text protocols 0/1 start with an opcode letter, which
    # a text file can too, so they are accepted only for explicit pickle suffixes (a ``.pth``
    # can also be an interpreter path-configuration file).
    if data[:1] == b"\x80":
        return True
    return suffix in (".pkl", ".pickle") and data[:1] in (b"(", b"c", b"]", b"}")


def _starts_like_pickle(path: Path) -> bool:
    """A pickle needs no particular name to be loaded: `settings.config` works just as well."""
    try:
        with open(path, "rb") as stream:
            head = stream.read(2)
    except OSError:
        return False            # reported by whatever reads the whole file
    return head in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")


MAX_STREAMS = 64


def read_pickle(data: bytes) -> tuple[set[str], str | None]:
    """(globals referenced as module.name, why reading stopped early or None), from opcodes only.

    A file may hold several pickles back to back (legacy torch files do), so reading continues after
    each STOP. A stream that breaks part-way keeps what was read: the unpickler would already have
    run those opcodes before it reached the damage.
    """
    found, position = set(), 0
    for _ in range(MAX_STREAMS):
        stream, strings = io.BytesIO(data[position:]), []
        try:
            for opcode, arg, _pos in pickletools.genops(stream):
                if opcode.name in ("GLOBAL", "INST"):
                    found.add(str(arg).replace(" ", "."))
                elif opcode.name == "STACK_GLOBAL" and len(strings) >= 2:
                    found.add(f"{strings[-2]}.{strings[-1]}")
                if isinstance(arg, str):
                    strings.append(arg)
        except Exception as exc:  # noqa: BLE001 - any malformed opcode stream; reported by the caller
            return found, f"{type(exc).__name__}: {exc}"[:120]
        position += stream.tell()
        if data[position:position + 1] != b"\x80":
            return found, None
    return found, f"more than {MAX_STREAMS} pickles in one file"


def pickle_globals(data: bytes) -> set[str]:
    return read_pickle(data)[0]


def dangerous(name: str) -> bool:
    module, _, attr = name.rpartition(".")
    root = module.split(".")[0]
    if module in ("builtins", "__builtin__"):
        return attr in DANGEROUS_BUILTINS
    return root in DANGEROUS_MODULES or name in DANGEROUS_TYPES


def _streams(path: Path, gap):
    data = path.read_bytes()
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            budget, members = MAX_TOTAL_BYTES, archive.infolist()
            if len(members) > MAX_MEMBERS:
                gap("too many members in a model archive")
                members = members[:MAX_MEMBERS]
            for info in members:
                if info.is_dir():
                    continue
                named = info.filename.lower().endswith((".pkl", ".pickle"))
                if info.file_size > min(MAX_BYTES, budget):
                    if named:
                        gap(f"embedded pickle {info.filename} exceeds the read budget")
                    continue
                # A pickle needs no particular name to be loaded, so the first bytes decide too.
                with archive.open(info) as stream:
                    head = stream.read(2)
                    if not named and not (head[:1] == b"\x80" and head[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")):
                        continue
                    budget -= info.file_size
                    yield f"{path.name}:{info.filename}", head + stream.read(), named
    elif _is_pickle(data, path.suffix.lower()):
        yield path.name, data, path.suffix.lower() in (".pkl", ".pickle")


def scan_directory(root):
    """Findings for a tree. Model files that cannot be read to the end are recorded as gaps."""
    source, findings = SourceTree.of(root), []
    for path in source.files:
        rel = source.rel(path)
        if path.suffix.lower() not in MODEL_SUFFIXES and not _starts_like_pickle(path):
            continue
        try:
            for label, stream, named in _streams(path, lambda why, rel=rel: source.gap("ANALYSIS_CAPPED", rel, why)):
                names, broken = read_pickle(stream)
                bad = sorted(n for n in names if dangerous(n))
                if bad:
                    findings.append({
                        "category": "MALICIOUS_PICKLE_GLOBAL", "severity": "CRITICAL", "confidence": "HIGH",
                        "file": rel, "line": 1,
                        "description": f"Model/pickle '{label}' references code-execution globals {bad[:6]}; "
                                       "loading it runs code. Opcodes were read statically; nothing was unpickled.",
                    })
                elif broken and (named or names):
                    # Not certain to be a pickle at all unless it is named like one or got as far as a global.
                    source.gap("UNREADABLE_PICKLE", rel, broken)
        except (OSError, zipfile.BadZipFile, ValueError, RuntimeError, NotImplementedError) as exc:
            source.gap("UNREADABLE_MODEL", rel, f"{type(exc).__name__}: {exc}"[:160])
    return findings
