"""One bounded, parsed view of an artifact, shared by every detector.

Two jobs:

* **Parse once.** Each Python file is read and parsed a single time; detectors share the tree.
* **Coverage contract.** Anything a detector skips, caps or crashes on is recorded with
  :meth:`SourceTree.gap`. The pipeline turns every gap into an error, and an artifact with
  errors is ``INCOMPLETE``, never ``NO_INDICATORS``. A detector may judge code differently
  (test code is reported as an advisory), but it may not stay silent about not looking.

Shortened for this repository: how the tool decides which files belong to the product is left out.
"""
from __future__ import annotations

import ast
from pathlib import Path

from antivenom.artifact_io import bounded_files, relative

PYTHON_SUFFIXES = (".py", ".pyw")
# Parsing costs roughly 60-150 bytes of memory per source byte, so one file near the 32 MB archive
# limit would exhaust the worker. Larger sources get lexical checks only and an error.
MAX_SOURCE_BYTES = 5 * 1024 * 1024
MAX_GAPS = 200


class SourceTree:
    def __init__(self, root, files=None):
        self.root = Path(root)
        self.files = list(files) if files is not None else bounded_files(root)
        self.gaps = []
        self.unparseable = {}        # path -> reason
        self._trees = {}
        self._sources = {}
        self._rel = {}

    @classmethod
    def of(cls, target):
        return target if isinstance(target, cls) else cls(target)

    def preload(self, sources):
        """Bytes already read while the files were copied, by relative name, so they are not read again."""
        for path in self.files if sources else ():
            data = sources.get(self.rel(path))
            if data is not None:
                self._sources[path] = data

    def rel(self, path):
        found = self._rel.get(path)
        if found is None:
            found = self._rel[path] = relative(path, self.root)
        return found

    def gap(self, code, where, reason=""):
        """Record that something was not covered. Repeated gaps are kept once."""
        message = f"{code}: {where}" + (f": {reason}" if reason else "")
        if message in self.gaps:
            return
        if len(self.gaps) < MAX_GAPS:
            self.gaps.append(message)
        elif len(self.gaps) == MAX_GAPS:
            self.gaps.append("MORE_GAPS: further coverage gaps omitted from this list")

    def python_files(self):
        """Files with a Python suffix. (The full tool also finds Python hidden under other names.)"""
        return [p for p in self.files if p.suffix.lower() in PYTHON_SUFFIXES]

    def source(self, path):
        """Bytes of a Python source, or None when it is over the per-source limit (recorded)."""
        if path not in self._sources:
            size = path.stat().st_size
            if size > MAX_SOURCE_BYTES:
                self.gap("SOURCE_TOO_LARGE", self.rel(path), f"{size} bytes exceeds the {MAX_SOURCE_BYTES} byte parse limit")
                self.unparseable.setdefault(path, "too large")
                self._sources[path] = None
            else:
                self._sources[path] = path.read_bytes()
        return self._sources[path]

    def parse(self, path):
        """The module's AST, or None when it cannot be parsed (recorded as a gap)."""
        if path not in self._trees:
            tree, data = None, self.source(path)
            if data is not None:
                try:
                    # Bytes, not text: the parser then honours a BOM and the coding cookie itself.
                    tree = ast.parse(data, filename=path.name)
                except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                    reason = getattr(exc, "msg", None) or str(exc) or type(exc).__name__
                    self.unparseable[path] = reason
                    self.gap("UNPARSEABLE_SOURCE", self.rel(path), reason)
            self._trees[path] = tree
        return self._trees[path]

    def modules(self):
        """(path, relative name, tree) for every Python file that parses."""
        for path in self.python_files():
            tree = self.parse(path)
            if tree is not None:
                yield path, self.rel(path), tree


def guarded(tree, detector, function, *args, **kwargs):
    """Run one detector; a crash becomes a recorded gap instead of an empty (clean-looking) result."""
    try:
        return function(*args, **kwargs)
    except (Exception, RecursionError, MemoryError) as exc:  # noqa: BLE001 - recorded, never swallowed
        tree.gap("DETECTOR_FAILED", detector, f"{type(exc).__name__}: {exc}"[:200])
        return None
