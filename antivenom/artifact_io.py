"""Bounded, data-only artifact handling. No archive metadata is applied to disk."""
from __future__ import annotations

import hashlib
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import zipfile

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 20_000          # django 6 ships 10,315
# Directories a *local checkout* normally holds that are not part of the project. Nothing uses this
# by default: a caller scanning its own checkout passes it as `exclude`, and the result says so.
LOCAL_NOISE_DIRS = ('.git', '.venv', 'venv', '__pycache__', '.pytest_cache', 'node_modules', '.uv-cache')


class ArtifactError(ValueError):
    """Input is unsafe, unsupported, incomplete, or exceeds the configured budget."""


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def member_path(name):
    # Reject Windows aliases as well as POSIX traversal, independent of host OS.
    if not name or '\\' in name or '\x00' in name or ':' in name:
        raise ArtifactError('Invalid archive member path')
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts:
        raise ArtifactError('Archive member escapes its root')
    for part in path.parts:
        if part.endswith((' ', '.')) or re.fullmatch(r'(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', part):
            raise ArtifactError('Ambiguous or reserved archive path')
    return path


def check_zip_budget(archive):
    """Refuse an archive whose *declared* contents exceed the budget, before any member is read.

    ``ZipExtFile`` never returns more than the declared size, so this bounds every later read.
    """
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        raise ArtifactError('Archive has too many members')
    if any(e.file_size > MAX_FILE_BYTES for e in entries) or sum(e.file_size for e in entries) > MAX_TOTAL_BYTES:
        raise ArtifactError('Archive exceeds decompressed size budget')
    return entries


def validate_zip(archive):
    entries = check_zip_budget(archive)
    seen = set()
    for entry in entries:
        path = member_path(entry.filename)
        key = str(path).casefold()
        mode = entry.external_attr >> 16
        if key in seen or stat.S_ISLNK(mode) or entry.flag_bits & 1:
            raise ArtifactError('Duplicate, linked, or encrypted ZIP member')
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ArtifactError('Special ZIP member')
        seen.add(key)
    return entries


def _copy_member(source, destination, size):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open('xb') as output:
        remaining = size
        while remaining:
            chunk = source.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ArtifactError('Truncated archive member')
            output.write(chunk)
            remaining -= len(chunk)
        if source.read(1):
            raise ArtifactError('Member exceeds declared size')


def extract_archive(archive_path, destination):
    """Extract only regular files/directories into an empty private directory.

    A TAR link to a regular file of the same archive becomes a copy of that file, which is what pip installs. Any
    other link is refused.
    """
    root = Path(destination).resolve()
    if any(root.iterdir()):
        raise ArtifactError('Extraction destination must be empty')
    if Path(archive_path).stat().st_size > MAX_TOTAL_BYTES:
        raise ArtifactError('Archive exceeds input size budget')
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as archive:
            for entry in validate_zip(archive):
                target = root.joinpath(*member_path(entry.filename).parts)
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    with archive.open(entry) as source:
                        _copy_member(source, target, entry.file_size)
    else:
        with tarfile.open(archive_path, 'r|*') as archive:
            total, seen, sizes, links = 0, set(), {}, []
            for entry in archive:
                path = member_path(entry.name)
                key = str(path).casefold()
                if key in seen or len(seen) >= MAX_MEMBERS:
                    raise ArtifactError('Duplicate or excessive TAR members')
                seen.add(key)
                if entry.issym() or entry.islnk():
                    links.append((path, posixpath.normpath(posixpath.join(path.parent.as_posix() if entry.issym() else '', entry.linkname))))
                    continue
                if not (entry.isfile() or entry.isdir()) or entry.sparse:
                    raise ArtifactError('Links, sparse files and special TAR members are prohibited')
                total += entry.size
                if entry.size < 0 or entry.size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                    raise ArtifactError('Archive exceeds decompressed size budget')
                target = root.joinpath(*path.parts)
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    with archive.extractfile(entry) as source:
                        _copy_member(source, target, entry.size)
                    sizes[path.as_posix()] = entry.size
            for path, linked in links:
                if linked not in sizes:
                    raise ArtifactError('A TAR link does not lead to a regular file of the archive')
                total += sizes[linked]
                if total > MAX_TOTAL_BYTES:
                    raise ArtifactError('Archive exceeds decompressed size budget')
                with root.joinpath(*PurePosixPath(linked).parts).open('rb') as source:
                    _copy_member(source, root.joinpath(*path.parts), sizes[linked])


ARCHIVE_SUFFIXES = ('.whl', '.egg', '.zip', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz')
PACKAGE_MARKERS = {'setup.py', 'pyproject.toml', 'pkg-info', 'setup.cfg'}


def archive_kind(path):
    """'package' for a file pip could install, 'other' for any other archive, None for an ordinary file.

    Reads member names only. A source archive has its build files at the top or one folder down. An
    archive that cannot be listed counts as a package, so that its own scan reports why.
    """
    name = Path(path).name.lower()
    if not name.endswith(ARCHIVE_SUFFIXES):
        return None
    if name.endswith(('.whl', '.egg')):
        return 'package'
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                names = [entry.filename for entry in archive.infolist()]
        else:
            names, total = [], 0
            with tarfile.open(path, 'r|*') as archive:
                for entry in archive:
                    total += max(0, entry.size)
                    names.append(entry.name)
                    if _marks_package(entry.name) or len(names) > MAX_MEMBERS or total > MAX_TOTAL_BYTES:
                        return 'package'
    except Exception:       # damaged, encrypted or hostile: let the scan of that file say so
        return 'package'
    return 'package' if any(map(_marks_package, names)) else 'other'


def _marks_package(name):
    parts = [part for part in name.replace('\\', '/').split('/') if part not in ('', '.')]
    return 0 < len(parts) <= 2 and parts[-1].lower() in PACKAGE_MARKERS


def relative(path, root):
    """POSIX name of `path` below `root`. String work only: pathlib is slow for thousands of files."""
    text, prefix = os.fspath(path), os.fspath(root).rstrip('/\\') + os.sep
    if not text.startswith(prefix):
        return Path(path).relative_to(root).as_posix()
    return text[len(prefix):].replace(os.sep, '/')


def bounded_files(directory, exclude=(), excluded=None, archives=None):
    """Every regular file below `directory`, or an error. Nothing is skipped on its own initiative.

    Only directory names the caller lists in `exclude` are pruned, and each pruned path is appended
    to `excluded` so the caller can report it. With a list as `archives`, package archives go there instead
    and do not count towards the budget: each is scanned as an artifact with a budget of its own.
    """
    root = Path(directory)
    exclude = frozenset(exclude)
    if root.is_symlink() or not root.is_dir():
        raise ArtifactError('Expected an existing, non-symlink directory')
    total, result = 0, []
    def fail(error):
        raise ArtifactError(str(error))
    for current, dirs, files in os.walk(root, onerror=fail, followlinks=False):
        if exclude:
            if excluded is not None:
                excluded.extend(Path(current, d).relative_to(root).as_posix() for d in sorted(dirs) if d in exclude)
            dirs[:] = [d for d in dirs if d not in exclude]
        dirs.sort()
        for index, name in enumerate(dirs + sorted(files)):
            path = os.path.join(current, name)
            info = os.lstat(path)
            # A Windows junction is not a symlink but leads out of the tree just the same.
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_reparse_tag', 0) == getattr(stat, 'IO_REPARSE_TAG_MOUNT_POINT', None):
                raise ArtifactError('Linked filesystem entries are prohibited')
            if index < len(dirs):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ArtifactError('Non-regular filesystem entry')
            if archives is not None and archive_kind(path) == 'package':
                archives.append(Path(path))
                continue
            size = info.st_size
            total += size
            if size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES or len(result) >= MAX_MEMBERS:
                raise ArtifactError('Source tree exceeds scan budget')
            result.append(Path(path))
    return result
