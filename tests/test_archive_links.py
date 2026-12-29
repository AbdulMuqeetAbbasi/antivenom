"""Links inside source archives: pip follows the ones that stay inside, so the scanner has to see their content."""
import io
import tarfile

import pytest

from antivenom import artifact_io
from antivenom.artifact_io import ArtifactError, extract_archive


def archive(path, files, links=()):
    with tarfile.open(path, "w:gz") as tar:
        for name, target, kind in links:
            member = tarfile.TarInfo(name)
            member.type, member.linkname = kind, target
            tar.addfile(member)
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    return path


@pytest.mark.parametrize("kind,target", [(tarfile.SYMTYPE, "../docs/log.md"), (tarfile.LNKTYPE, "demo-1/docs/log.md")])
def test_a_link_to_a_file_of_the_archive_becomes_a_copy(tmp_path, kind, target):
    source = archive(tmp_path / "demo-1.tar.gz", {"demo-1/docs/log.md": b"news"}, [("demo-1/pkg/LOG.md", target, kind)])
    (tmp_path / "out").mkdir()
    extract_archive(source, tmp_path / "out")
    copy = tmp_path / "out/demo-1/pkg/LOG.md"
    assert copy.read_bytes() == b"news" and not copy.is_symlink()


@pytest.mark.parametrize("target", ["/etc/passwd", "../../outside.py", "missing.py", "folder", "other", "C:\\x", ""])
@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE])
def test_every_other_link_is_refused(tmp_path, kind, target):
    source = archive(tmp_path / "demo-1.tar.gz", {"demo-1/folder/a.py": b"", "demo-1/setup.py": b""},
                     [("demo-1/link.py", target, kind), ("demo-1/other", "folder", tarfile.SYMTYPE)])
    (tmp_path / "out").mkdir()
    with pytest.raises(ArtifactError):
        extract_archive(source, tmp_path / "out")


def test_copies_count_towards_the_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(artifact_io, "MAX_TOTAL_BYTES", 10_000)
    source = archive(tmp_path / "demo-1.tar.gz", {"demo-1/big.bin": b"x" * 3000},
                     [(f"demo-1/copy{i}", "big.bin", tarfile.SYMTYPE) for i in range(5)])
    (tmp_path / "out").mkdir()
    with pytest.raises(ArtifactError, match="size budget"):
        extract_archive(source, tmp_path / "out")
