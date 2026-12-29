"""Build small, standards-conforming wheels (with a correct RECORD) for tests."""
import base64
import hashlib
import zipfile


def record_line(name, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
    return f'{name},sha256={digest},{len(data)}'


def build_wheel(path, name, version, files, record=True):
    """Write `files` (archive path -> str|bytes) plus METADATA, WHEEL and RECORD."""
    dist_info = f'{name}-{version}.dist-info'
    members = dict(files)
    members.setdefault(f'{dist_info}/METADATA', f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n')
    members.setdefault(f'{dist_info}/WHEEL', 'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
    rows = []
    with zipfile.ZipFile(path, 'w') as archive:
        for member, content in members.items():
            data = content.encode() if isinstance(content, str) else content
            archive.writestr(member, data)
            rows.append(record_line(member, data))
        if record:
            archive.writestr(f'{dist_info}/RECORD', '\n'.join(rows + [f'{dist_info}/RECORD,,']) + '\n')
    return path
