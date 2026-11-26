"""Install exact release-tool bytes; never execute an unverified download."""
import hashlib
import io
import json
from pathlib import Path
import platform
import sys
import tarfile
import urllib.error
import urllib.request

PINS = json.loads(Path(__file__).with_name('release-tools.json').read_bytes())


def target():
    system = {'Linux': 'linux', 'Darwin': 'darwin', 'Windows': 'windows'}[platform.system()]
    arch = {'x86_64': 'amd64', 'AMD64': 'amd64', 'arm64': 'arm64', 'aarch64': 'arm64'}[platform.machine()]
    return system + '_' + arch


def download(url):
    if not url.startswith('https://github.com/'):
        raise ValueError('Release tools must come from their pinned HTTPS source')
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read(512 * 1024 * 1024 + 1)
    if len(raw) > 512 * 1024 * 1024:
        raise ValueError('Tool download exceeds the size limit')
    return raw


def install(tool, system, destination):
    pin = PINS[tool][system]
    raw = download(pin['url'])
    if hashlib.sha256(raw).hexdigest() != pin['sha256']:
        raise ValueError('Release tool checksum mismatch')
    name = tool + ('.exe' if system.startswith('windows_') else '')
    if pin['url'].endswith('.tar.gz'):
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
            member = archive.getmember(name)
            if not member.isfile() or member.size > 512 * 1024 * 1024:
                raise ValueError('Tool archive must contain a regular executable')
            raw = archive.extractfile(member).read()
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / name
    path.write_bytes(raw)
    path.chmod(0o755)
    return path


if __name__ == '__main__':
    try:
        destination = Path(sys.argv[1])
        for tool in sys.argv[2:]:
            print(install(tool, target(), destination))
    except (KeyError, ValueError, OSError, tarfile.TarError, urllib.error.URLError) as error:
        sys.exit(str(error))
