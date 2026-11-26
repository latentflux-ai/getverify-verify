"""Authenticate a release download before extracting or executing its verifier."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile

REPO = 'latentflux-ai/getverify-verify'
TARGETS = {'linux_amd64', 'linux_arm64', 'darwin_amd64', 'darwin_arm64', 'windows_amd64'}


def validate_tag(tag):
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?', tag):
        raise ValueError('Use a version tag such as v1.2.3')


def verify_signature(directory, tag):
    validate_tag(tag)
    identity = f'https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/{tag}'
    subprocess.run(['cosign', 'verify-blob', '--certificate-identity', identity,
                    '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com',
                    '--bundle', str(directory / 'checksums.txt.sigstore.json'),
                    str(directory / 'checksums.txt')], check=True)


def checksum(archive, text):
    matches = [line.split() for line in text.splitlines() if line.split()[-1:] == [archive.name]]
    if len(matches) != 1 or len(matches[0]) != 2:
        raise ValueError('Archive must have exactly one checksum entry')
    digest = matches[0][0]
    if not re.fullmatch('[0-9a-f]{64}', digest) or hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise ValueError('Release archive checksum mismatch')


def archive_files(archive, windows=False):
    binary = 'getverify.exe' if windows else 'getverify'
    required = [binary, 'LICENSE', 'NOTICE', 'README.md', 'examples/receipt.json',
                'examples/keys.json', 'examples/proof.json', 'examples/bundle.json']
    opener = zipfile.ZipFile if windows else tarfile.open
    files = {}
    with opener(archive) as package:
        for name in required:
            if not windows and not package.getmember(name).isfile():
                raise ValueError('Release members must be regular files')
            files[name] = package.read(name) if windows else package.extractfile(name).read()
    return files


def run_sample(archive, directory, windows=False):
    binary = 'getverify.exe' if windows else 'getverify'
    for name, raw in archive_files(archive, windows).items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    executable = directory / binary
    executable.chmod(0o755)
    args = [str(executable), 'receipt', 'examples/receipt.json', '--keys', 'examples/keys.json',
            '--proof', 'examples/proof.json', '--quotes', 'examples/bundle.json']
    result = subprocess.run(args, cwd=directory, capture_output=True, text=True, check=False)
    if result.returncode != 0 or result.stdout.splitlines()[-1:] != ['VALID']:
        raise ValueError('Released verifier did not accept the bundled sample')
    receipt = directory / 'examples/receipt.json'
    raw = receipt.read_bytes()
    changed = raw.replace(b'"seq": 1', b'"seq": 2', 1)
    if raw == changed:
        raise ValueError('Sample must support a one-byte tamper check')
    receipt.write_bytes(changed)
    result = subprocess.run(args, cwd=directory, capture_output=True, text=True, check=False)
    if result.returncode != 1 or result.stdout.splitlines()[-1:] != ['TAMPERED: HASH-MISMATCH']:
        raise ValueError('Released verifier did not reject the changed sample')


def smoke(tag, target):
    validate_tag(tag)
    if target not in TARGETS:
        raise ValueError('Unsupported release target')
    extension = 'zip' if target.startswith('windows_') else 'tar.gz'
    archive = f'getverify_{tag[1:]}_{target}.{extension}'
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for name in [archive, 'checksums.txt', 'checksums.txt.sigstore.json']:
            url = f'https://github.com/{REPO}/releases/download/{tag}/{name}'
            with urllib.request.urlopen(url, timeout=60) as response:
                (directory / name).write_bytes(response.read())
        verify_signature(directory, tag)
        checksum(directory / archive, (directory / 'checksums.txt').read_text())
        run_sample(directory / archive, directory / 'unpacked', target.startswith('windows_'))
    print('Signature, checksum, VALID and one-byte TAMPERED checks passed')


if __name__ == '__main__':
    try:
        smoke(*sys.argv[1:])
    except (ValueError, OSError, KeyError, tarfile.TarError, zipfile.BadZipFile,
            subprocess.CalledProcessError, urllib.error.URLError) as error:
        sys.exit(str(error))
