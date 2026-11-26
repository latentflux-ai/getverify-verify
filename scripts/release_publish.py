"""Create a release once, upload all assets as a draft, then seal publication."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.request

from release_check import REPO, TARGETS, validate_tag, verify_signature


def get_release(tag):
    validate_tag(tag)
    request = urllib.request.Request(f'https://api.github.com/repos/{REPO}/releases/tags/{tag}',
                                     headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN']})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def ensure_new(tag):
    try:
        get_release(tag)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise
    raise ValueError('Release already exists; never edit or replace an issued release')


def asset_names(tag):
    validate_tag(tag)
    archives = {f'getverify_{tag[1:]}_{target}.' + ('zip' if target.startswith('windows_') else 'tar.gz')
                for target in TARGETS}
    return archives | {name + '.spdx.json' for name in archives} | {'checksums.txt', 'checksums.txt.sigstore.json'}


def verify_assets(tag, dist):
    release = get_release(tag)
    assets = release['assets']
    if not release['draft'] or {asset['name'] for asset in assets} != asset_names(tag):
        raise ValueError('Draft must contain exactly the complete release asset set')
    for asset in assets:
        expected = 'sha256:' + hashlib.sha256((dist / asset['name']).read_bytes()).hexdigest()
        if asset.get('digest') != expected:
            raise ValueError('Uploaded release asset digest mismatch')
    verify_signature(dist, tag)


def publish(tag):
    ensure_new(tag)
    subprocess.run(['goreleaser', 'release', '--clean'], check=True)
    verify_assets(tag, Path('dist'))
    subprocess.run(['gh', 'release', 'edit', tag, '--repo', REPO, '--draft=false'], check=True)


if __name__ == '__main__':
    try:
        publish(sys.argv[1])
    except (ValueError, KeyError, OSError, urllib.error.URLError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
