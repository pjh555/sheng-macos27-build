#!/usr/bin/env python3
"""Obtain stock sheng fingerprint TAs from the pinned OS3.0.305.0 firmware archive.

The archive is only a transport: the extracted fpcsheng.mbn and keymint.mbn are
verified against firmware/fingerprint/manifest.json before anything is written
to the device .cache/firmware tree.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DEFAULT_URL = (
    'https://github.com/XiaomiFirmwareUpdaterReleases/firmware_xiaomi_sheng/'
    'releases/download/stable-29.09.2026/'
    'fw_sheng_sheng_global-ota_full-OS3.0.305.0.WNXMIXM-user-16.0-3204ae8732.zip'
)
DEFAULT_SHA256 = '9d6c5426986b365c95f30eece54d1829fd9624dc8062caed9cab04ee6bfcfe42'
TARGET_REL = Path('.cache/firmware/qcom/sm8550/sheng')
# ELF layout of fpcsheng: program headers are fixed by the stock TA build.
FPCSHENG_SIZE = 0x221058
FPCSHENG_PLACEMENTS = (
    (0x000000, 'b00'),
    (0x001000, 'b01'),
    (0x0f4000, 'b02'),
    (0x0f5000, 'b03'),
    (0x0f8000, 'b04'),
    (0x1fa000, 'b06'),
    (0x220000, 'b08'),
)
KEYMINT_SIZE = 0x64058


def sha256_file(path, chunk=1024 * 1024):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(chunk), b''):
            digest.update(block)
    return digest.hexdigest()


def download(url, output):
    command = ['curl', '-fL', '--retry', '8', '--retry-all-errors', '--retry-delay', '5',
               '--connect-timeout', '30', '--max-time', '600', '-o', str(output), url]
    print('downloading:', url, flush=True)
    subprocess.run(command, check=True)


def read_member(mcopy, image, path):
    result = subprocess.run([mcopy, '-i', str(image), f'::/image/{path}', '-'],
                            check=True, capture_output=True)
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', type=Path, default=Path('.'), help='device repository root')
    parser.add_argument('--archive', type=Path, help='already downloaded firmware zip')
    parser.add_argument('--url', default=DEFAULT_URL, help='firmware zip URL to download when --archive is absent')
    parser.add_argument('--sha256', default=DEFAULT_SHA256, help='expected firmware zip SHA-256')
    args = parser.parse_args()
    device = args.device.resolve()
    manifest_path = device / 'firmware/fingerprint/manifest.json'
    manifest = json.loads(manifest_path.read_text())
    mcopy = shutil.which('mcopy')
    if not mcopy:
        sys.exit('mcopy (mtools) is required to read the FAT stock modem image')

    with tempfile.TemporaryDirectory(prefix='sheng-fingerprint-') as temp_text:
        temp = Path(temp_text)
        if args.archive:
            archive = args.archive.resolve()
        else:
            archive = temp / 'firmware.zip'
            download(args.url, archive)
        actual = sha256_file(archive)
        if actual != args.sha256:
            sys.exit(f'firmware archive SHA-256 mismatch: {actual} != {args.sha256}')
        print(f'archive SHA-256 OK: {actual}', flush=True)

        with zipfile.ZipFile(archive) as package:
            package.extract('firmware-update/modem.img', temp)
            package.extract('firmware-update/keymaster.img', temp)
        modem = temp / 'firmware-update/modem.img'
        keymaster = temp / 'firmware-update/keymaster.img'

        fpcsheng = bytearray(FPCSHENG_SIZE)
        for offset, part in FPCSHENG_PLACEMENTS:
            data = read_member(mcopy, modem, f'fpcsheng.{part}')
            if offset + len(data) > len(fpcsheng):
                sys.exit(f'fpcsheng.{part} exceeds stock ELF layout')
            fpcsheng[offset:offset + len(data)] = data
        outputs = {
            'fpcsheng.mbn': bytes(fpcsheng),
            'keymint.mbn': keymaster.read_bytes()[:KEYMINT_SIZE],
        }

        verified = {}
        for name, expected in manifest['files'].items():
            if name not in outputs:
                sys.exit(f'no extractor for manifest file {name}')
            data = outputs[name]
            allowed = [expected['sha256'], *expected.get('alt_sha256', [])]
            digest = hashlib.sha256(data).hexdigest()
            if len(data) != expected['bytes'] or digest not in allowed:
                sys.exit(f'{name}: extracted bytes/hash {len(data)}/{digest} do not match manifest')
            verified[name] = (len(data), digest)

        target = device / TARGET_REL
        target.mkdir(parents=True, exist_ok=True)
        for name, data in outputs.items():
            destination = target / name
            partial = destination.with_name(destination.name + '.part')
            partial.write_bytes(data)
            os.chmod(partial, 0o600)
            partial.replace(destination)
        for name, (size, digest) in sorted(verified.items()):
            print(f'verified {name}: {size} bytes sha256 {digest}', flush=True)
    print(f'staged stock fingerprint TAs in {device / TARGET_REL}')


if __name__ == '__main__':
    main()
