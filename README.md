# Check a GetVerify receipt

GetVerify checks that a receipt has not changed, was signed by a key you supplied,
and, when requested, matches its log proof and quoted evidence. It works offline.
`VALID` confirms those checks; it does not prove a business verdict is correct or
that the supplied keys belong to the organization you intended.

## Download and authenticate the program

Open [Releases](https://github.com/latentflux-ai/getverify-verify/releases) and
choose a version and the archive matching your computer:

| Computer | Archive suffix |
|---|---|
| Mac with Apple silicon | `darwin_arm64.tar.gz` |
| Mac with Intel processor | `darwin_amd64.tar.gz` |
| Linux Intel/AMD 64-bit | `linux_amd64.tar.gz` |
| Linux ARM 64-bit | `linux_arm64.tar.gz` |
| Windows Intel/AMD 64-bit | `windows_amd64.zip` |

Download that archive, `checksums.txt` and `checksums.txt.sigstore.json` into one
folder. Each archive has an SPDX software inventory alongside it. Install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) version
3.1.3 or newer, then open a terminal in the download folder.

These commands use an example version, **v1.2.3**. Replace it everywhere with the
actual release tag you selected; no release is implied by this example.

```sh
cosign verify-blob --certificate-identity 'https://github.com/latentflux-ai/getverify-verify/.github/workflows/release.yml@refs/tags/v1.2.3' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' --bundle checksums.txt.sigstore.json checksums.txt
```

Continue only if verification succeeds. This pins both the publisher workflow
and its exact version, rather than accepting any valid signing identity.
Check the archive's SHA-256 against its line in the now-authenticated file:

```sh
# Linux
sha256sum getverify_1.2.3_linux_amd64.tar.gz
# macOS
shasum -a 256 getverify_1.2.3_darwin_arm64.tar.gz
```

On Windows PowerShell, use `Get-FileHash .\getverify_1.2.3_windows_amd64.zip -Algorithm SHA256`.
The digest must match exactly (hexadecimal letter case does not matter). Then
extract the archive: `tar -xzf <archive.tar.gz>` on Mac/Linux, or **Extract All**
on Windows. LICENSE, NOTICE, this guide and synthetic examples are included.

## Try a sample, then your receipt

From the extracted folder on Mac/Linux:

```sh
./getverify receipt examples/receipt.json --keys examples/keys.json --proof examples/proof.json --quotes examples/bundle.json
```

On Windows PowerShell, replace `./getverify` with `.\getverify.exe`. The last line
should be `VALID` and the exit status 0. The bundled keys and receipt are public
synthetic examples, not trust sources for real receipts.

For your receipt, replace the filenames with the exported receipt, keys and
optional proof/evidence files obtained through a source you independently trust.
Omitting `--proof` or `--quotes` omits those checks. `TAMPERED: <CODE>` means a
requested check failed (exit 1), which can also mean a wrong or damaged input,
not necessarily deliberate tampering. See the [command reference](docs/commands.md).

This is a read-only source mirror; pull requests are not accepted here.
See [SECURITY.md](SECURITY.md) for confidential vulnerability reporting.
