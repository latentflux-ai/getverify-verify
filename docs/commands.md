# Command reference

Updated: 2026-10-13

Run `getverify` with one of these commands. The examples assume the binary is on your PATH; use `./dist/getverify` when running the locally built binary.

| Command | Required files and behavior |
|---|---|
| `receipt <receipt.json> --keys <keys.json> [--proof <proof.json>] [--quotes <bundle.json>] [--decision <decision.json>] [--superseded <receipt.json>]` | Checks format, canonical body size, content hash, signing key validity at issuance, and signature. Optional flags add inclusion and full distinct quote-commitment coverage. Flags may appear in any order after the receipt filename. |
| `inclusion <receipt.json> --proof <proof.json> --keys <keys.json>` | Checks the receipt and its signed inclusion proof. |
| `chain <export.ndjson> --keys <keys.json>` | Checks every receipt, sequences starting at 1, hash links, zero genesis hash, and a common nonempty log ID. Empty exports fail. Encoded lines, including line endings, must be at most 1 MiB; LF, CRLF and an unterminated final line are supported. |
| `keys fetch <https-base-url> [-o <file>]` | GETs `{base}/api/v1/keys`; defaults to saving `keys.json` in the current directory. Existing files and symlinks are never replaced. The parent directory must exist and support hard links. |
| `version` | Prints version and commit; local builds default to `dev` and `unknown`. Builders may set `main.version` and `main.commit` using Go linker `-X` flags. |

## Key fetching

```sh
getverify keys fetch https://your-trusted-service.example -o downloaded-keys.json
```

Replace the example address with the actual trusted service address. No live server endpoint is supplied with this walkthrough. A base path is preserved: `https://host.example/service` requests `/service/api/v1/keys`.

Fetching is the only verifier command that uses the network. It requires HTTPS with normal certificate validation, rejects embedded credentials, query strings and fragments, and does not follow redirects. The request has a 15-second timeout and a 1 MiB response limit. Only HTTP 200 with a structurally valid key manifest is saved. Files are created with owner-only permissions. A complete temporary file is linked into place without replacing an existing destination. If publishing succeeds but temporary-file cleanup fails, the command reports success with a cleanup warning. Filesystem errors can prevent saving; choose a writable destination supporting hard links.

Downloading keys does not independently authenticate their owner. An attacker-controlled source can supply keys for attacker-signed receipts. Obtain and retain a manifest from a source you trust; offline verification does not contact the server to check for newer keys or revocation information. An empty manifest is structurally valid but cannot verify a receipt.

## Results and failures

- Exit **0**: requested verification checks passed, keys saved, or version printed.
- Exit **1**: verification failed, network/file access failed, or output could not be written.
- Exit **2**: command or arguments are invalid.

Verification prints one line per check, followed by `VALID` or `TAMPERED: <CODE>`. The first failing check determines the code; dependent checks are marked `[skipped]`. A failure means verification did not succeed, not necessarily that deliberate tampering occurred. File and network errors are written to standard error without exposing response bodies or credentials.

| Code | Meaning / next action |
|---|---|
| `RECEIPT-INVALID` | Malformed receipt or oversized chain line; obtain a complete, supported export. |
| `KEY-MANIFEST-INVALID` | Invalid public key manifest; obtain a valid copy from your trusted source. |
| `SCHEMA-UNKNOWN` | Unsupported receipt format; check producer/verifier compatibility. |
| `BODY-TOO-LARGE` | Canonical receipt body exceeds 4096 bytes. |
| `HASH-MISMATCH` | Receipt content does not match its stored hash. |
| `KEY-UNKNOWN` | The supplied manifest does not contain the signing key. |
| `KEY-NOT-VALID-AT-ISSUE` | The signing key was outside its allowed interval when the receipt or checkpoint was issued. |
| `SIGNATURE-INVALID` | Receipt signature cannot be verified with the selected key. |
| `PROOF-INVALID` | Inclusion path, receipt binding, or checkpoint root is invalid. |
| `CHECKPOINT-SIGNATURE-INVALID` | Checkpoint signature cannot be verified. |
| `QUOTE-MISMATCH` | Quote bundle/evidence is malformed, a supplied quote does not match, or a distinct commitment is uncovered. |
| `CHAIN-BROKEN` | Sequence, log identity, genesis or previous hash link is inconsistent, or the export is empty. |

## Input formats

The frozen schema is `getverify.receipt/v1`. Receipts carry a JSON `body`, hexadecimal SHA-256 `hash`, and unpadded base64url Ed25519 `signature` over the RFC 8785 canonical body bytes. Verification uses only the supplied manifest; its public keys use padded standard base64 SPKI DER. Key validity is inclusive at `valid_from` and exclusive at `valid_to`; null `valid_to` has no upper bound.

Quote bundles contain an unpadded base64url `salt` and `quotes` with numeric `segment` and string `text`. Matching hashes salt bytes followed by exact UTF-8 text, without Unicode normalization. Matching is by commitment hash, not segment or array order. One quote can cover repeated commitments; every supplied quote must match. Explicit empty evidence and an empty bundle pass as `0 of 0`; malformed or missing evidence arrays fail.

See the synthetic [example files](../examples) for the frozen v1 structures and the [tutorial](../README.md) for a worked verification.

## Buyer acceptance receipts

An `acceptance` receipt records GetVerify's assertion that an authenticated buyer
accepted a specific VERIFIED or REJECTED decision. It uses the same signatures,
body size limit, key manifest and log as decision receipts. Successful verification
prints `acceptance of <decision orn> (<outcome>)` followed by the checks and `VALID`.
This is GetVerify's signature, not a signature made with a buyer-held key.

```sh
getverify receipt examples/acceptance.json --keys examples/keys.json --decision examples/receipt.json
getverify inclusion examples/acceptance.json --keys examples/keys.json --proof examples/acceptance-proof.json
getverify chain examples/mixed-export.ndjson --keys examples/keys.json
```

The optional `--decision <decision.json>` receipt flag also authenticates the
supplied decision and compares its digest with the acceptance's `decision.hash`.
A different authenticated digest returns `HASH-MISMATCH`; supplying an acceptance
as the target, or using this flag on a decision receipt, returns `RECEIPT-INVALID`.
Without this flag, verification authenticates the signed acceptance assertion
without checking the referenced decision. Mixed-kind log exports and inclusion
proofs use the same checks as decision-only logs.

### Operator resolutions

A `resolution` receipt records GetVerify's authenticated operator resolution of a
PENDING decision. Valid output includes `resolution of <orn> (<outcome>)`.
The evidence remains on the superseded decision; private notes are never included.

```sh
getverify receipt examples/resolution.json --keys examples/keys.json --superseded examples/pending.json
getverify receipt examples/resolution-acceptance.json --keys examples/keys.json --decision examples/resolution.json
getverify chain examples/resolution-export.ndjson --keys examples/keys.json
```

`--superseded` is optional: it authenticates the supplied PENDING decision and
checks its signed hash and ORN. Without it, only the resolution assertion is
verified. Wrong kinds, non-PENDING targets and ORN mismatches fail with
`RECEIPT-INVALID`; hash mismatches fail with `HASH-MISMATCH`. Other authentication
failures retain their existing codes. `--decision` on an acceptance also accepts
a resolution receipt. These options do not determine the current server call state.

### Appeal results

An `appeal` receipt records the two parties' decisions and their determined result:
`upheld` when either keeps, `overturned` when both overturn, or `auto_closed` when
the deadline passes with at least one decision missing and no keep. Private reasons
and notes remain outside receipts. Valid output includes
`appeal result of <orn> (<result>)` and `VALID`.

```sh
getverify receipt examples/appeal.json --keys examples/keys.json --superseded examples/resolution.json
getverify inclusion examples/appeal.json --keys examples/keys.json --proof examples/appeal-proof.json
getverify receipt examples/appeal-acceptance.json --keys examples/keys.json --decision examples/appeal.json
getverify chain examples/appeal-export.ndjson --keys examples/keys.json
```

The optional `--superseded` check authenticates the target, compares its hash and
ORN, and requires a VERIFIED or REJECTED decision or resolution. Overturned flips
its outcome; upheld and auto_closed keep it. Invalid kinds, PENDING targets, ORN
mismatches, contradictory results or outcomes return `RECEIPT-INVALID`; digest
mismatches return `HASH-MISMATCH`. Other authentication codes are preserved.
Without the target, verification authenticates only the signed appeal assertion.
Acceptance's `--decision` check accepts an appeal, decision or resolution.
