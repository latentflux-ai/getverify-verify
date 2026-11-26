package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/verify"
)

const chainUsage = "usage: getverify chain <export.ndjson> --keys <keys.json>\n"

func runChain(args []string, stdout, stderr io.Writer) int {
	paths, ok := verificationPaths(args, false)
	if !ok || len(args) != 3 {
		return finish(2, stderr, chainUsage)
	}
	manifest, err := os.ReadFile(paths.keys) //nolint:gosec // The user selects this local key manifest.
	if err != nil {
		return finish(1, stderr, "Cannot read the key manifest.\n")
	}
	file, err := os.Open(paths.receipt) //nolint:gosec // The user selects this local log export.
	if err != nil {
		return finish(1, stderr, "Cannot read the log export.\n")
	}
	code := verifyChainStream(file, manifest, stdout, stderr)
	if err := file.Close(); err != nil {
		return finish(1, stderr, "Cannot close the log export.\n")
	}
	return code
}

// maxChainLineBytes bounds the encoded record, including any line ending.
// This transport limit is separate from the 4096-byte canonical body limit.
const maxChainLineBytes = 1 << 20

func verifyChainStream(input io.Reader, manifest []byte, stdout, stderr io.Writer) int {
	reader := bufio.NewReaderSize(input, maxChainLineBytes+1)
	var chain verify.Chain
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxChainLineBytes {
			return chainFailure(stdout, envelope.ReceiptInvalid, chain.Count()+1)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return finish(1, stderr, fmt.Sprintf("Cannot read the log export at position %d.\n", chain.Count()+1))
		}
		if len(line) > 0 {
			next, result := chain.Append(line, manifest)
			if result.Code() != "" {
				return chainFailure(stdout, result.Code(), chain.Count()+1)
			}
			chain = next
			if _, err := fmt.Fprintf(stdout, "  [ok] receipt at position %d\n", chain.Count()); err != nil {
				return 1
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if code := chain.Finish(); code != "" {
		return chainFailure(stdout, code, 1)
	}
	return finish(0, stdout, fmt.Sprintf("VALID: %d receipts in one chain\n", chain.Count()))
}

func chainFailure(stdout io.Writer, code envelope.Code, position uint64) int {
	return finish(1, stdout, fmt.Sprintf("  [FAIL] %s at position %d\nTAMPERED: %s at position %d\n", code, position, code, position))
}
