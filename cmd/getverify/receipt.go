package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/latentflux-ai/getverify-verify/internal/verify"
)

const receiptUsage = "usage: getverify receipt <receipt.json> --keys <keys.json> [--proof <proof.json>] [--quotes <bundle.json>] [--decision <decision.json>] [--superseded <receipt.json>]\n"
const inclusionUsage = "usage: getverify inclusion <receipt.json> --proof <proof.json> --keys <keys.json>\n"

func runReceipt(args []string, stdout, stderr io.Writer, requireProof bool) int {
	paths, ok := verificationPaths(args, requireProof)
	if !ok {
		usage := receiptUsage
		if requireProof {
			usage = inclusionUsage
		}
		return finish(2, stderr, usage)
	}
	raw, err := os.ReadFile(paths.receipt) //nolint:gosec // Local CLI input is an explicit user-selected path.
	if err != nil {
		return finish(1, stderr, "Cannot read the receipt file.\n")
	}
	keys, err := os.ReadFile(paths.keys) //nolint:gosec // The user explicitly selects the local trust manifest.
	if err != nil {
		return finish(1, stderr, "Cannot read the key manifest.\n")
	}
	var result verify.Result
	if paths.proof != "" {
		proof, err := os.ReadFile(paths.proof) //nolint:gosec // The user explicitly selects this local proof.
		if err != nil {
			return finish(1, stderr, "Cannot read the proof file.\n")
		}
		result = verify.Inclusion(raw, keys, proof)
	} else {
		result = verify.Receipt(raw, keys)
	}
	if paths.quotes != "" {
		var bundle []byte
		if result.Code() == "" {
			bundle, err = os.ReadFile(paths.quotes) //nolint:gosec // The user selects this local private quote bundle.
			if err != nil {
				return finish(1, stderr, "Cannot read the quote bundle.\n")
			}
		}
		result = verify.WithQuotes(result, bundle)
	}
	if paths.decision != "" {
		var decision []byte
		if result.Code() == "" {
			decision, err = os.ReadFile(paths.decision) //nolint:gosec // Explicit user-selected local decision receipt.
			if err != nil {
				return finish(1, stderr, "Cannot read the decision receipt.\n")
			}
		}
		result = verify.WithDecision(result, decision, keys)
	}
	if paths.superseded != "" {
		var superseded []byte
		if result.Code() == "" {
			superseded, err = os.ReadFile(paths.superseded) //nolint:gosec // Explicit user-selected local superseded receipt.
			if err != nil {
				return finish(1, stderr, "Cannot read the superseded receipt.\n")
			}
		}
		result = verify.WithSuperseded(result, superseded, keys)
	}
	return renderReceipt(result, stdout)
}

func renderReceipt(result verify.Result, stdout io.Writer) int {
	var output strings.Builder
	// Show identifiers only after authentication, quoted to escape control characters.
	if result.Code() == "" {
		r := result.Receipt
		fmt.Fprintf(&output, "Receipt %q (log %q, sequence %d)\n", r.ORN, r.LogID, r.Sequence)
		if r.Kind == "appeal" {
			fmt.Fprintf(&output, "  appeal result of %s (%s)\n", r.Supersedes.ORN, r.Result)
		}
		if r.Kind == "resolution" {
			fmt.Fprintf(&output, "  resolution of %s (%s)\n", r.Supersedes.ORN, r.Outcome)
		}
		if r.Kind == "acceptance" {
			fmt.Fprintf(&output, "  acceptance of %s (%s)\n", r.Decision.ORN, r.Outcome)
		}
	}
	for _, check := range result.Checks {
		switch {
		case check.Skipped:
			fmt.Fprintf(&output, "  [skipped] %s\n", check.Name)
		case check.Code != "":
			fmt.Fprintf(&output, "  [FAIL] %s: %s\n", check.Code, check.Name)
		default:
			fmt.Fprintf(&output, "  [ok] %s\n", check.Name)
		}
	}
	if code := result.Code(); code != "" {
		fmt.Fprintf(&output, "TAMPERED: %s\n", code)
		return finish(1, stdout, output.String())
	}
	output.WriteString("VALID\n")
	return finish(0, stdout, output.String())
}

// verificationPaths accepts the documented positional file and either flag order.
func verificationPaths(args []string, requireProof bool) (inputPaths, bool) {
	var paths inputPaths
	if len(args) < 3 || len(args)%2 != 1 || args[0] == "" || strings.HasPrefix(args[0], "--") {
		return paths, false
	}
	paths.receipt = args[0]
	for i := 1; i < len(args); i += 2 {
		value := args[i+1]
		if value == "" || strings.HasPrefix(value, "--") {
			return paths, false
		}
		switch args[i] {
		case "--keys":
			if paths.keys != "" {
				return paths, false
			}
			paths.keys = value
		case "--proof":
			if paths.proof != "" {
				return paths, false
			}
			paths.proof = value
		case "--superseded":
			if paths.superseded != "" {
				return paths, false
			}
			paths.superseded = value
		case "--decision":
			if paths.decision != "" {
				return paths, false
			}
			paths.decision = value
		case "--quotes":
			if paths.quotes != "" {
				return paths, false
			}
			paths.quotes = value
		default:
			return paths, false
		}
	}
	return paths, paths.keys != "" && (!requireProof || (paths.proof != "" && paths.quotes == "" && paths.decision == "" && paths.superseded == ""))
}

type inputPaths struct{ receipt, keys, proof, quotes, decision, superseded string }
