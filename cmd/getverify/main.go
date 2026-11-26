// Command getverify checks GetVerify receipts without trusting the GetVerify servers.
//
// Receipt checks run offline against a user-supplied trusted key manifest.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

// version is overridden at release time via -ldflags "-X main.version=...".
var version = "dev"
var commit = "unknown"

const usage = "usage: getverify <command>\n\ncommands:\n  keys      fetch a public key manifest over HTTPS\n  version   print the version\n  receipt   verify a receipt with --keys <keys.json>\n  inclusion verify a receipt and its signed inclusion proof\n  chain     verify a log export with --keys <keys.json>\n"

// exitWriteFailed is returned when the result could not be written to stdout or stderr.
const exitWriteFailed = 1

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return finish(2, stderr, usage)
	}
	switch args[0] {
	case "receipt", "inclusion":
		return runReceipt(args[1:], stdout, stderr, args[0] == "inclusion")
	case "keys":
		return runKeys(args[1:], stdout, stderr, &http.Client{})
	case "chain":
		return runChain(args[1:], stdout, stderr)
	case "version":
		return finish(0, stdout, "getverify "+version+" (commit "+commit+")\n")
	default:
		return finish(2, stderr, fmt.Sprintf("unknown command %q\n\n%s", args[0], usage))
	}
}

// finish writes msg to w and returns code, or exitWriteFailed if the write itself fails.
func finish(code int, w io.Writer, msg string) int {
	if _, err := io.WriteString(w, msg); err != nil {
		return exitWriteFailed
	}
	return code
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
