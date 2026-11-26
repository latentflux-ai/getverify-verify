package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
)

const keysUsage = "usage: getverify keys fetch <https-base-url> [-o keys.json]\n"
const maxManifestBytes = 1 << 20

func keyFetchPaths(args []string) (string, string, bool) {
	if len(args) != 2 && len(args) != 4 {
		return "", "", false
	}
	if args[0] != "fetch" {
		return "", "", false
	}
	destination := "keys.json"
	if len(args) == 4 {
		if args[2] != "-o" || args[3] == "" {
			return "", "", false
		}
		destination = args[3]
	}
	u, err := url.Parse(args[1])
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", false
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/keys"
	u.RawPath = ""
	return u.String(), destination, true
}

// runKeys is the only command that uses the network. Tests inject a TLS client.
func runKeys(args []string, stdout, stderr io.Writer, client *http.Client) int {
	endpoint, destination, ok := keyFetchPaths(args)
	if !ok {
		return finish(2, stderr, keysUsage)
	}
	// Copy the client so timeout and redirect policy cannot mutate a caller's client.
	bounded := *client
	bounded.Timeout = 15 * time.Second
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	raw, err := fetchManifest(&bounded, endpoint)
	if err != nil {
		return finish(1, stderr, "Cannot fetch keys: use a trusted HTTPS address returning a valid key manifest (up to 1 MiB); redirects are not followed.\n")
	}
	published, err := saveNewKeys(destination, raw, os.Remove)
	return reportKeySave(destination, published, err, stdout, stderr)
}

func fetchManifest(client *http.Client, endpoint string) ([]byte, error) {
	response, err := client.Get(endpoint) //nolint:gosec // Explicit user-selected HTTPS endpoint; redirects disabled.
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, maxManifestBytes+1))
	closeErr := response.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || len(raw) > maxManifestBytes {
		return nil, errors.New("invalid response")
	}
	if _, code := envelope.ParseManifest(raw); code != "" {
		return nil, errors.New(string(code))
	}
	return raw, nil
}

// Publish a fully written file with an exclusive hard link: existing files,
// including symlinks, cannot be replaced, and partial downloads never appear.
func saveNewKeys(destination string, raw []byte, remove func(string) error) (published bool, err error) {
	file, err := os.CreateTemp(filepath.Dir(destination), ".getverify-keys-*")
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, remove(file.Name())) }()
	_, writeErr := file.Write(raw)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return false, err
	}
	err = os.Link(file.Name(), destination)
	return err == nil, err
}

func reportKeySave(destination string, published bool, err error, stdout, stderr io.Writer) int {
	if !published {
		return finish(1, stderr, "Cannot save keys: choose a new filename with -o in a writable folder on a filesystem supporting hard links; existing files are never replaced.\n")
	}
	if err != nil && finish(0, stderr, "Keys were saved, but the temporary file could not be removed. Check the destination folder for .getverify-keys-* files.\n") != 0 {
		return 1
	}
	return finish(0, stdout, fmt.Sprintf("Saved keys to %q. Use this file only if you trust its source.\n", destination))
}
