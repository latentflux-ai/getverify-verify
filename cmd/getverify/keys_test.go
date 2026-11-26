package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestFetchKeys(t *testing.T) {
	raw := testfixture.JSON(t, testfixture.New(t).Manifest)
	hits := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/prefix/api/v1/keys" || r.Method != "GET" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "keys.json")
	var out, stderr bytes.Buffer
	if code := runKeys([]string{"fetch", server.URL + "/prefix/", "-o", path}, &out, &stderr, server.Client()); code != 0 || stderr.Len() != 0 {
		t.Fatal(code, out.String(), stderr.String())
	}
	saved, err := os.ReadFile(path) //nolint:gosec // Test-owned destination inside t.TempDir.
	if err != nil || !bytes.Equal(saved, raw) {
		t.Fatal(string(saved), err)
	}
	if code := runKeys([]string{"fetch", server.URL + "/prefix", "-o", path}, &out, &stderr, server.Client()); code != 1 {
		t.Fatal(code)
	}
	saved, _ = os.ReadFile(path) //nolint:gosec // Test-owned destination inside t.TempDir.
	if !bytes.Equal(saved, raw) {
		t.Fatal("existing file changed")
	}
	if hits == 0 {
		t.Fatal("no request")
	}
}

func TestFetchRejectsResponses(t *testing.T) {
	for _, mode := range []string{"redirect", "status", "invalid", "oversize", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			hits := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				switch mode {
				case "redirect":
					http.Redirect(w, r, "/elsewhere", http.StatusFound)
				case "status":
					http.Error(w, "private server detail", 500)
				case "invalid":
					_, _ = fmt.Fprint(w, `{}`)
				case "oversize":
					_, _ = fmt.Fprint(w, strings.Repeat(" ", (1<<20)+1))
				case "truncated":
					w.Header().Set("Content-Length", "100")
					_, _ = fmt.Fprint(w, `{}`)
				}
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "keys.json")
			var out, stderr bytes.Buffer
			if code := runKeys([]string{"fetch", server.URL, "-o", path}, &out, &stderr, server.Client()); code != 1 {
				t.Fatal(code)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("saved failed response", err)
			}
			if hits != 1 || strings.Contains(stderr.String(), "private server detail") {
				t.Fatal(hits, stderr.String())
			}
		})
	}
}

func TestFetchUsageAndTLS(t *testing.T) {
	for _, args := range [][]string{nil, {"fetch"}, {"other", "https://example.test"}, {"fetch", "http://example.test"}, {"fetch", "https://u:p@example.test"}, {"fetch", "https://example.test?q=x"}, {"fetch", "https://example.test#x"}, {"fetch", "https://example.test", "-o"}, {"fetch", "https://example.test", "-o", ""}} {
		var out, stderr bytes.Buffer
		if code := runKeys(args, &out, &stderr, &http.Client{}); code != 2 {
			t.Fatal(args, code)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("untrusted TLS request") }))
	defer server.Close()
	var out, stderr bytes.Buffer
	if code := run([]string{"keys", "fetch", server.URL, "-o", filepath.Join(t.TempDir(), "keys.json")}, &out, &stderr); code != 1 {
		t.Fatal(code)
	}
}

func TestFetchDefaultAndSaveErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	raw := testfixture.JSON(t, testfixture.New(t).Manifest)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer server.Close()
	var out, stderr bytes.Buffer
	if code := runKeys([]string{"fetch", server.URL}, &out, &stderr, server.Client()); code != 0 || out.String() != "Saved keys to \"keys.json\". Use this file only if you trust its source.\n" {
		t.Fatal(code, out.String(), stderr.String())
	}
	for _, path := range []string{"keys.json", "missing/keys.json"} {
		if code := runKeys([]string{"fetch", server.URL, "-o", path}, &out, &stderr, server.Client()); code != 1 {
			t.Fatal(code)
		}
	}
	if err := os.Symlink("keys.json", "link.json"); err != nil {
		t.Fatal(err)
	}
	if code := runKeys([]string{"fetch", server.URL, "-o", "link.json"}, &out, &stderr, server.Client()); code != 1 {
		t.Fatal(code)
	}
	if code := runKeys([]string{"fetch", server.URL, "-o", "other.json"}, failingWriter{}, &stderr, server.Client()); code != 1 {
		t.Fatal(code)
	}
	leftovers, err := filepath.Glob(".getverify-keys-*")
	if err != nil || len(leftovers) != 0 {
		t.Fatal(leftovers, err)
	}
}

func TestPublishedKeysCleanupWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	published, err := saveNewKeys(path, []byte(`{"keys":[]}`), func(temp string) error {
		if err := os.Remove(temp); err != nil { //nolint:gosec // Remove the generated test temporary file.
			t.Fatal(err)
		}
		return fmt.Errorf("synthetic cleanup failure")
	})
	if !published || err == nil {
		t.Fatal(published, err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatal(statErr)
	}
	var out, stderr bytes.Buffer
	if code := reportKeySave(path, published, err, &out, &stderr); code != 0 || !strings.Contains(out.String(), "Saved keys") || !strings.Contains(stderr.String(), "Keys were saved") {
		t.Fatal(code, out.String(), stderr.String())
	}
	if code := reportKeySave(path, published, err, &out, failingWriter{}); code != 1 {
		t.Fatal(code)
	}
}
