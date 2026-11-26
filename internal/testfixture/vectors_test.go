package testfixture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVectorsAreAlwaysInPackage(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Clean(filepath.Join(cwd, "..", "..", "testdata", "vectors"))
	if filepath.Clean(Vectors) != want {
		t.Fatalf("vectors=%s, want %s", Vectors, want)
	}
}
