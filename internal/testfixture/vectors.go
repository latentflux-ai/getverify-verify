package testfixture

import (
	"path/filepath"
	"runtime"
)

// Vectors always points to the in-package public synthetic test vectors.
var Vectors = vectorPath()

func vectorPath() string {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		panic("cannot locate public test vectors")
	}
	root := filepath.Join(filepath.Dir(source), "..", "..")
	return filepath.Join(root, "testdata", "vectors")
}
