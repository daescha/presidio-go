//go:build !hashner || !cgo

package hashner

import "github.com/daescha/presidio-go/analyzer"

type handle struct{}

func load(string) (handle, []string, error) { return handle{}, nil, ErrNoLibrary }

func (handle) free() {}

func (handle) entities(string, []string, float64) ([]analyzer.Result, error) {
	return nil, ErrNoLibrary
}
