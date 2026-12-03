//go:build hashner && cgo

package hashner

// #cgo LDFLAGS: -lhashner
// #include <hashner.h>
import "C"

import (
	"errors"
	"unsafe"

	"github.com/daescha/presidio-go/analyzer"
)

type handle struct{ p *C.HashnerModel }

func cErr(e *C.char) error {
	defer C.hashner_string_free(e)
	return errors.New(C.GoString(e))
}

func load(dir string) (handle, []string, error) {
	cdir := append([]byte(dir), 0)
	var e *C.char
	p := C.hashner_model_load((*C.char)(unsafe.Pointer(&cdir[0])), &e)
	if p == nil {
		return handle{}, nil, cErr(e)
	}
	labels := make([]string, C.hashner_label_count(p))
	for i := range labels {
		labels[i] = C.GoString(C.hashner_label(p, C.uint32_t(i)))
	}
	return handle{p}, labels, nil
}

func (h handle) free() { C.hashner_model_free(h.p) }

func (h handle) entities(text string, byLabel []string, score float64) ([]analyzer.Result, error) {
	var out *C.HashnerEntity
	var n C.size_t
	var e *C.char
	if C.hashner_entities(h.p, (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(text))), C.size_t(len(text)), &out, &n, &e) != 0 {
		return nil, cErr(e)
	}
	defer C.hashner_entities_free(out, n)
	var res []analyzer.Result
	for _, x := range unsafe.Slice(out, n) {
		if entity := byLabel[x.label]; entity != "" {
			res = append(res, analyzer.Result{Entity: entity, Start: int(x.start), End: int(x.end), Score: score})
		}
	}
	return res, nil
}
