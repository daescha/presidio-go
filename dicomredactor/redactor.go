// Package dicomredactor follows Presidio's DicomImageRedactorEngine: text tags join a deny list, OCR finds PII.
package dicomredactor

import (
	"context"
	"errors"
	"image"
	"image/color"
	"reflect"
	"slices"
	"strings"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/imageredactor"
	"github.com/suyashkumar/dicom"
	"github.com/suyashkumar/dicom/pkg/tag"
)

// Redact sets the PII word boxes of every native frame of ds to the frame's lowest value and returns the boxes.
func Redact(ctx context.Context, ds *dicom.Dataset, ocr imageredactor.OCR, a *analyzer.Analyzer, language string, opts ...analyzer.CallOption) ([]imageredactor.Box, error) {
	var phi []string
	for _, e := range ds.Elements {
		switch e.RawValueRepresentation {
		case "PN", "LO", "SH":
			vs, _ := e.Value.GetValue().([]string)
			for _, v := range vs {
				phi = append(phi, strings.TrimSpace(v))
				if e.RawValueRepresentation == "PN" {
					phi = append(phi, strings.FieldsFunc(v, func(r rune) bool { return r == '^' || r == ' ' })...)
				}
			}
		}
	}
	if phi = slices.DeleteFunc(phi, func(s string) bool { return len(s) < 2 }); len(phi) > 0 {
		opts = append(opts, analyzer.DenyList("PERSON", phi...))
	}
	e, err := ds.FindElementByTag(tag.PixelData)
	if err != nil {
		return nil, err
	}
	var all []imageredactor.Box
	for _, f := range dicom.MustGetPixelDataInfo(e.Value).Frames {
		if f.Encapsulated {
			return nil, errors.New("dicomredactor: encapsulated pixel data is not supported")
		}
		n := f.NativeData
		raw := reflect.ValueOf(n.RawDataSlice())
		get := func(i int) int64 {
			if v := raw.Index(i); v.CanInt() {
				return v.Int()
			}
			return int64(raw.Index(i).Uint())
		}
		lo, hi := get(0), get(0)
		for i := range raw.Len() {
			lo, hi = min(lo, get(i)), max(hi, get(i))
		}
		spp := n.SamplesPerPixel()
		img := image.NewGray(image.Rect(0, 0, n.Cols(), n.Rows()))
		for p := range img.Pix {
			var sum int64
			for s := range spp {
				sum += get(p*spp + s)
			}
			if hi > lo {
				img.Pix[p] = uint8((sum/int64(spp) - lo) * 255 / (hi - lo))
			}
		}
		_, boxes, err := imageredactor.Redact(ctx, img, ocr, a, language, color.Black, opts...)
		if err != nil {
			return nil, err
		}
		for _, b := range boxes {
			r := b.Box.Intersect(img.Bounds())
			for y := r.Min.Y; y < r.Max.Y; y++ {
				for x := r.Min.X; x < r.Max.X; x++ {
					for s := range spp {
						if v := raw.Index((y*n.Cols()+x)*spp + s); v.CanInt() {
							v.SetInt(lo)
						} else {
							v.SetUint(uint64(lo))
						}
					}
				}
			}
		}
		all = append(all, boxes...)
	}
	return all, nil
}
