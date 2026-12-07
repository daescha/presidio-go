// Package tesseract implements imageredactor.OCR with Tesseract through gosseract, which needs cgo and libtesseract.
package tesseract

import (
	"bytes"
	"context"
	"image"
	"image/png"

	"github.com/daescha/presidio-go/imageredactor"
	"github.com/otiai10/gosseract/v2"
)

// OCR reads words in the given Tesseract languages, such as "eng" or "deu".
type OCR struct{ Languages []string }

// Words runs Tesseract on img and returns its words with their bounding boxes.
func (o OCR) Words(_ context.Context, img image.Image) ([]imageredactor.Word, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	c := gosseract.NewClient()
	defer c.Close()
	if len(o.Languages) > 0 {
		if err := c.SetLanguage(o.Languages...); err != nil {
			return nil, err
		}
	}
	if err := c.SetImageFromBytes(buf.Bytes()); err != nil {
		return nil, err
	}
	found, err := c.GetBoundingBoxes(gosseract.RIL_WORD)
	if err != nil {
		return nil, err
	}
	words := make([]imageredactor.Word, len(found))
	for i, b := range found {
		words[i] = imageredactor.Word{Text: b.Word, Box: b.Box}
	}
	return words, nil
}
