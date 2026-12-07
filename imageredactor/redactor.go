// Package imageredactor follows Presidio's ImageRedactorEngine: OCR, analyze the text, fill the matched word boxes.
package imageredactor

import (
	"context"
	"image"
	"image/color"
	"image/draw"
	"strings"
	"unicode/utf8"

	"github.com/daescha/presidio-go/analyzer"
)

// Word is one OCR word and its pixel bounds.
type Word struct {
	Text string
	Box  image.Rectangle
}

// OCR finds the words of an image in reading order.
type OCR interface {
	Words(ctx context.Context, img image.Image) ([]Word, error)
}

// Box is a filled word box and the entity found in it.
type Box struct {
	Entity string
	Box    image.Rectangle
}

// Redact returns a copy of img with each word box inside an analyzer result filled with fill, and the filled boxes.
func Redact(ctx context.Context, img image.Image, ocr OCR, a *analyzer.Analyzer, language string, fill color.Color, opts ...analyzer.CallOption) (*image.RGBA, []Box, error) {
	words, err := ocr.Words(ctx, img)
	if err != nil {
		return nil, nil, err
	}
	var text strings.Builder
	starts := make([]int, len(words))
	for i, w := range words {
		if i > 0 {
			text.WriteByte(' ')
		}
		starts[i] = utf8.RuneCountInString(text.String())
		text.WriteString(w.Text)
	}
	results, err := a.Analyze(ctx, text.String(), language, opts...)
	if err != nil {
		return nil, nil, err
	}
	out := image.NewRGBA(img.Bounds())
	draw.Draw(out, out.Bounds(), img, img.Bounds().Min, draw.Src)
	var boxes []Box
	for i, w := range words {
		end := starts[i] + utf8.RuneCountInString(w.Text)
		for _, r := range results {
			if r.Start < end && starts[i] < r.End {
				boxes = append(boxes, Box{Entity: r.Entity, Box: w.Box})
				draw.Draw(out, w.Box, image.NewUniform(fill), image.Point{}, draw.Src)
				break
			}
		}
	}
	return out, boxes, nil
}
