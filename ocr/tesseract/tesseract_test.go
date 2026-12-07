package tesseract

import (
	"context"
	"image"
	"image/color"
	"image/draw"
	"testing"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/imageredactor"
	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

func TestRedactSSN(t *testing.T) {
	f, err := opentype.Parse(goregular.TTF)
	if err != nil {
		t.Fatal(err)
	}
	face, err := opentype.NewFace(f, &opentype.FaceOptions{Size: 40, DPI: 72})
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 480, 80))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	(&font.Drawer{Dst: img, Src: image.Black, Face: face, Dot: fixed.P(16, 54)}).DrawString("ssn 536-22-1234")
	a, err := analyzer.New(analyzer.WithEntities("US_SSN"))
	if err != nil {
		t.Fatal(err)
	}
	out, boxes, err := imageredactor.Redact(context.Background(), img, OCR{Languages: []string{"eng"}}, a, "en", color.Black)
	if err != nil {
		t.Fatal(err)
	}
	if len(boxes) != 1 || boxes[0].Entity != "US_SSN" || boxes[0].Box.Min.X <= 80 {
		t.Fatalf("boxes %+v", boxes)
	}
	if c := out.RGBAAt(boxes[0].Box.Min.X+2, boxes[0].Box.Min.Y+2); c != (color.RGBA{A: 255}) {
		t.Fatalf("box not filled: %v", c)
	}
}
