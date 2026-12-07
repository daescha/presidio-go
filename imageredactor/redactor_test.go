package imageredactor

import (
	"context"
	"image"
	"image/color"
	"testing"

	"github.com/daescha/presidio-go/analyzer"
)

type fakeOCR []Word

func (f fakeOCR) Words(context.Context, image.Image) ([]Word, error) { return f, nil }

func TestRedact(t *testing.T) {
	a, err := analyzer.New(analyzer.WithEntities("US_SSN", "EMAIL_ADDRESS"))
	if err != nil {
		t.Fatal(err)
	}
	ocr := fakeOCR{
		{Text: "ssn", Box: image.Rect(0, 0, 10, 10)},
		{Text: "536-22-1234", Box: image.Rect(12, 0, 40, 10)},
		{Text: "mail", Box: image.Rect(0, 20, 10, 30)},
		{Text: "ann@example.com", Box: image.Rect(12, 20, 50, 30)},
	}
	src := image.NewRGBA(image.Rect(0, 0, 60, 40))
	out, boxes, err := Redact(context.Background(), src, ocr, a, "en", color.Black)
	if err != nil {
		t.Fatal(err)
	}
	if len(boxes) != 2 || boxes[0].Entity != "US_SSN" || boxes[0].Box != ocr[1].Box || boxes[1].Box != ocr[3].Box {
		t.Fatalf("boxes %+v", boxes)
	}
	black := color.RGBAModel.Convert(color.Black)
	if out.At(20, 5) != black || out.At(20, 25) != black || out.At(5, 5) == black || src.At(20, 5) == black {
		t.Fatal("wrong pixels filled")
	}
}
