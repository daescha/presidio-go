package dicomredactor

import (
	"context"
	"image"
	"testing"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/imageredactor"
	"github.com/suyashkumar/dicom"
	"github.com/suyashkumar/dicom/pkg/frame"
	"github.com/suyashkumar/dicom/pkg/tag"
)

type fakeOCR []imageredactor.Word

func (f fakeOCR) Words(context.Context, image.Image) ([]imageredactor.Word, error) { return f, nil }

func TestRedact(t *testing.T) {
	nf := frame.NewNativeFrame[uint16](16, 80, 480, 80*480, 1)
	for i := range nf.RawData {
		nf.RawData[i] = uint16(i % 4000)
	}
	elem := func(tg tag.Tag, v any) *dicom.Element {
		e, err := dicom.NewElement(tg, v)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ds := dicom.Dataset{Elements: []*dicom.Element{
		elem(tag.PatientName, []string{"Kowalczyk^Anna"}),
		elem(tag.Rows, []int{80}), elem(tag.Columns, []int{480}),
		elem(tag.PixelData, dicom.PixelDataInfo{Frames: []*frame.Frame{{NativeData: nf}}}),
	}}
	a, err := analyzer.New()
	if err != nil {
		t.Fatal(err)
	}
	boxes, err := Redact(context.Background(), &ds, fakeOCR{{Text: "Kowalczyk", Box: image.Rect(16, 20, 220, 60)}, {Text: "scan", Box: image.Rect(240, 20, 330, 60)}}, a, "en")
	if err != nil {
		t.Fatal(err)
	}
	if len(boxes) != 1 || boxes[0].Entity != "PERSON" || boxes[0].Box.Min.X > 40 || boxes[0].Box.Max.X > 300 {
		t.Fatalf("boxes %+v", boxes)
	}
	b := boxes[0].Box
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if nf.RawData[y*480+x] != 0 {
				t.Fatalf("pixel %d,%d not filled", x, y)
			}
		}
	}
}
