package dicomredactor

import (
	"strings"
	"testing"

	"github.com/suyashkumar/dicom"
	"github.com/suyashkumar/dicom/pkg/tag"
)

func TestDeidentify(t *testing.T) {
	elem := func(tg tag.Tag, v any) *dicom.Element {
		e, err := dicom.NewElement(tg, v)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ds := func() dicom.Dataset {
		return dicom.Dataset{Elements: []*dicom.Element{
			elem(tag.PatientName, []string{"Kowalczyk^Anna"}),
			elem(tag.PatientID, []string{"P123"}),
			elem(tag.AccessionNumber, []string{"A1"}),
			elem(tag.Modality, []string{"CT"}),
			elem(tag.StudyInstanceUID, []string{"1.2.3.4"}),
			{Tag: tag.Tag{Group: 0x0009, Element: 0x0010}, RawValueRepresentation: "LO", Value: elem(tag.PatientID, []string{"VENDOR"}).Value},
			elem(tag.ReferencedImageSequence, [][]*dicom.Element{{elem(tag.ReferencedSOPInstanceUID, []string{"1.2.3.4"}), elem(tag.PatientName, []string{"X"})}}),
		}}
	}
	a, b := ds(), ds()
	if err := Deidentify(&a, []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := Deidentify(&b, []byte("k")); err != nil {
		t.Fatal(err)
	}
	str := func(d dicom.Dataset, tg tag.Tag) string {
		e, err := d.FindElementByTag(tg)
		if err != nil {
			return "<missing>"
		}
		return strings.Join(e.Value.GetValue().([]string), "\\")
	}
	if got := str(a, tag.PatientName); got != "" {
		t.Fatalf("PatientName %q", got)
	}
	if str(a, tag.AccessionNumber) != "" || str(a, tag.Modality) != "CT" || str(a, tag.PatientIdentityRemoved) != "YES" {
		t.Fatalf("accession %q modality %q removed %q", str(a, tag.AccessionNumber), str(a, tag.Modality), str(a, tag.PatientIdentityRemoved))
	}
	uid := str(a, tag.StudyInstanceUID)
	if !strings.HasPrefix(uid, "2.25.") || uid == "1.2.3.4" || uid != str(b, tag.StudyInstanceUID) || len(uid) > 64 {
		t.Fatalf("uid %q", uid)
	}
	if _, err := a.FindElementByTag(tag.Tag{Group: 0x0009, Element: 0x0010}); err == nil {
		t.Fatal("private tag kept")
	}
	seq, _ := a.FindElementByTag(tag.ReferencedImageSequence)
	item := seq.Value.GetValue().([]*dicom.SequenceItemValue)[0].GetValue().([]*dicom.Element)
	if len(item) != 2 || strings.Join(item[0].Value.GetValue().([]string), "") != uid {
		t.Fatalf("sequence item %v", item)
	}
}
