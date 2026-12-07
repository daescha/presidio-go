package dicomredactor

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"math/big"
	"slices"

	"github.com/suyashkumar/dicom"
	"github.com/suyashkumar/dicom/pkg/tag"
)

//go:generate python3 -I gen_profile.py

// Deidentify applies the PS3.15 Basic Application Level Confidentiality Profile; UIDs map to 2.25 UIDs keyed by key.
func Deidentify(ds *dicom.Dataset, key []byte) error {
	uid := func(v string) string {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(v))
		return "2.25." + new(big.Int).SetBytes(m.Sum(nil)[:16]).String()
	}
	var clean func(elems []*dicom.Element) ([]*dicom.Element, error)
	clean = func(elems []*dicom.Element) ([]*dicom.Element, error) {
		var kept []*dicom.Element
		for _, e := range elems {
			t := e.Tag
			act := profile[uint32(t.Group)<<16|uint32(t.Element)]
			if t == tag.MediaStorageSOPInstanceUID {
				act = 'U'
			}
			if t.Group%2 == 1 || t.Group&0xff00 == 0x5000 || t.Group&0xff00 == 0x6000 && (t.Element == 0x3000 || t.Element == 0x4000) {
				act = 'X'
			}
			var data any
			switch act {
			case 'X':
				continue
			case 'Z':
				data = map[dicom.ValueType]any{dicom.Strings: []string{}, dicom.Ints: []int{}, dicom.Floats: []float64{}, dicom.Bytes: []byte{}}[e.Value.ValueType()]
			case 'U':
				vs, _ := e.Value.GetValue().([]string)
				out := make([]string, len(vs))
				for i, v := range vs {
					out[i] = uid(v)
				}
				data = out
			}
			if items, ok := e.Value.GetValue().([]*dicom.SequenceItemValue); ok && act != 'Z' {
				var seq [][]*dicom.Element
				for _, it := range items {
					c, err := clean(it.GetValue().([]*dicom.Element))
					if err != nil {
						return nil, err
					}
					seq = append(seq, c)
				}
				data = seq
			}
			if data == nil && act == 'Z' {
				data = [][]*dicom.Element{}
			}
			if data != nil {
				n, err := dicom.NewElement(t, data)
				if err != nil {
					return nil, err
				}
				e.Value = n.Value
			}
			kept = append(kept, e)
		}
		return kept, nil
	}
	elems, err := clean(ds.Elements)
	if err != nil {
		return err
	}
	ds.Elements = elems
	for t, v := range map[tag.Tag]string{tag.PatientIdentityRemoved: "YES", tag.DeidentificationMethod: "PS3.15 Basic Application Level Confidentiality Profile"} {
		n, err := dicom.NewElement(t, []string{v})
		if err != nil {
			return err
		}
		if old, err := ds.FindElementByTag(t); err == nil {
			old.Value = n.Value
		} else {
			ds.Elements = append(ds.Elements, n)
		}
	}
	slices.SortFunc(ds.Elements, func(a, b *dicom.Element) int {
		return cmp.Compare(uint32(a.Tag.Group)<<16|uint32(a.Tag.Element), uint32(b.Tag.Group)<<16|uint32(b.Tag.Element))
	})
	return nil
}
