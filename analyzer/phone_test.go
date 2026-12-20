package analyzer

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nyaruka/phonenumbers/v2"

	"github.com/daescha/presidio-go/recognizers"
)

var phoneTexts = map[string]string{
	"short": "call me at 212-555-0123 tomorrow",
	"long": strings.Repeat("Support line (212) 555-0123, London office +44 20 7946 0958 and Berlin 030 901820. "+
		"Paris: 01 42 68 53 00, Tel Aviv 03-555-1234, Mumbai +91 22 2778 0000, Toronto 416-555-0199, "+
		"São Paulo (11) 3333-4444. Invoice 12345 dated 2024-01-02 with ref A-998877. ", 10) +
		"Ünïcödé text before the last one: 0049 89 1234567.",
}

func phoneRecognizer() *localRecognizer {
	return &localRecognizer{entity: "PHONE_NUMBER", phone: &phoneConf{regions: phoneRegions, leniency: 1}}
}

func phoneResultsSequential(r *localRecognizer, text string) []Result {
	var out []Result
	for _, region := range r.phone.regions {
		for m := range phonenumbers.FindNumbersWithLeniency(text, region, phonenumbers.Leniency(r.phone.leniency), phoneMaxTries) {
			start := utf8.RuneCountInString(text[:m.Start()])
			out = append(out, Result{Entity: r.entity, Start: start, End: start + utf8.RuneCountInString(m.RawString()), Score: phoneScore})
		}
	}
	return recognizers.Merge(out)
}

func TestPhoneResultsMatchWholeTextScan(t *testing.T) {
	r := phoneRecognizer()
	for name, text := range phoneTexts {
		got, want := r.phoneResults(text), phoneResultsSequential(r, text)
		if len(want) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

func BenchmarkPhoneResults(b *testing.B) {
	r := phoneRecognizer()
	for name, text := range phoneTexts {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r.phoneResults(text)
			}
		})
	}
}
