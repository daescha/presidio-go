package analyzer

import (
	"unicode/utf8"

	"github.com/nyaruka/phonenumbers/v2"

	"github.com/daescha/presidio-go/recognizers"
)

const (
	phoneScore    = 0.4
	phoneMaxTries = 65535
)

var (
	phoneContext = []string{"phone", "number", "telephone", "cell", "cellphone", "mobile", "call"}
	phoneRegions = []string{"US", "GB", "DE", "FR", "IL", "IN", "CA", "BR"}
)

type phoneConf struct {
	regions  []string
	leniency int
}

// phoneResults follows PhoneRecognizer.analyze; the matcher reports byte offsets and results count runes.
func (r *localRecognizer) phoneResults(text string) []Result {
	var out []Result
	for _, region := range r.phone.regions {
		for m := range phonenumbers.FindNumbersWithLeniency(text, region, phonenumbers.Leniency(r.phone.leniency), phoneMaxTries) {
			start := utf8.RuneCountInString(text[:m.Start()])
			end := start + utf8.RuneCountInString(m.RawString())
			out = append(out, Result{Entity: r.entity, Start: start, End: end, Score: phoneScore})
		}
	}
	return recognizers.Merge(out)
}
