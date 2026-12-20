package analyzer

import (
	"runtime"
	"slices"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/nyaruka/phonenumbers/v2"

	"github.com/daescha/presidio-go/recognizers"
)

const (
	phoneScore    = 0.4
	phoneMaxTries = 65535
	// phoneMargin bytes cover more than the longest non-digit stretch inside a candidate and its neighbour checks
	phoneMargin    = 128
	phoneMaxGap    = 4
	phoneMinDigits = 3
)

var (
	phoneContext = []string{"phone", "number", "telephone", "cell", "cellphone", "mobile", "call"}
	phoneRegions = []string{"US", "GB", "DE", "FR", "IL", "IN", "CA", "BR"}
)

type phoneConf struct {
	regions  []string
	leniency int
}

// phoneResults follows PhoneRecognizer.analyze over windows around digits; the matcher reports byte offsets.
func (r *localRecognizer) phoneResults(text string) []Result {
	var windows [][2]int
	group := [3]int{-1}
	gap := 0
	flush := func() {
		if group[2] < phoneMinDigits {
			return
		}
		if n := len(windows); n > 0 && group[0]-windows[n-1][1] <= 2*phoneMargin {
			windows[n-1][1] = group[1]
		} else {
			windows = append(windows, [2]int{group[0], group[1]})
		}
	}
	for b, c := range text {
		switch {
		case unicode.IsDigit(c) && group[0] >= 0 && gap <= phoneMaxGap:
			group[1], group[2], gap = b, group[2]+1, 0
		case unicode.IsDigit(c):
			flush()
			group, gap = [3]int{b, b, 1}, 0
		default:
			gap++
		}
	}
	flush()
	matchWindow := func(w [2]int, region string) []Result {
		lo, hi := max(0, w[0]-phoneMargin), min(len(text), w[1]+phoneMargin)
		for lo > 0 && !utf8.RuneStart(text[lo]) {
			lo--
		}
		for hi < len(text) && !utf8.RuneStart(text[hi]) {
			hi++
		}
		base := utf8.RuneCountInString(text[:lo])
		var found []Result
		for m := range phonenumbers.FindNumbersWithLeniency(text[lo:hi], region, phonenumbers.Leniency(r.phone.leniency), phoneMaxTries) {
			start := base + utf8.RuneCountInString(text[lo:lo+m.Start()])
			found = append(found, Result{Entity: r.entity, Start: start, End: start + utf8.RuneCountInString(m.RawString()), Score: phoneScore})
		}
		return found
	}
	parts := make([][]Result, len(windows)*len(r.phone.regions))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(parts)) {
		wg.Go(func() {
			for i := range jobs {
				parts[i] = matchWindow(windows[i/len(r.phone.regions)], r.phone.regions[i%len(r.phone.regions)])
			}
		})
	}
	for i := range parts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	out := slices.Concat(parts...)
	return recognizers.Merge(out)
}
