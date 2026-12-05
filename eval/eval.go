// Package eval scores an analyzer against labelled PII documents, per entity type.
package eval

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/daescha/presidio-go/analyzer"
)

// Doc is one labelled text; Spans hold the expected entities, with Start and End counted in runes.
type Doc struct {
	Language string            `json:"language"`
	Text     string            `json:"text"`
	Spans    []analyzer.Result `json:"spans"`
}

// Counts tallies one entity type over a dataset.
type Counts struct {
	Gold      int // Gold counts the expected spans.
	Found     int // Found counts the expected spans that a result overlaps.
	Predicted int // Predicted counts the results.
	Correct   int // Correct counts the results that overlap an expected span.
}

// Recall is the share of expected spans that a result of the same entity overlaps.
func (c Counts) Recall() float64 { return ratio(c.Found, c.Gold) }

// Precision is the share of results that overlap an expected span of the same entity.
func (c Counts) Precision() float64 { return ratio(c.Correct, c.Predicted) }

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// Report holds the counts per entity type and the time spent in Analyze.
type Report struct {
	Entities map[string]*Counts
	Docs     int
	Runes    int
	Elapsed  time.Duration // Elapsed sums the Analyze calls only.
}

// Load reads JSON-lines documents from path, gunzipping it when the name ends in .gz.
func Load(path string) ([]Doc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		r = gz
	}
	var docs []Doc
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var d Doc
		if err := json.Unmarshal(sc.Bytes(), &d); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		docs = append(docs, d)
	}
	return docs, sc.Err()
}

// Run analyzes docs and counts only entity types that both the dataset labels and a serves in the doc's language.
func Run(ctx context.Context, a *analyzer.Analyzer, docs []Doc) (Report, error) {
	labelled := map[string]bool{}
	for _, d := range docs {
		for _, s := range d.Spans {
			labelled[s.Entity] = true
		}
	}
	rep := Report{Entities: map[string]*Counts{}}
	for _, d := range docs {
		served := a.Entities(d.Language)
		scored := func(e string) bool { return labelled[e] && slices.Contains(served, e) }
		start := time.Now()
		results, err := a.Analyze(ctx, d.Text, d.Language)
		rep.Elapsed += time.Since(start)
		if err != nil {
			return rep, err
		}
		rep.Docs++
		rep.Runes += len([]rune(d.Text))
		count := func(e string) *Counts {
			if rep.Entities[e] == nil {
				rep.Entities[e] = &Counts{}
			}
			return rep.Entities[e]
		}
		overlaps := func(x, y analyzer.Result) bool { return x.Entity == y.Entity && x.Start < y.End && y.Start < x.End }
		for _, g := range d.Spans {
			if !scored(g.Entity) {
				continue
			}
			c := count(g.Entity)
			c.Gold++
			if slices.ContainsFunc(results, func(r analyzer.Result) bool { return overlaps(r, g) }) {
				c.Found++
			}
		}
		for _, r := range results {
			if !scored(r.Entity) {
				continue
			}
			c := count(r.Entity)
			c.Predicted++
			if slices.ContainsFunc(d.Spans, func(g analyzer.Result) bool { return overlaps(r, g) }) {
				c.Correct++
			}
		}
	}
	return rep, nil
}

// String formats recall and precision per entity and the analyze time per 1000 runes.
func (r Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-20s %6s %7s %9s\n", "entity", "gold", "recall", "precision")
	for _, e := range slices.Sorted(maps.Keys(r.Entities)) {
		c := r.Entities[e]
		fmt.Fprintf(&b, "%-20s %6d %7.3f %9.3f\n", e, c.Gold, c.Recall(), c.Precision())
	}
	fmt.Fprintf(&b, "%d docs, %.1f µs per 1000 runes\n", r.Docs, float64(r.Elapsed.Microseconds())*1000/float64(max(r.Runes, 1)))
	return b.String()
}
