// Package recognizers embeds Presidio's recognizer data and holds the Result type and Merge that other packages share.
package recognizers

import (
	"cmp"
	_ "embed"
	"slices"
)

// JSON holds Presidio's predefined recognizers with patterns and context words, plus stop words and lookup tables.
//
//go:embed recognizers.json
var JSON []byte

// ESLemmas is the gzipped spaCy Spanish lemma lookup table.
//
//go:embed es_lemma_lookup.json.gz
var ESLemmas []byte

// ENLemmas is the gzipped spaCy English lemma lookup table.
//
//go:embed en_lemma_lookup.json.gz
var ENLemmas []byte

// ITLemmas is the gzipped spaCy Italian lemma lookup table.
//
//go:embed it_lemma_lookup.json.gz
var ITLemmas []byte

// Result is one detected entity; Start and End count runes, as Presidio counts code points.
type Result struct {
	Entity string  `json:"entity_type"`
	Start  int     `json:"start"`
	End    int     `json:"end"`
	Score  float64 `json:"score"`
	// Explanation is set only when the caller asks for it; the JSON names follow Presidio's decision process.
	Explanation *Explanation `json:"analysis_explanation,omitempty"`
}

// Explanation records how a Result got its score.
type Explanation struct {
	Recognizer              string  `json:"recognizer"`
	PatternName             string  `json:"pattern_name,omitempty"`
	Pattern                 string  `json:"pattern,omitempty"`
	OriginalScore           float64 `json:"original_score"`
	Score                   float64 `json:"score"`
	ScoreContextImprovement float64 `json:"score_context_improvement"`
	ContextWord             string  `json:"supportive_context_word,omitempty"`
	Validation              *bool   `json:"validation_result,omitempty"`
}

// Merge follows Presidio's remove_duplicates: it drops zero scores and spans inside a same-entity span.
func Merge(results ...[]Result) []Result {
	all := slices.Concat(results...)
	slices.SortStableFunc(all, func(a, b Result) int {
		switch {
		case a.Score != b.Score:
			return cmp.Compare(b.Score, a.Score)
		case a.Start != b.Start:
			return a.Start - b.Start
		}
		return (b.End - b.Start) - (a.End - a.Start)
	})
	var kept []Result
	for _, r := range all {
		if r.Score == 0 || slices.ContainsFunc(kept, func(k Result) bool {
			return r.Entity == k.Entity && r.Start >= k.Start && r.End <= k.End
		}) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}
