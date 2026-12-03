// Package hashner runs spaCy CNN NER models through the hashner C library as a presidio-go analyzer.Recognizer.
package hashner

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/daescha/presidio-go/analyzer"
)

// DefaultMapping maps spaCy labels to Presidio entities as Presidio's SpacyRecognizer does; other labels are ignored.
var DefaultMapping = map[string]string{
	"PER": "PERSON", "PERSON": "PERSON",
	"LOC": "LOCATION", "GPE": "LOCATION", "FAC": "LOCATION", "LOCATION": "LOCATION",
	"ORG": "ORGANIZATION", "ORGANIZATION": "ORGANIZATION",
	"NORP": "NRP", "DATE": "DATE_TIME", "TIME": "DATE_TIME",
}

var ErrNoLibrary = errors.New("hashner: built without the hashner tag")

type Option func(*Recognizer)

func WithMapping(mapping map[string]string) Option {
	return func(r *Recognizer) { r.mapping = mapping }
}

func WithScore(score float64) Option { return func(r *Recognizer) { r.score = score } }

// Recognizer holds one model per language and serves concurrent Analyze calls until Close.
type Recognizer struct {
	models  map[string]*model
	mapping map[string]string
	score   float64
}

type model struct {
	handle   handle
	byLabel  []string
	entities []string
}

var _ analyzer.Recognizer = (*Recognizer)(nil)

// New loads an export.py directory per language; the score defaults to 0.85 like Presidio's SpacyRecognizer.
func New(dirs map[string]string, opts ...Option) (*Recognizer, error) {
	r := &Recognizer{models: map[string]*model{}, mapping: DefaultMapping, score: 0.85}
	for _, o := range opts {
		o(r)
	}
	for _, lang := range slices.Sorted(maps.Keys(dirs)) {
		h, labels, err := load(dirs[lang])
		if err != nil {
			r.Close()
			return nil, err
		}
		m := &model{handle: h, byLabel: make([]string, len(labels))}
		for i, l := range labels {
			m.byLabel[i] = r.mapping[l]
			if m.byLabel[i] != "" {
				m.entities = append(m.entities, m.byLabel[i])
			}
		}
		slices.Sort(m.entities)
		m.entities = slices.Compact(m.entities)
		r.models[lang] = m
	}
	return r, nil
}

func (r *Recognizer) Close() {
	for lang, m := range r.models {
		m.handle.free()
		delete(r.models, lang)
	}
}

func (r *Recognizer) Entities(language string) []string {
	if m := r.models[language]; m != nil {
		return slices.Clone(m.entities)
	}
	return nil
}

func (r *Recognizer) Context(string) []string { return nil }

func (r *Recognizer) Analyze(ctx context.Context, text, language string) ([]analyzer.Result, error) {
	m := r.models[language]
	if m == nil || text == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.handle.entities(text, m.byLabel, r.score)
}
