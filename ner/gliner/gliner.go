// Package gliner is a zero-shot NER recognizer for the presidio-go analyzer, running a GLiNER ONNX model through hugot.
package gliner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"unicode/utf8"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"
	"github.com/knights-analytics/hugot/pipelines"

	"github.com/daescha/presidio-go/analyzer"
)

var DefaultLabels = map[string]string{"person": "PERSON", "location": "LOCATION", "organization": "ORGANIZATION"}

type config struct {
	labels      map[string]string
	threshold   float32
	batchSize   int
	languages   []string
	context     []string
	session     *hugot.Session
	sessionOpts []options.WithOption
}

type Option func(*config)

// WithLabels maps natural-language GLiNER labels, such as "email" or "address", to Presidio entity types.
func WithLabels(labels map[string]string) Option { return func(c *config) { c.labels = labels } }

func WithThreshold(threshold float32) Option { return func(c *config) { c.threshold = threshold } }

func WithBatchSize(size int) Option { return func(c *config) { c.batchSize = size } }

func WithLanguages(languages ...string) Option { return func(c *config) { c.languages = languages } }

func WithContext(words ...string) Option { return func(c *config) { c.context = words } }

// WithSession runs the model in an existing hugot session, which the caller keeps and destroys.
func WithSession(session *hugot.Session) Option { return func(c *config) { c.session = session } }

func WithSessionOptions(opts ...options.WithOption) Option {
	return func(c *config) { c.sessionOpts = append(c.sessionOpts, opts...) }
}

type Recognizer struct {
	session   *hugot.Session
	owned     bool
	name      string
	pipeline  *pipelines.GLiNERPipeline
	labels    []string
	entityOf  []string
	entities  []string
	languages []string
	context   []string
}

var _ analyzer.Recognizer = (*Recognizer)(nil)

var pipelineID atomic.Uint64

// New loads the GLiNER model directory at modelPath, holding model.onnx, tokenizer.json and gliner_config.json.
func New(ctx context.Context, modelPath string, opts ...Option) (*Recognizer, error) {
	c := config{labels: DefaultLabels, threshold: 0.5, batchSize: 8}
	for _, opt := range opts {
		opt(&c)
	}
	if len(c.labels) == 0 {
		return nil, errors.New("gliner: no labels")
	}
	r := &Recognizer{session: c.session, languages: c.languages, context: c.context}
	r.labels = slices.Sorted(maps.Keys(c.labels))
	for _, l := range r.labels {
		r.entityOf = append(r.entityOf, c.labels[l])
	}
	r.entities = slices.Compact(slices.Sorted(slices.Values(r.entityOf)))
	if r.session == nil {
		s, err := hugot.NewORTSession(ctx, c.sessionOpts...)
		if err != nil {
			return nil, fmt.Errorf("gliner: ORT session: %w", err)
		}
		r.session, r.owned = s, true
	}
	r.name = fmt.Sprintf("presidio-gliner-%d", pipelineID.Add(1))
	p, err := hugot.NewPipeline(r.session, hugot.GLiNERConfig{
		ModelPath: modelPath,
		Name:      r.name,
		Options:   []hugot.GLiNEROption{pipelines.WithGLiNERThreshold(c.threshold), pipelines.WithGLiNERBatchSize(c.batchSize)},
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("gliner: pipeline: %w", err), r.Close())
	}
	r.pipeline = p
	return r, nil
}

func (r *Recognizer) Close() error {
	if r.owned {
		return r.session.Destroy()
	}
	if r.pipeline == nil {
		return nil
	}
	return r.session.ClosePipeline(r.name)
}

func (r *Recognizer) Entities(language string) []string {
	if r.languages != nil && !slices.Contains(r.languages, language) {
		return nil
	}
	return r.entities
}

func (r *Recognizer) Context(string) []string { return r.context }

// Analyze returns entity spans with rune offsets; the pipeline splits long texts into overlapping word-aligned chunks.
func (r *Recognizer) Analyze(ctx context.Context, text, language string) ([]analyzer.Result, error) {
	if r.Entities(language) == nil {
		return nil, nil
	}
	out, err := r.pipeline.RunWithLabels(ctx, []string{text}, r.labels)
	if err != nil {
		return nil, fmt.Errorf("gliner: %w", err)
	}
	found := out.Entities[0]
	slices.SortFunc(found, func(a, b pipelines.GLiNEREntity) int { return a.Start - b.Start })
	results := make([]analyzer.Result, 0, len(found))
	bytePos, runePos := 0, 0
	toRune := func(b int) int {
		if b < bytePos {
			bytePos, runePos = 0, 0
		}
		runePos += utf8.RuneCountInString(text[bytePos:b])
		bytePos = b
		return runePos
	}
	for _, e := range found {
		start := toRune(e.Start)
		results = append(results, analyzer.Result{
			Entity: r.entityOf[slices.Index(r.labels, e.Label)], Start: start, End: toRune(e.End), Score: float64(e.Score),
		})
	}
	return results, nil
}
