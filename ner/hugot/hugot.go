// Package hugot recognizes named entities in process with a token-classification model on ONNX Runtime.
package hugot

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"
	"github.com/knights-analytics/hugot/pipelines"

	"github.com/daescha/presidio-go/analyzer"
)

// DefaultLabels maps the labels of NER models such as distilbert-base-multilingual-cased-ner-hrl to Presidio entities.
var DefaultLabels = map[string]string{
	"PER":  "PERSON",
	"LOC":  "LOCATION",
	"ORG":  "ORGANIZATION",
	"DATE": "DATE_TIME",
}

// DefaultGLiNERLabels maps the zero-shot labels that WithGLiNER asks the model for to Presidio entities.
var DefaultGLiNERLabels = map[string]string{"person": "PERSON", "location": "LOCATION", "organization": "ORGANIZATION"}

// DefaultLanguages lists the languages that distilbert-base-multilingual-cased-ner-hrl covers.
var DefaultLanguages = []string{"ar", "de", "en", "es", "fr", "it", "lv", "nl", "pt", "zh"}

type config struct {
	modelPath, onnxFile, libraryDir, aggregation string
	threads, batch, chunkBytes                   int
	labels                                       map[string]string
	languages                                    []string
	minScore                                     float64
	gliner                                       bool
	session                                      *hugot.Session
}

// Option configures New.
type Option func(*config)

// WithModel sets the model directory and the ONNX file name inside it.
func WithModel(dir, onnxFile string) Option {
	return func(c *config) { c.modelPath, c.onnxFile = dir, onnxFile }
}

// WithLibraryDir sets the directory holding libonnxruntime; it defaults to $ORT_LIBRARY_DIR.
func WithLibraryDir(dir string) Option { return func(c *config) { c.libraryDir = dir } }

// WithThreads sets the intra-op threads of an owned session; 0 lets ONNX Runtime choose.
func WithThreads(n int) Option { return func(c *config) { c.threads = n } }

// WithBatch sets how many chunks run per pipeline call; it defaults to 16.
func WithBatch(n int) Option { return func(c *config) { c.batch = n } }

// WithChunkBytes caps the bytes per chunk so that a chunk stays inside the model's 512-token window.
func WithChunkBytes(n int) Option { return func(c *config) { c.chunkBytes = n } }

// WithLabels maps model labels, without their B-/I- prefix, to Presidio entities; unmapped labels are dropped.
func WithLabels(labels map[string]string) Option { return func(c *config) { c.labels = labels } }

// WithLanguages sets the languages to analyze in place of DefaultLanguages; others return nil.
func WithLanguages(languages ...string) Option { return func(c *config) { c.languages = languages } }

// WithMinScore drops results scoring below min; it defaults to 0.
func WithMinScore(min float64) Option { return func(c *config) { c.minScore = min } }

// WithGLiNER loads a GLiNER model that finds the keys of labels, or of DefaultGLiNERLabels when nil, zero-shot.
func WithGLiNER(labels map[string]string) Option {
	if labels == nil {
		labels = DefaultGLiNERLabels
	}
	return func(c *config) { c.gliner, c.labels = true, labels }
}

// WithAggregation picks SIMPLE, FIRST, AVERAGE or MAX token aggregation; it defaults to SIMPLE.
func WithAggregation(strategy string) Option { return func(c *config) { c.aggregation = strategy } }

// WithSession runs the model in an existing hugot session, which the caller keeps and destroys; threads are then ignored.
func WithSession(session *hugot.Session) Option { return func(c *config) { c.session = session } }

// Recognizer implements analyzer.Recognizer; it is safe for concurrent use.
type Recognizer struct {
	session  *hugot.Session
	owned    bool
	name     string
	pipeline *pipelines.TokenClassificationPipeline
	gliner   *pipelines.GLiNERPipeline
	cfg      config
	entities []string
}

var _ analyzer.Recognizer = (*Recognizer)(nil)

var pipelineID atomic.Uint64

// New loads the model; ONNX Runtime allows one session per process, so share one through WithSession.
func New(opts ...Option) (*Recognizer, error) {
	cfg := config{
		libraryDir: os.Getenv("ORT_LIBRARY_DIR"), aggregation: "SIMPLE",
		batch: 16, chunkBytes: 500, labels: DefaultLabels, languages: DefaultLanguages,
	}
	for _, o := range opts {
		o(&cfg)
	}
	r := &Recognizer{session: cfg.session, cfg: cfg, name: fmt.Sprintf("presidio-hugot-ner-%d", pipelineID.Add(1))}
	agg := map[string]func() hugot.TokenClassificationOption{
		"SIMPLE": pipelines.WithSimpleAggregation, "FIRST": pipelines.WithFirstAggregation,
		"AVERAGE": pipelines.WithAverageAggregation, "MAX": pipelines.WithMaxAggregation,
	}[cfg.aggregation]
	if agg == nil {
		return nil, fmt.Errorf("unknown aggregation %q", cfg.aggregation)
	}
	if r.session == nil {
		sessOpts := []options.WithOption{options.WithIntraOpNumThreads(cfg.threads), options.WithInterOpNumThreads(1)}
		if cfg.libraryDir != "" {
			sessOpts = append(sessOpts, options.WithOnnxLibraryPath(cfg.libraryDir))
		}
		session, err := hugot.NewORTSession(context.Background(), sessOpts...)
		if err != nil {
			return nil, fmt.Errorf("ort session: %w", err)
		}
		r.session, r.owned = session, true
	}
	var err error
	if cfg.gliner {
		opts := []hugot.GLiNEROption{pipelines.WithGLiNERLabels(slices.Sorted(maps.Keys(cfg.labels))...)}
		if cfg.minScore > 0 {
			opts = append(opts, pipelines.WithGLiNERThreshold(float32(cfg.minScore)))
		}
		r.gliner, err = hugot.NewPipeline(r.session, hugot.GLiNERConfig{
			ModelPath: cfg.modelPath, Name: r.name, OnnxFilename: cfg.onnxFile, Options: opts,
		})
	} else {
		r.pipeline, err = hugot.NewPipeline(r.session, hugot.TokenClassificationConfig{
			ModelPath: cfg.modelPath, Name: r.name, OnnxFilename: cfg.onnxFile,
			Options: []hugot.TokenClassificationOption{agg()},
		})
	}
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", cfg.modelPath, errors.Join(err, r.Close()))
	}
	for _, e := range cfg.labels {
		if !slices.Contains(r.entities, e) {
			r.entities = append(r.entities, e)
		}
	}
	slices.Sort(r.entities)
	return r, nil
}

// Close destroys an owned session, or else closes this pipeline in the shared session.
func (r *Recognizer) Close() error {
	if r.owned {
		return r.session.Destroy()
	}
	if r.pipeline == nil && r.gliner == nil {
		return nil
	}
	return r.session.ClosePipeline(r.name)
}

// Entities lists the mapped entities for a configured language, or nil for others.
func (r *Recognizer) Entities(language string) []string {
	if !slices.Contains(r.cfg.languages, language) {
		return nil
	}
	return r.entities
}

// Context returns nil, so the analyzer applies no context boost to these results.
func (r *Recognizer) Context(string) []string { return nil }

// Analyze splits text into chunks, runs them in batches and maps labels to entities with rune offsets.
func (r *Recognizer) Analyze(ctx context.Context, text, language string) ([]analyzer.Result, error) {
	if !slices.Contains(r.cfg.languages, language) || strings.TrimSpace(text) == "" {
		return nil, nil
	}
	var results []analyzer.Result
	toRune := func(b int) int { return b }
	if !isASCII(text) {
		toRune = runeIndex(text)
	}
	if r.gliner != nil {
		out, err := r.gliner.RunWithLabels(ctx, []string{text}, r.gliner.Labels)
		if err != nil {
			return nil, err
		}
		for _, e := range out.Entities[0] {
			if entity, ok := r.cfg.labels[e.Label]; ok {
				results = append(results, analyzer.Result{Entity: entity, Start: toRune(e.Start), End: toRune(e.End), Score: float64(e.Score)})
			}
		}
		return results, nil
	}
	chunks, offsets := split(text, r.cfg.chunkBytes)
	for i := 0; i < len(chunks); i += r.cfg.batch {
		end := min(i+r.cfg.batch, len(chunks))
		out, err := r.pipeline.RunPipeline(ctx, chunks[i:end])
		if err != nil {
			return nil, err
		}
		for j, entities := range out.Entities {
			base := offsets[i+j]
			for _, e := range entities {
				label := strings.TrimPrefix(strings.TrimPrefix(e.Entity, "B-"), "I-")
				entity, ok := r.cfg.labels[label]
				if !ok || float64(e.Score) < r.cfg.minScore {
					continue
				}
				results = append(results, analyzer.Result{
					Entity: entity, Start: toRune(base + int(e.Start)), End: toRune(base + int(e.End)), Score: float64(e.Score),
				})
			}
		}
	}
	return results, nil
}

// split cuts text into chunks of at most limit bytes, preferring a line break, then a sentence end, then a space.
func split(text string, limit int) (chunks []string, offsets []int) {
	for start := 0; start < len(text); {
		end := len(text)
		if end-start > limit {
			end = start + limit
			for !utf8.RuneStart(text[end]) {
				end--
			}
			window := text[start:end]
			if cut := strings.LastIndexByte(window, '\n'); cut > limit/2 {
				end = start + cut + 1
			} else if cut := strings.LastIndex(window, ". "); cut > limit/2 {
				end = start + cut + 2
			} else if cut := strings.LastIndexByte(window, ' '); cut > 0 {
				end = start + cut + 1
			}
		}
		chunks, offsets = append(chunks, text[start:end]), append(offsets, start)
		start = end
	}
	return chunks, offsets
}

func runeIndex(text string) func(int) int {
	var prefix []int
	return func(b int) int {
		if prefix == nil {
			prefix = make([]int, len(text)+1)
			n := 0
			for i := range len(text) {
				prefix[i] = n
				if utf8.RuneStart(text[i]) {
					n++
				}
			}
			prefix[len(text)] = n
		}
		return prefix[b]
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
