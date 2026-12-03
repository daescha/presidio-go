// Package hugot recognizes named entities in process with a token-classification model on ONNX Runtime.
package hugot

import (
	"context"
	"errors"
	"fmt"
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

var DefaultLabels = map[string]string{
	"PER":  "PERSON",
	"LOC":  "LOCATION",
	"ORG":  "ORGANIZATION",
	"DATE": "DATE_TIME",
}

var DefaultLanguages = []string{"ar", "de", "en", "es", "fr", "it", "lv", "nl", "pt", "zh"}

type config struct {
	modelPath, onnxFile, libraryDir, aggregation string
	threads, batch, chunkBytes                   int
	labels                                       map[string]string
	languages                                    []string
	minScore                                     float64
	session                                      *hugot.Session
}

type Option func(*config)

func WithModel(dir, onnxFile string) Option {
	return func(c *config) { c.modelPath, c.onnxFile = dir, onnxFile }
}

// WithLibraryDir sets the directory holding libonnxruntime; it defaults to $ORT_LIBRARY_DIR.
func WithLibraryDir(dir string) Option { return func(c *config) { c.libraryDir = dir } }

func WithThreads(n int) Option { return func(c *config) { c.threads = n } }

func WithBatch(n int) Option { return func(c *config) { c.batch = n } }

// WithChunkBytes caps the bytes per chunk so that a chunk stays inside the model's 512-token window.
func WithChunkBytes(n int) Option { return func(c *config) { c.chunkBytes = n } }

// WithLabels maps model labels, without their B-/I- prefix, to Presidio entities; unmapped labels are dropped.
func WithLabels(labels map[string]string) Option { return func(c *config) { c.labels = labels } }

func WithLanguages(languages ...string) Option { return func(c *config) { c.languages = languages } }

func WithMinScore(min float64) Option { return func(c *config) { c.minScore = min } }

func WithAggregation(strategy string) Option { return func(c *config) { c.aggregation = strategy } }

// WithSession runs the model in an existing hugot session, which the caller keeps and destroys; threads are then ignored.
func WithSession(session *hugot.Session) Option { return func(c *config) { c.session = session } }

// Recognizer implements analyzer.Recognizer; it is safe for concurrent use.
type Recognizer struct {
	session  *hugot.Session
	owned    bool
	name     string
	pipeline *pipelines.TokenClassificationPipeline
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
	pipeline, err := hugot.NewPipeline(r.session, hugot.TokenClassificationConfig{
		ModelPath: cfg.modelPath, Name: r.name, OnnxFilename: cfg.onnxFile,
		Options: []hugot.TokenClassificationOption{agg()},
	})
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", cfg.modelPath, errors.Join(err, r.Close()))
	}
	r.pipeline = pipeline
	for _, e := range cfg.labels {
		if !slices.Contains(r.entities, e) {
			r.entities = append(r.entities, e)
		}
	}
	slices.Sort(r.entities)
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
	if !slices.Contains(r.cfg.languages, language) {
		return nil
	}
	return r.entities
}

func (r *Recognizer) Context(string) []string { return nil }

func (r *Recognizer) Analyze(ctx context.Context, text, language string) ([]analyzer.Result, error) {
	if !slices.Contains(r.cfg.languages, language) || strings.TrimSpace(text) == "" {
		return nil, nil
	}
	chunks, offsets := split(text, r.cfg.chunkBytes)
	var results []analyzer.Result
	toRune := func(b int) int { return b }
	if !isASCII(text) {
		toRune = runeIndex(text)
	}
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
