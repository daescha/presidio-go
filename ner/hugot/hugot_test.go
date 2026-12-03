package hugot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/eval"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func newTestRecognizer(t testing.TB, opts ...Option) *Recognizer {
	home, _ := os.UserHomeDir()
	deps := filepath.Join(home, "dev/third_party/hugot-deps")
	model := env("HUGOT_NER_MODEL", filepath.Join(deps, "models/distilbert-base-multilingual-cased-ner-hrl"))
	onnx := env("HUGOT_NER_ONNX", "model_quantized.onnx")
	lib := env("ORT_LIBRARY_DIR", filepath.Join(deps, "ort/lib"))
	for _, p := range []string{filepath.Join(model, onnx), filepath.Join(lib, "libonnxruntime.so")} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("missing %s", p)
		}
	}
	r, err := New(append([]Option{WithModel(model, onnx), WithLibraryDir(lib)}, opts...)...)
	if err != nil && strings.Contains(err.Error(), "enable ORT") {
		t.Skip("build with CGO_ENABLED=1 -tags ORT")
	}
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	return r
}

func TestAnalyze(t *testing.T) {
	r := newTestRecognizer(t)
	text := "Grüße! Angela Merkel besuchte Siemens in München."
	want := map[string]string{"Angela Merkel": "PERSON", "Siemens": "ORGANIZATION", "München": "LOCATION"}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			got, err := r.Analyze(context.Background(), text, "de")
			assert.NoError(t, err)
			found := map[string]string{}
			for _, res := range got {
				found[string([]rune(text)[res.Start:res.End])] = res.Entity
			}
			assert.Equal(t, want, found)
		})
	}
	wg.Wait()
	got, err := r.Analyze(context.Background(), text, "xx")
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestSplit(t *testing.T) {
	text := "Erste Zeile.\nZweite Zeile mit Ümlaut. Dritter Satz ohne Ende"
	chunks, offsets := split(text, 20)
	for i, c := range chunks {
		assert.LessOrEqual(t, len(c), 20)
		assert.Equal(t, c, text[offsets[i]:offsets[i]+len(c)])
	}
	assert.Equal(t, text, chunks[0]+chunks[1]+chunks[2]+chunks[3])
}

func TestEval(t *testing.T) {
	r := newTestRecognizer(t)
	registry, err := os.ReadFile("../../testdata/registry/precision.yaml")
	require.NoError(t, err)
	a, err := analyzer.New(analyzer.WithLanguages("en", "de", "es"), analyzer.WithRegistry(registry), analyzer.WithRecognizers(r))
	require.NoError(t, err)
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	require.NoError(t, err)
	rep, err := eval.Run(context.Background(), a, docs)
	require.NoError(t, err)
	t.Logf("\n%s", rep)
	t.Logf("%.0f µs per 1000 runes", float64(rep.Elapsed/time.Microsecond)*1000/float64(rep.Runes))
}

func BenchmarkAnalyze(b *testing.B) {
	r := newTestRecognizer(b)
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	require.NoError(b, err)
	runes := 0
	for i := 0; b.Loop(); i++ {
		d := docs[i%len(docs)]
		_, err := r.Analyze(context.Background(), d.Text, d.Language)
		require.NoError(b, err)
		runes += len([]rune(d.Text))
	}
	b.ReportMetric(float64(b.Elapsed().Microseconds())*1000/float64(runes), "µs/1000runes")
}
