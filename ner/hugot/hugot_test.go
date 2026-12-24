package hugot

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
	if slices.ContainsFunc(opts, func(o Option) bool { c := config{}; o(&c); return c.gliner }) {
		model = env("HUGOT_GLINER_MODEL", filepath.Join(deps, "models/daescha_gliner_multi-v2.1-onnx"))
		onnx = env("HUGOT_GLINER_ONNX", "onnx/model.onnx")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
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
			if err != nil {
				t.Error(err)
			}
			found := map[string]string{}
			for _, res := range got {
				found[string([]rune(text)[res.Start:res.End])] = res.Entity
			}
			if !reflect.DeepEqual(found, want) {
				t.Errorf("got %v, want %v", found, want)
			}
		})
	}
	wg.Wait()
	got, err := r.Analyze(context.Background(), text, "xx")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("got %v, want empty", got)
	}
}

func TestGLiNER(t *testing.T) {
	r := newTestRecognizer(t, WithGLiNER(nil))
	text := "Grüße! Angela Merkel besuchte Siemens in München."
	got, err := r.Analyze(context.Background(), text, "de")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, res := range got {
		found[string([]rune(text)[res.Start:res.End])] = res.Entity
	}
	want := map[string]string{"Angela Merkel": "PERSON", "Siemens": "ORGANIZATION", "München": "LOCATION"}
	if !reflect.DeepEqual(found, want) {
		t.Errorf("got %v, want %v", found, want)
	}
	if got, want := r.Entities("de"), []string{"LOCATION", "ORGANIZATION", "PERSON"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSplit(t *testing.T) {
	text := "Erste Zeile.\nZweite Zeile mit Ümlaut. Dritter Satz ohne Ende"
	chunks, offsets := split(text, 20)
	for i, c := range chunks {
		if len(c) > 20 {
			t.Errorf("got %v, want <= %v", len(c), 20)
		}
		if got, want := text[offsets[i]:offsets[i]+len(c)], c; got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	if got, want := chunks[0]+chunks[1]+chunks[2]+chunks[3], text; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEval(t *testing.T) {
	r := newTestRecognizer(t)
	registry, err := os.ReadFile("../../testdata/registry/precision.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := analyzer.New(analyzer.WithLanguages("en", "de", "es"), analyzer.WithRegistry(registry), analyzer.WithRecognizers(r))
	if err != nil {
		t.Fatal(err)
	}
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := eval.Run(context.Background(), a, docs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("\n%s", rep)
	t.Logf("%.0f µs per 1000 runes", float64(rep.Elapsed/time.Microsecond)*1000/float64(rep.Runes))
}

func BenchmarkAnalyze(b *testing.B) {
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	if err != nil {
		b.Fatal(err)
	}
	for name, opts := range map[string][]Option{"ner": nil, "gliner": {WithGLiNER(nil)}} {
		b.Run(name, func(b *testing.B) {
			r := newTestRecognizer(b, opts...)
			runes := 0
			for i := 0; b.Loop(); i++ {
				d := docs[i%len(docs)]
				if _, err := r.Analyze(context.Background(), d.Text, d.Language); err != nil {
					b.Fatal(err)
				}
				runes += len([]rune(d.Text))
			}
			b.ReportMetric(float64(b.Elapsed().Microseconds())*1000/float64(runes), "µs/1000runes")
		})
	}
}
