package gliner

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/eval"
	hugotner "github.com/daescha/presidio-go/ner/hugot"
)

var deps = filepath.Join(os.Getenv("HOME"), "dev/third_party/hugot-deps")

var session = sync.OnceValues(func() (*hugot.Session, error) {
	lib := cmp.Or(os.Getenv("ORT_LIB"), filepath.Join(deps, "ort/lib"))
	if _, err := os.Stat(lib); err != nil {
		return nil, err
	}
	return hugot.NewORTSession(context.Background(), options.WithOnnxLibraryPath(lib))
})

var shared = sync.OnceValues(func() (*Recognizer, error) {
	model := cmp.Or(os.Getenv("GLINER_MODEL"), filepath.Join(deps, "onnx-community_gliner_multi-v2.1"))
	if _, err := os.Stat(model); err != nil {
		return nil, err
	}
	s, err := session()
	if err != nil {
		return nil, err
	}
	return New(context.Background(), model, WithSession(s))
})

func recognizer(tb testing.TB) *Recognizer {
	tb.Helper()
	r, err := shared()
	if err != nil {
		tb.Skipf("GLiNER model or ORT unavailable: %v", err)
	}
	return r
}

func TestSharedSession(t *testing.T) {
	r := recognizer(t)
	model := filepath.Join(deps, "models/distilbert-base-multilingual-cased-ner-hrl")
	if _, err := os.Stat(model); err != nil {
		t.Skip(err)
	}
	s, _ := session()
	ner, err := hugotner.New(hugotner.WithModel(model, "model_quantized.onnx"), hugotner.WithSession(s))
	if err != nil {
		t.Fatal(err)
	}
	text := "Angela Merkel besuchte die Siemens AG in München."
	for _, rec := range []analyzer.Recognizer{r, ner} {
		got, err := rec.Analyze(t.Context(), text, "de")
		if err != nil || len(got) == 0 {
			t.Errorf("%T: %v %v", rec, got, err)
		}
	}
	if err := ner.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Analyze(t.Context(), text, "de"); err != nil || len(got) == 0 {
		t.Errorf("GLiNER after closing the other pipeline: %v %v", got, err)
	}
}

func TestAnalyze(t *testing.T) {
	r := recognizer(t)
	text := "Größte Neuigkeit: Angela Merkel besuchte die Siemens AG in München."
	got, err := r.Analyze(t.Context(), text, "de")
	if err != nil {
		t.Fatal(err)
	}
	runes := []rune(text)
	want := map[string]string{"Angela Merkel": "PERSON", "Siemens AG": "ORGANIZATION", "München": "LOCATION"}
	for _, res := range got {
		span := string(runes[res.Start:res.End])
		if want[span] != res.Entity {
			t.Errorf("unexpected %s %q %.2f", res.Entity, span, res.Score)
		}
		delete(want, span)
	}
	if len(want) > 0 {
		t.Errorf("missing %v in %+v", want, got)
	}
}

func TestAnalyzeLongText(t *testing.T) {
	r := recognizer(t)
	sentence := "Grüße an Barack Obama aus Honolulu. "
	got, err := r.Analyze(t.Context(), strings.Repeat(sentence, 200), "en")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 400 {
		t.Fatalf("got %d results, want 400", len(got))
	}
	n := len([]rune(sentence))
	for i, res := range got {
		if start := (i/2)*n + []int{9, 26}[i%2]; res.Start != start {
			t.Fatalf("result %d %+v starts at %d, want %d", i, res, res.Start, start)
		}
	}
}

func TestEval(t *testing.T) {
	r := recognizer(t)
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := os.ReadFile("../../testdata/registry/precision.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := analyzer.New(analyzer.WithLanguages("en", "de", "es"), analyzer.WithRegistry(registry), analyzer.WithRecognizers(r))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := eval.Run(t.Context(), a, docs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d docs, %d runes, %v, %.0f µs/1000 runes\n%s", rep.Docs, rep.Runes, rep.Elapsed,
		float64(rep.Elapsed.Microseconds())*1000/float64(rep.Runes), rep)
}

func BenchmarkAnalyze(b *testing.B) {
	r := recognizer(b)
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	if err != nil {
		b.Fatal(err)
	}
	docs = docs[:min(len(docs), 50)]
	runes := 0
	for _, d := range docs {
		runes += len([]rune(d.Text))
	}
	start := time.Now()
	for b.Loop() {
		for _, d := range docs {
			if _, err := r.Analyze(b.Context(), d.Text, d.Language); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportMetric(float64(time.Since(start).Microseconds())*1000/float64(runes*b.N), "µs/1000runes")
	b.ReportMetric(0, "ns/op")
}
