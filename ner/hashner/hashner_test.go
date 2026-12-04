package hashner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/eval"
)

var candidates = map[string][]string{
	"en": {"en_core_web_lg", "en_core_web_md", "en_core_web_sm"},
	"de": {"de_core_news_lg", "de_core_news_md", "de_core_news_sm"},
	"es": {"es_core_news_lg", "es_core_news_md", "es_core_news_sm"},
}

// recognizer loads the exports under $HASHNER_MODELS and skips when the library or an export is missing.
func recognizer(t testing.TB, langs ...string) *Recognizer {
	root := os.Getenv("HASHNER_MODELS")
	if root == "" {
		t.Skip("HASHNER_MODELS is unset")
	}
	dirs := map[string]string{}
	for _, lang := range langs {
		for _, c := range candidates[lang] {
			if _, err := os.Stat(filepath.Join(root, c, "index.json")); err == nil {
				dirs[lang] = filepath.Join(root, c)
				break
			}
		}
		if dirs[lang] == "" {
			t.Skipf("no %s export under %s", lang, root)
		}
	}
	r, err := New(dirs)
	if err == ErrNoLibrary {
		t.Skip(err)
	}
	require.NoError(t, err)
	t.Cleanup(r.Close)
	return r
}

func TestNoLibraryOrMissingModel(t *testing.T) {
	_, err := New(map[string]string{"en": "/nonexistent/hashner-model"})
	require.Error(t, err)
	if err != ErrNoLibrary {
		assert.Contains(t, err.Error(), "/nonexistent/hashner-model")
	}
}

func TestAnalyze(t *testing.T) {
	r := recognizer(t, "en")
	assert.Equal(t, []string{"DATE_TIME", "LOCATION", "NRP", "ORGANIZATION", "PERSON"}, r.Entities("en"))
	assert.Nil(t, r.Entities("fr"))
	assert.Nil(t, r.Context("en"))
	text := "Ünal 😀 said Maria Lopez flew from Chicago to Berlin for Siemens."
	got, err := r.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	runes := []rune(text)
	found := map[string]string{}
	for _, res := range got {
		assert.LessOrEqual(t, res.End, utf8.RuneCountInString(text))
		assert.Equal(t, 0.85, res.Score)
		found[string(runes[res.Start:res.End])] = res.Entity
	}
	assert.Equal(t, "PERSON", found["Maria Lopez"])
	assert.Equal(t, "LOCATION", found["Chicago"])
	assert.Equal(t, "LOCATION", found["Berlin"])
	assert.Equal(t, "ORGANIZATION", found["Siemens"])
	none, err := r.Analyze(context.Background(), text, "fr")
	require.NoError(t, err)
	assert.Empty(t, none)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Analyze(ctx, text, "en")
	assert.ErrorIs(t, err, context.Canceled)
}

func TestEvalGretel(t *testing.T) {
	r := recognizer(t, "en", "de", "es")
	registry, err := os.ReadFile("../../testdata/registry/precision.yaml")
	require.NoError(t, err)
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	require.NoError(t, err)
	for name, extra := range map[string][]analyzer.Option{"plain": nil, "ensemble": {analyzer.WithEnsemble()}} {
		t.Run(name, func(t *testing.T) {
			opts := append([]analyzer.Option{analyzer.WithLanguages("en", "de", "es"), analyzer.WithRegistry(registry),
				analyzer.WithRecognizers(r)}, extra...)
			a, err := analyzer.New(opts...)
			require.NoError(t, err)
			rep, err := eval.Run(context.Background(), a, docs)
			require.NoError(t, err)
			t.Logf("gretel %s\n%s", name, rep)
		})
	}
}

func BenchmarkAnalyze(b *testing.B) {
	r := recognizer(b, "en")
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	require.NoError(b, err)
	var texts []string
	runes := 0
	for _, d := range docs {
		if d.Language == "en" {
			texts = append(texts, d.Text)
			runes += utf8.RuneCountInString(d.Text)
		}
	}
	ctx := context.Background()
	b.ResetTimer()
	for b.Loop() {
		for _, text := range texts {
			if _, err := r.Analyze(ctx, text, "en"); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/float64(runes)*1000, "µs/1000runes")
}
