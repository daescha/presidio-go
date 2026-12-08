package hashner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/eval"
)

var candidates = map[string][]string{
	"en": {"hashner-en-pii", "hashner-en-pii-small", "en_core_web_lg", "en_core_web_md", "en_core_web_sm"},
	"de": {"hashner-de-pii", "hashner-de-pii-small", "de_core_news_lg", "de_core_news_md", "de_core_news_sm"},
	"es": {"hashner-es-pii", "xx_ent_wiki_sm", "es_core_news_lg", "es_core_news_md", "es_core_news_sm"},
	"fr": {"hashner-fr-pii", "fr_core_news_lg", "fr_core_news_md", "fr_core_news_sm"},
	"it": {"hashner-it-pii", "it_core_news_lg", "it_core_news_md", "it_core_news_sm"},
	"nl": {"hashner-nl-pii", "nl_core_news_lg", "nl_core_news_md", "nl_core_news_sm"},
	"sv": {"hashner-sv-pii", "sv_core_news_lg", "sv_core_news_md", "sv_core_news_sm"},
	"pt": {"hashner-pt-pii", "pt_core_news_lg", "pt_core_news_md", "pt_core_news_sm"},
	"pl": {"hashner-pl-pii", "pl_core_news_lg", "pl_core_news_md", "pl_core_news_sm"},
	"fi": {"hashner-fi-pii", "fi_core_news_lg", "fi_core_news_md", "fi_core_news_sm"},
	"tr": {"hashner-tr-pii"},
	"ru": {"hashner-ru-pii", "ru_core_news_lg", "ru_core_news_md", "ru_core_news_sm"},
	"zh": {"hashner-zh-pii"},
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
	if errors.Is(err, ErrNoLibrary) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestNoLibraryOrMissingModel(t *testing.T) {
	_, err := New(map[string]string{"en": "/nonexistent/hashner-model"})
	if err == nil {
		t.Fatal("got nil error, want an error")
	}
	if !errors.Is(err, ErrNoLibrary) {
		if !strings.Contains(err.Error(), "/nonexistent/hashner-model") {
			t.Errorf("%v does not contain %v", err.Error(), "/nonexistent/hashner-model")
		}
	}
}

func TestAnalyze(t *testing.T) {
	r := recognizer(t, "en")
	if got, want := r.Entities("en"), []string{"DATE_TIME", "LOCATION", "NRP", "ORGANIZATION", "PERSON"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if r.Entities("fr") != nil {
		t.Errorf("got %v, want nil", r.Entities("fr"))
	}
	if r.Context("en") != nil {
		t.Errorf("got %v, want nil", r.Context("en"))
	}
	text := "Ünal 😀 said Maria Lopez flew from Chicago to Berlin for Siemens AG."
	got, err := r.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	runes := []rune(text)
	found := map[string]string{}
	for _, res := range got {
		if res.End > utf8.RuneCountInString(text) {
			t.Errorf("got %v, want <= %v", res.End, utf8.RuneCountInString(text))
		}
		if got, want := res.Score, 0.85; got != want {
			t.Errorf("got %v, want %v", got, want)
		}
		found[string(runes[res.Start:res.End])] = res.Entity
	}
	if got, want := found["Maria Lopez"], "PERSON"; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, want := found["Chicago"], "LOCATION"; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, want := found["Berlin"], "LOCATION"; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, want := found["Siemens AG"], "ORGANIZATION"; got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	none, err := r.Analyze(context.Background(), text, "fr")
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Errorf("got %v, want empty", none)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Analyze(ctx, text, "en")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want %v", err, context.Canceled)
	}
}

func TestEvalGretel(t *testing.T) {
	runEval(t, "gretel", "en", "de", "es", "fr", "it", "nl", "sv")
}

func TestEvalOpenPII(t *testing.T) {
	runEval(t, "openpii", "en", "de", "es", "fr", "it", "nl", "sv", "pt", "pl", "fi")
}

func runEval(t *testing.T, set string, langs ...string) {
	r := recognizer(t, langs...)
	registry, err := os.ReadFile("../../testdata/registry/precision.yaml")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := eval.Load("../../testdata/eval_" + set + ".jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string][]analyzer.Option{"plain": nil, "ensemble": {analyzer.WithEnsemble()}} {
		t.Run(name, func(t *testing.T) {
			opts := append([]analyzer.Option{analyzer.WithLanguages(langs...), analyzer.WithRegistry(registry),
				analyzer.WithRecognizers(r)}, extra...)
			a, err := analyzer.New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := eval.Run(context.Background(), a, docs)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s %s\n%s", set, name, rep)
		})
	}
}

func BenchmarkAnalyze(b *testing.B) {
	r := recognizer(b, "en")
	docs, err := eval.Load("../../testdata/eval_gretel.jsonl.gz")
	if err != nil {
		b.Fatal(err)
	}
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
