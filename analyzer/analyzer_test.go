package analyzer

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/daescha/presidio-go/recognizers"
)

func profileAnalyzer(tb testing.TB, profile string) *Analyzer {
	tb.Helper()
	registry, err := os.ReadFile("../testdata/registry/" + profile + ".yaml")
	if err != nil {
		tb.Fatal(err)
	}
	a, err := New(WithLanguages("en", "de", "es"), WithRegistry(registry))
	if err != nil {
		tb.Fatal(err)
	}
	return a
}

type goldenCase struct {
	Language string   `json:"language"`
	Text     string   `json:"text"`
	Entities []string `json:"entities"`
	Results  [][]any  `json:"results"`
}

func loadAnalyzerGolden(tb testing.TB, profile string) []goldenCase {
	tb.Helper()
	raw, err := os.ReadFile("../testdata/analyzer_golden_" + profile + ".json")
	if err != nil {
		tb.Fatal(err)
	}
	var golden struct{ Cases []goldenCase }
	if err := json.Unmarshal(raw, &golden); err != nil {
		tb.Fatal(err)
	}
	return golden.Cases
}

// replayNER returns the recorded model output per language and text as Results, labels mapped through mapping.
func replayNER(tb testing.TB, file string, mapping map[string]string, ignore []string, score float64) map[[2]string][]Result {
	tb.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		tb.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Language, Text string
			Entities       [][]any
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		tb.Fatal(err)
	}
	out := map[[2]string][]Result{}
	for _, c := range fixture.Cases {
		results := []Result{}
		for _, e := range c.Entities {
			label := e[2].(string)
			if slices.Contains(ignore, label) {
				continue
			}
			r := Result{Entity: cmp.Or(mapping[label], label), Start: int(e[0].(float64)), End: int(e[1].(float64)), Score: score}
			if len(e) > 3 {
				r.Score = float64(float32(e[3].(float64)))
			}
			if !slices.Contains(ignore, r.Entity) {
				results = append(results, r)
			}
		}
		out[[2]string{c.Language, c.Text}] = results
	}
	return out
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

// TestAnalyzerMatchesPythonGolden merges replayed spaCy and GLiNER output as Presidio's own NER recognizers would.
func TestAnalyzerMatchesPythonGolden(t *testing.T) {
	for _, run := range []struct {
		name, profile string
		spacy, gliner bool
	}{{"throughput", "throughput", false, false}, {"throughput-spacy", "throughput", true, false}, {"precision", "precision", false, true}, {"accuracy", "accuracy", true, true}} {
		t.Run(run.name, func(t *testing.T) {
			raw, err := os.ReadFile("../testdata/nlp/" + run.profile + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			var nlp struct {
				LabelsToIgnore []string          `yaml:"labels_to_ignore"`
				Mapping        map[string]string `yaml:"model_to_presidio_entity_mapping"`
			}
			if err := yaml.Unmarshal(raw, &nlp); err != nil {
				t.Fatal(err)
			}
			registry, err := os.ReadFile("../testdata/registry/" + run.profile + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			var reg struct{ Recognizers []recognizerConf }
			if err := yaml.Unmarshal(registry, &reg); err != nil {
				t.Fatal(err)
			}
			a := profileAnalyzer(t, run.profile)

			var known []struct {
				Language, Text, Entity string
				Start, End             int
				Python, Go             *float64
			}
			raw, err = os.ReadFile("../testdata/analyzer_known_diffs_" + run.profile + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &known); err != nil {
				t.Fatal(err)
			}
			used := make([]bool, len(known))

			var spacy, gliner map[[2]string][]Result
			var external, spacyEntities []string
			if run.spacy {
				spacy = replayNER(t, "../testdata/ner_spacy_"+run.profile+".json", nlp.Mapping, nlp.LabelsToIgnore, 0.85)
				spacyEntities = slices.DeleteFunc(slices.Clone(predefined.Others["SpacyRecognizer"]), func(e string) bool {
					return !slices.Contains(slices.Collect(maps.Values(nlp.Mapping)), e) || slices.Contains(nlp.LabelsToIgnore, e)
				})
				external = spacyEntities
			}
			if run.gliner {
				gliner = replayNER(t, "../testdata/ner_gliner_"+run.profile+".json", nil, nil, 0)
				i := slices.IndexFunc(reg.Recognizers, func(r recognizerConf) bool { return r.Name == "CustomGLiNERRecognizer" })
				mapping := reg.Recognizers[i].EntityMapping
				if len(mapping) == 0 {
					mapping = nlp.Mapping
				}
				external = append(slices.Clone(external), slices.Collect(maps.Values(mapping))...)
			}
			covered := map[string][]string{}
			for _, lang := range []string{"en", "de", "es"} {
				covered[lang] = a.Entities(lang)
				if external != nil {
					for _, r := range a.byLanguage[lang] {
						covered[lang] = append(covered[lang], r.entity)
					}
					covered[lang] = slices.Compact(slices.Sorted(slices.Values(append(covered[lang], external...))))
				}
				if got, want := slices.Contains(covered[lang], "PERSON"), external != nil; got != want {
					t.Fatalf("%v: got %v, want %v", lang, got, want)
				}
				if !slices.Contains(covered[lang], "PHONE_NUMBER") {
					t.Fatalf("%v: %v does not contain %v", lang, covered[lang], "PHONE_NUMBER")
				}
			}
			all := slices.Concat(covered["en"], covered["de"], covered["es"])
			a, err = New(WithLanguages("en", "de", "es"), WithEntities(all...), WithRegistry(registry))
			if err != nil {
				t.Fatal(err)
			}
			a.minScores = nil // Presidio's registry has no top-level score_thresholds

			key := func(r Result) Result { r.Score = 0; return r }
			compared := 0
			for _, c := range loadAnalyzerGolden(t, run.profile) {
				want := map[Result]float64{}
				for _, r := range c.Results {
					if entity := r[0].(string); slices.Contains(covered[c.Language], entity) {
						want[Result{Entity: entity, Start: int(r[1].(float64)), End: int(r[2].(float64))}] = r[3].(float64)
					}
				}
				for i, k := range known {
					if k.Language != c.Language || k.Text != c.Text {
						continue
					}
					if used[i] = true; !slices.Contains(covered[c.Language], k.Entity) {
						continue
					}
					key := Result{Entity: k.Entity, Start: k.Start, End: k.End}
					w, ok := want[key]
					if got, want := ok, k.Python != nil; got != want {
						t.Fatalf("%s %q %v: got %v, want %v", c.Language, c.Text, key, got, want)
					}
					if ok && !near(w, *k.Python) {
						t.Fatalf("%s %q %v python %v", c.Language, c.Text, key, w)
					}
					if delete(want, key); k.Go != nil {
						want[key] = *k.Go
					}
				}
				requested := covered[c.Language]
				if run.gliner {
					requested = c.Entities
				}
				scores := func(lemmaOnly bool) map[Result]float64 {
					lemmaOnlyContext = lemmaOnly
					defer func() { lemmaOnlyContext = false }()
					got, err := a.Analyze(context.Background(), c.Text, c.Language)
					if err != nil {
						t.Fatal(err)
					}
					got = slices.DeleteFunc(got, func(r Result) bool { return !slices.Contains(requested, r.Entity) })
					ner := slices.DeleteFunc(slices.Clone(spacy[[2]string{c.Language, c.Text}]), func(r Result) bool {
						return !slices.Contains(requested, r.Entity) || !slices.Contains(spacyEntities, r.Entity)
					})
					m := map[Result]float64{}
					for _, r := range recognizers.Merge(got, ner, gliner[[2]string{c.Language, c.Text}]) {
						m[key(r)] = r.Score
					}
					return m
				}
				compared += len(want)
				// Go may boost on the surface form where Python's lemma misses; with lemmas alone it must equal Python
				if gotScores := scores(false); !maps.EqualFunc(want, gotScores, near) {
					lemma := scores(true)
					if !maps.EqualFunc(want, lemma, near) {
						t.Errorf("%s %q\n want %v\n  got %v", c.Language, c.Text, want, lemma)
					}
					for k, v := range lemma {
						if !(gotScores[k] >= v-1e-9) {
							t.Errorf("%s %q: surface context lowers %v from %v to %v", c.Language, c.Text, k, v, gotScores[k])
						}
					}
				}
			}
			for i, k := range known {
				if !used[i] {
					t.Fatalf("stale known difference: %s %q %s %d-%d", k.Language, k.Text, k.Entity, k.Start, k.End)
				}
			}
			t.Logf("%d python results, %d known differences", compared, len(known))
		})
	}
}

func TestDefaultRegistryMatchesPythonGoldenForEveryLanguage(t *testing.T) {
	for _, c := range loadAnalyzerGolden(t, "languages") {
		a, err := New(WithLanguages(c.Language), WithEntities(c.Entities...))
		if err != nil {
			t.Fatal(err)
		}
		want := map[Result]float64{}
		for _, r := range c.Results {
			want[Result{Entity: r[0].(string), Start: int(r[1].(float64)), End: int(r[2].(float64))}] = r[3].(float64)
		}
		scores := func(lemmaOnly bool) map[Result]float64 {
			lemmaOnlyContext = lemmaOnly
			defer func() { lemmaOnlyContext = false }()
			got, err := a.Analyze(context.Background(), c.Text, c.Language)
			if err != nil {
				t.Fatal(err)
			}
			m := map[Result]float64{}
			for _, r := range got {
				m[Result{Entity: r.Entity, Start: r.Start, End: r.End}] = r.Score
			}
			return m
		}
		lemma, surface := scores(true), scores(false)
		if !maps.EqualFunc(want, lemma, near) {
			t.Errorf("%s %q\n want %v\n  got %v", c.Language, c.Text, want, lemma)
		}
		for k, v := range lemma {
			if surface[k] < v-1e-9 {
				t.Errorf("%s %q: surface context lowers %v: got %v, want >= %v", c.Language, c.Text, k, surface[k], v-1e-9)
			}
		}
	}
}

func TestChecksumRecognizersMatchPythonGolden(t *testing.T) {
	raw, err := os.ReadFile("../testdata/checksum_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases []struct {
			Recognizer, Language, Text string
			Results                    [][]any
		}
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}

	var registry strings.Builder
	seen := map[string]bool{}
	var langs []string
	for _, c := range golden.Cases {
		if !seen[c.Recognizer+c.Language] {
			registry.WriteString("- name: " + c.Recognizer + "\n  supported_language: " + c.Language + "\n")
		}
		if !seen[c.Language] {
			langs = append(langs, c.Language)
		}
		seen[c.Recognizer+c.Language], seen[c.Language] = true, true
	}
	a, err := New(WithLanguages(langs...), WithRegistry([]byte("recognizers:\n"+registry.String())))
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range golden.Cases {
		i := slices.IndexFunc(a.byLanguage[c.Language], func(r *localRecognizer) bool { return r.class == c.Recognizer })
		if i < 0 {
			t.Fatalf("%v: got %v, want >= %v", c.Recognizer, i, 0)
		}
		r := a.byLanguage[c.Language][i]
		if !slices.Contains(a.Entities(c.Language), r.entity) {
			t.Fatalf("%v: %v does not contain %v", c.Recognizer, a.Entities(c.Language), r.entity)
		}
		var want []Result
		for _, x := range c.Results {
			want = append(want, Result{Entity: x[0].(string), Start: int(x[1].(float64)), End: int(x[2].(float64)), Score: x[3].(float64)})
		}
		got, err := r.analyze(newTextIndex(c.Text))
		if err != nil {
			t.Fatal(err)
		}
		order := func(a, b Result) int {
			return cmp.Or(a.Start-b.Start, a.End-b.End, strings.Compare(a.Entity, b.Entity), cmp.Compare(a.Score, b.Score))
		}
		if slices.SortFunc(want, order); !slices.Equal(slices.SortedFunc(slices.Values(got), order), want) {
			t.Fatalf("%s %q: got %v, want %v", c.Recognizer, c.Text, got, want)
		}
	}
}

func TestContextMatchesSpanishLemmas(t *testing.T) {
	a := profileAnalyzer(t, "precision")
	i := slices.IndexFunc(a.byLanguage["es"], func(r *localRecognizer) bool {
		got, _ := r.analyze(newTextIndex("en 23004 hoy"))
		return r.entity == "LOCATION" && slices.Contains(r.context, "domicilio") && len(got) == 1
	})
	if i < 0 {
		t.Fatalf("got %v, want >= %v", i, 0)
	}
	postal := a.byLanguage["es"][i]
	for text, boosted := range map[string]bool{
		"Domicilio en el 46002 a efectos de notificación.":                       true,
		"Alta cursada con domicilio en 23004 Jaén.":                              true,
		"No se registró cambio de domicilio. La pieza 24920 está descatalogada.": true,
	} {
		t.Run(text, func(t *testing.T) {
			results, err := postal.analyze(newTextIndex(text))
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results %v, want 1", len(results), results)
			}
			if got := supportiveContext(tokenize(text, "es"), results[0].Start, postal.context, "es") != ""; got != boosted {
				t.Fatalf("boosted: got %v, want %v", got, boosted)
			}
		})
	}
}

func TestContextMatchesSurfaceWhereLemmaDiffers(t *testing.T) {
	for _, c := range []struct{ text, lang, context string }{
		{"Routing number 121000358", "en", "routing"},
		{"Her CMS number is 1EG4TE5MK73", "en", "cms"},
		{"iban: es0289923346862196742432", "es", "iban"},
		{"Ärzte 123456789", "de", "arzt"},
		{"Pässe 123456789", "de", "pass"},
		{"Finanzämter 123456789", "de", "finanzamt"},
	} {
		t.Run(c.text, func(t *testing.T) {
			if supportiveContext(tokenize(c.text, c.lang), utf8.RuneCountInString(c.text)-1, []string{c.context}, c.lang) == "" {
				t.Fatalf("context %q not found", c.context)
			}
		})
	}
}

func TestContextCrossesSentenceEnd(t *testing.T) {
	got, err := profileAnalyzer(t, "throughput").Analyze(context.Background(), "passport no. GB1234567", "en")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got, func(r Result) bool { return r.Entity == "UK_PASSPORT" && r.Start == 13 && r.End == 22 })
	if i < 0 {
		t.Fatalf("got %v, want >= %v", i, 0)
	}
	if math.Abs(got[i].Score-0.45) > 1e-9 {
		t.Fatalf("got %v, want %v", got[i].Score, 0.45)
	}
}

func TestDefaultAnalyzer(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a.Entities("en"), "CREDIT_CARD") {
		t.Fatalf("%v does not contain %v", a.Entities("en"), "CREDIT_CARD")
	}
	if len(a.Entities("de")) != 0 {
		t.Fatalf("got %v, want empty", a.Entities("de"))
	}
	got, err := a.Analyze(context.Background(), "Call 212-555-0123 or mail jane@example.com, card 4111 1111 1111 1111.", "en")
	if err != nil {
		t.Fatal(err)
	}
	entities := map[string]bool{}
	for _, r := range got {
		entities[r.Entity] = true
	}
	for _, e := range []string{"PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD"} {
		if !entities[e] {
			t.Fatalf("%s missing from %v", e, got)
		}
	}

	only, err := New(WithEntities("EMAIL_ADDRESS"), WithScoreThreshold(0.9))
	if err != nil {
		t.Fatal(err)
	}
	got, err = only.Analyze(context.Background(), "mail jane@example.com, card 4111 1111 1111 1111", "en")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Result{{Entity: "EMAIL_ADDRESS", Start: 5, End: 21, Score: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRegistryEntityScoreThresholds(t *testing.T) {
	a, err := New(WithRegistry([]byte("score_thresholds: {PHONE_NUMBER: 0.5}\nrecognizers: [{name: PhoneRecognizer}]")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Analyze(context.Background(), "phone 212-555-0123, fax 212-555-0199", "en")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Result{{Entity: "PHONE_NUMBER", Start: 6, End: 18, Score: 0.75}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func BenchmarkAnalyzer(b *testing.B) {
	a := profileAnalyzer(b, "throughput")
	cases := loadAnalyzerGolden(b, "throughput")
	words := 0
	for _, c := range cases {
		words += len(strings.Fields(c.Text))
	}
	for b.Loop() {
		for _, c := range cases {
			_, _ = a.Analyze(context.Background(), c.Text, c.Language)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Milliseconds())/float64(b.N)/float64(words)*50, "ms/50words")
}

type fakeNER struct {
	results []Result
	err     error
}

func (f fakeNER) Entities(language string) []string {
	if language != "en" {
		return nil
	}
	return []string{"PERSON", "LOCATION"}
}

func (f fakeNER) Context(string) []string { return []string{"mister"} }

func (f fakeNER) Analyze(_ context.Context, _, _ string) ([]Result, error) { return f.results, f.err }

func TestWithRecognizers(t *testing.T) {
	text := "mister Anna Smith lives in Paris, mail anna@example.com"
	ner := fakeNER{results: []Result{
		{Entity: "PERSON", Start: 7, End: 17, Score: 0.3},
		{Entity: "PERSON", Start: 7, End: 11, Score: 0.2},
		{Entity: "LOCATION", Start: 27, End: 32, Score: 0.3},
	}}
	a, err := New(WithScoreThreshold(0.5), WithEntities("PERSON", "LOCATION", "EMAIL_ADDRESS"), WithRecognizers(ner))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a.Entities("en"), "PERSON") {
		t.Fatalf("%v does not contain %v", a.Entities("en"), "PERSON")
	}
	if slices.Contains(a.Entities("de"), "PERSON") {
		t.Fatalf("%v contains %v", a.Entities("de"), "PERSON")
	}
	got, err := a.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	got[1].Score = math.Round(got[1].Score*100) / 100
	want := []Result{
		{Entity: "EMAIL_ADDRESS", Start: 39, End: 55, Score: 1},
		{Entity: "PERSON", Start: 7, End: 17, Score: 0.65},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("context boosts the full name, the threshold drops LOCATION and merge drops the inner span: got %v, want %v", got, want)
	}

	a, err = New(WithEntities("LOCATION"), WithRecognizers(ner))
	if err != nil {
		t.Fatal(err)
	}
	got, err = a.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Result{{Entity: "LOCATION", Start: 27, End: 32, Score: 0.3}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	boom := fakeNER{err: context.DeadlineExceeded}
	a, err = New(WithRecognizers(boom))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Analyze(context.Background(), text, "en")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestStopWordsLoadForEveryRegistryLanguage(t *testing.T) {
	for lang, stop := range map[string]string{"ar": "في", "fi": "ja", "it": "il", "nl": "het", "pl": "jest", "pt": "uma", "ru": "это", "sv": "och", "tr": "ve"} {
		t.Run(lang, func(t *testing.T) {
			tokens := tokenize(stop+" numero", lang)
			if tokens[0].keyword {
				t.Fatalf("stop word %q is a keyword", stop)
			}
			if !tokens[1].keyword {
				t.Fatal("numero is not a keyword")
			}
		})
	}
}

func TestNationalIDsNeedValidCheckDigits(t *testing.T) {
	for _, c := range []struct {
		language, entity, text string
		score                  float64
	}{
		{"pt", "BR_CPF", "CPF do cliente: 529.982.247-25", 0.65},
		{"pt", "BR_CPF", "CPF 52998224725 conferido", 0.65},
		{"pt", "BR_CNPJ", "CNPJ da empresa 11.222.333/0001-81", 1},
		{"pt", "BR_CNPJ", "CNPJ 11222333000181", 1},
		{"nl", "NL_BSN", "Het BSN is 111222333.", 0.65},
		{"nl", "NL_BSN", "burgerservicenummer 123456782", 0.65},
		{"nl", "NL_BSN", "Bestelnummer 612345671 is verzonden", 0.3},
		{"ru", "RU_INN", "ИНН организации 7707083893", 0.65},
		{"ru", "RU_INN", "Мой ИНН: 500100732259.", 0.65},
		{"ru", "RU_INN", "Длинный номер 7707083893", 0.3},
		{"ru", "RU_SNILS", "Номер СНИЛС 112-233-445 95", 0.65},
		{"ar", "AE_EMIRATES_ID", "رقم الهوية 784-1990-1234567-6", 1},
		{"ar", "SA_NATIONAL_ID", "رقم الهوية الوطنية 1000000008", 0.65},
	} {
		t.Run(c.text, func(t *testing.T) {
			a, err := New(WithLanguages(c.language))
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.Analyze(context.Background(), c.text, c.language)
			if err != nil {
				t.Fatal(err)
			}
			ids := slices.DeleteFunc(got, func(r Result) bool { return r.Entity == "PHONE_NUMBER" && c.language != "pt" && c.language != "nl" })
			if len(ids) != 1 {
				t.Fatalf("got %d results %v, want 1", len(ids), ids)
			}
			if got, want := ids[0].Entity, c.entity; got != want {
				t.Errorf("entity: got %v, want %v", got, want)
			}
			if math.Abs(ids[0].Score-c.score) > 1e-9 {
				t.Errorf("score: got %v, want %v", ids[0].Score, c.score)
			}
			i := strings.LastIndexFunc(c.text, unicode.IsDigit)
			bad := c.text[:i] + string('0'+(c.text[i]-'0'+1)%10) + c.text[i+1:]
			got, err = a.Analyze(context.Background(), bad, c.language)
			if err != nil {
				t.Fatal(err)
			}
			if ids := slices.DeleteFunc(got, func(r Result) bool { return r.Entity == "PHONE_NUMBER" && c.language != "pt" && c.language != "nl" }); len(ids) != 0 {
				t.Errorf("%v: got %v, want empty", bad, ids)
			}
		})
	}
	a, err := New(WithLanguages("pt"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Analyze(context.Background(), "CPF 111.111.111-11", "pt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("repeated digits pass the check digits but are not issued: got %v, want empty", got)
	}
	a, err = New(WithLanguages("nl"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = a.Analyze(context.Background(), "BSN 000000000", "nl")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("got %v, want empty", got)
	}
	a, err = New(WithLanguages("ru"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = a.Analyze(context.Background(), "СНИЛС 001-001-001 23", "ru")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("SNILS up to 001-001-998 carries no checksum: got %d items %v, want %d", len(got), got, 1)
	}
	a, err = New(WithLanguages("ar"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = a.Analyze(context.Background(), "رقم الإقامة ٢١٠٠٠٠٠٠٠٥", "ar")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("Arabic-Indic digits match: got %d items %v, want %d", len(got), got, 1)
	}
	if got, want := got[0], (Result{Entity: "SA_NATIONAL_ID", Start: 12, End: 22, Score: got[0].Score}); got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEnsemble(t *testing.T) {
	text := "Anna paid with 4111111111111111. Annabel and Anna agreed."
	first := fakeNER{results: []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.6}, {Entity: "PERSON", Start: 15, End: 31, Score: 0.9}}}
	second := fakeNER{results: []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.5}}}
	a, err := New(WithEntities("PERSON", "CREDIT_CARD"), WithRecognizers(first, second), WithEnsemble())
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	for i := range got {
		got[i].Score = math.Round(got[i].Score*100) / 100
	}
	want := []Result{
		{Entity: "CREDIT_CARD", Start: 15, End: 31, Score: 1},
		{Entity: "PERSON", Start: 0, End: 4, Score: 0.7},
		{Entity: "PERSON", Start: 45, End: 49, Score: 0.7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("agreement boosts Anna, the repeat inherits it, Annabel stays and the validated card beats PERSON: got %v, want %v", got, want)
	}
}

func TestSplitTables(t *testing.T) {
	text := "Intro, one, two\n| Name | Phone |\n|---|---|\n| Jane | 212-555-0123 |\nid,\"card\",city\n1,\"4111\",Rome\nend"
	got, cells := splitTables(text)
	if want := "Intro, one, two\n\n Name \n Phone \n\n\n---\n---\n\n\n Jane \n 212-555-0123 \n\nid\n\"card\"\ncity\n1\n\"4111\"\nRome\nend"; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	headers := map[string]string{}
	for _, c := range cells {
		headers[string([]rune(text)[c.start:c.end])] = c.header
	}
	if got, want := headers[" 212-555-0123 "], "Phone"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, want := headers["\"4111\""], "card"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, ok := headers[" Name "]; ok {
		t.Fatalf("%v contains %v", headers, " Name ")
	}
}

func TestWithTablesUsesHeaderAsContext(t *testing.T) {
	text := "name\tphone\tcity\nJane\t212-555-0123\tParis\n"
	plain, err := New()
	if err != nil {
		t.Fatal(err)
	}
	got, err := plain.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.4}) {
		t.Fatalf("%v does not contain %v", got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.4})
	}
	tables, err := New(WithTables())
	if err != nil {
		t.Fatal(err)
	}
	got, err = tables.Analyze(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.75}) {
		t.Fatalf("%v does not contain %v", got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.75})
	}
}

func TestYieldToValidated(t *testing.T) {
	registry := `
yield_to_validated: {PHONE_NUMBER: [SE_PERSONNUMMER, FR_NIR]}
recognizers:
- name: PhoneRecognizer
  supported_regions: [US, GB, DE, FR, IL, IN, CA, BR, SE]
- name: SePersonnummerRecognizer
- name: FrNirRecognizer
  type: custom
  supported_entity: FR_NIR
  patterns:
  - name: fr nir
    regex: \b[1-478][ .-]?\d{2}[ .-]?\d{2}[ .-]?(?:\d{2}|2[AB])[ .-]?\d{3}[ .-]?\d{3}[ .-]?\d{2}\b
    score: 0.3
`
	a, err := New(WithLanguages("sv"), WithRegistry([]byte(registry)))
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string][]string{
		"skattenummer 830719-6587":  {"SE_PERSONNUMMER"},
		"skattenummer 830719-6580":  {"PHONE_NUMBER"},
		"NIR 2 55 08 14 168 025 38": {"FR_NIR"},
		"NIR 2 55 08 14 168 025 39": nil,
		"NIR 2 69 05 2A 123 456 88": {"FR_NIR"},
	} {
		got, err := a.Analyze(context.Background(), text, "sv")
		if err != nil {
			t.Fatal(err)
		}
		var entities []string
		for _, r := range got {
			entities = append(entities, r.Entity)
		}
		slices.Sort(entities)
		if !slices.Equal(entities, want) {
			t.Errorf("%q: got %v, want %v", text, got, want)
		}
	}
}

func TestAllowAndDenyLists(t *testing.T) {
	a, err := New(WithEntities("EMAIL_ADDRESS", "ORGANIZATION"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, text := context.Background(), "Grüße an jane@example.com und bob@example.com von ACME, nicht acmeco."
	got, err := a.Analyze(ctx, text, "en", AllowList("jane@example.com"), DenyList("ORGANIZATION", "acme", "Grüße"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Result{
		{Entity: "ORGANIZATION", Start: 0, End: 5, Score: 1},
		{Entity: "EMAIL_ADDRESS", Start: 30, End: 45, Score: 1},
		{Entity: "ORGANIZATION", Start: 50, End: 54, Score: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	got, err = a.Analyze(ctx, text, "en", AllowListRegex(`.*@example\.com`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want none", got)
	}
	if _, err = a.Analyze(ctx, text, "en", AllowListRegex("(")); err == nil {
		t.Fatal("want an error for an invalid allow pattern")
	}
	all, err := New()
	if err != nil {
		t.Fatal(err)
	}
	got, err = all.Analyze(ctx, "ask Initech", "en", DenyList("COMPETITOR", "initech"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []Result{{Entity: "COMPETITOR", Start: 4, End: 11, Score: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestExplain(t *testing.T) {
	a, err := New(WithEntities("CREDIT_CARD", "US_SSN", "COMPETITOR"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, text := context.Background(), "card 4111 1111 1111 1111, ssn 536-22-1234, Initech"
	plain, err := a.Analyze(ctx, text, "en")
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(plain, func(r Result) bool { return r.Explanation != nil }); i >= 0 {
		t.Fatalf("got explanation without Explain: %v", plain[i])
	}
	got, err := a.Analyze(ctx, text, "en", Explain(), DenyList("COMPETITOR", "initech"))
	if err != nil {
		t.Fatal(err)
	}
	byEntity := map[string]*Explanation{}
	for _, r := range got {
		if r.Explanation == nil || r.Explanation.Score != r.Score {
			t.Fatalf("explanation %v does not match %v", r.Explanation, r)
		}
		byEntity[r.Entity] = r.Explanation
	}
	if e := byEntity["CREDIT_CARD"]; e == nil || e.Recognizer != "CreditCardRecognizer" || e.PatternName == "" || e.Pattern == "" || e.Validation == nil || !*e.Validation || e.OriginalScore >= 1 {
		t.Fatalf("credit card: %+v", e)
	}
	if e := byEntity["US_SSN"]; e == nil || e.ContextWord != "ssn" || e.ScoreContextImprovement <= 0 {
		t.Fatalf("ssn: %+v", e)
	}
	if e := byEntity["COMPETITOR"]; e == nil || e.Recognizer != "DenyList" {
		t.Fatalf("deny list: %+v", e)
	}
}

func TestAnalyzeFields(t *testing.T) {
	a, err := New(WithEntities("EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"))
	if err != nil {
		t.Fatal(err)
	}
	records := []map[string]any{
		{"id": 1, "mail": "ann@example.com", "user": map[string]any{"ssn": "536-22-1234", "cards": []any{"4111 1111 1111 1111"}}},
		{"id": 2, "mail": "bob@example.com", "user": map[string]any{"ssn": "none", "cards": []any{"5555 5555 5555 4444"}}},
		{"id": 3, "mail": "4111 1111 1111 1111", "note": "hello"},
	}
	got, err := a.AnalyzeFields(context.Background(), records, "en")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"mail": "EMAIL_ADDRESS", "user.ssn": "US_SSN", "user.cards": "CREDIT_CARD"}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
