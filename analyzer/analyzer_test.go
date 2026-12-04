package analyzer

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/daescha/presidio-go/recognizers"
)

func profileAnalyzer(tb testing.TB, profile string) *Analyzer {
	tb.Helper()
	registry, err := os.ReadFile("../testdata/registry/" + profile + ".yaml")
	require.NoError(tb, err)
	a, err := New(WithLanguages("en", "de", "es"), WithRegistry(registry))
	require.NoError(tb, err)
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
	require.NoError(tb, err)
	var golden struct{ Cases []goldenCase }
	require.NoError(tb, json.Unmarshal(raw, &golden))
	return golden.Cases
}

// replayNER returns the recorded model output per language and text as Results, labels mapped through mapping.
func replayNER(tb testing.TB, file string, mapping map[string]string, ignore []string, score float64) map[[2]string][]Result {
	tb.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(tb, err)
	var fixture struct {
		Cases []struct {
			Language, Text string
			Entities       [][]any
		}
	}
	require.NoError(tb, json.Unmarshal(raw, &fixture))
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
			require.NoError(t, err)
			var nlp struct {
				LabelsToIgnore []string          `yaml:"labels_to_ignore"`
				Mapping        map[string]string `yaml:"model_to_presidio_entity_mapping"`
			}
			require.NoError(t, yaml.Unmarshal(raw, &nlp))
			registry, err := os.ReadFile("../testdata/registry/" + run.profile + ".yaml")
			require.NoError(t, err)
			var reg struct{ Recognizers []recognizerConf }
			require.NoError(t, yaml.Unmarshal(registry, &reg))
			a := profileAnalyzer(t, run.profile)

			var known []struct {
				Language, Text, Entity string
				Start, End             int
				Python, Go             *float64
			}
			raw, err = os.ReadFile("../testdata/analyzer_known_diffs_" + run.profile + ".json")
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &known))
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
				require.Equal(t, external != nil, slices.Contains(covered[lang], "PERSON"), lang)
				require.Contains(t, covered[lang], "PHONE_NUMBER", lang)
			}
			all := slices.Concat(covered["en"], covered["de"], covered["es"])
			a, err = New(WithLanguages("en", "de", "es"), WithEntities(all...), WithRegistry(registry))
			require.NoError(t, err)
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
					require.Equal(t, k.Python != nil, ok, "%s %q %v", c.Language, c.Text, key)
					require.True(t, !ok || near(w, *k.Python), "%s %q %v python %v", c.Language, c.Text, key, w)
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
					require.NoError(t, err)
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
				require.True(t, used[i], "stale known difference: %s %q %s %d-%d", k.Language, k.Text, k.Entity, k.Start, k.End)
			}
			t.Logf("%d python results, %d known differences", compared, len(known))
		})
	}
}

func TestDefaultRegistryMatchesPythonGoldenForEveryLanguage(t *testing.T) {
	for _, c := range loadAnalyzerGolden(t, "languages") {
		a, err := New(WithLanguages(c.Language), WithEntities(c.Entities...))
		require.NoError(t, err)
		want := map[Result]float64{}
		for _, r := range c.Results {
			want[Result{Entity: r[0].(string), Start: int(r[1].(float64)), End: int(r[2].(float64))}] = r[3].(float64)
		}
		scores := func(lemmaOnly bool) map[Result]float64 {
			lemmaOnlyContext = lemmaOnly
			defer func() { lemmaOnlyContext = false }()
			got, err := a.Analyze(context.Background(), c.Text, c.Language)
			require.NoError(t, err)
			m := map[Result]float64{}
			for _, r := range got {
				m[Result{Entity: r.Entity, Start: r.Start, End: r.End}] = r.Score
			}
			return m
		}
		lemma, surface := scores(true), scores(false)
		assert.True(t, maps.EqualFunc(want, lemma, near), "%s %q\n want %v\n  got %v", c.Language, c.Text, want, lemma)
		for k, v := range lemma {
			assert.GreaterOrEqual(t, surface[k], v-1e-9, "%s %q: surface context lowers %v", c.Language, c.Text, k)
		}
	}
}

func TestChecksumRecognizersMatchPythonGolden(t *testing.T) {
	raw, err := os.ReadFile("../testdata/checksum_golden.json")
	require.NoError(t, err)
	var golden struct {
		Cases []struct {
			Recognizer, Language, Text string
			Results                    [][]any
		}
	}
	require.NoError(t, json.Unmarshal(raw, &golden))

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
	require.NoError(t, err)

	for _, c := range golden.Cases {
		i := slices.IndexFunc(a.byLanguage[c.Language], func(r *localRecognizer) bool { return r.class == c.Recognizer })
		require.GreaterOrEqual(t, i, 0, c.Recognizer)
		r := a.byLanguage[c.Language][i]
		require.Contains(t, a.Entities(c.Language), r.entity, c.Recognizer)
		var want []Result
		for _, x := range c.Results {
			want = append(want, Result{Entity: x[0].(string), Start: int(x[1].(float64)), End: int(x[2].(float64)), Score: x[3].(float64)})
		}
		got, err := r.analyze(newTextIndex(c.Text))
		require.NoError(t, err)
		require.ElementsMatch(t, want, got, "%s %q", c.Recognizer, c.Text)
	}
}

func TestContextMatchesSpanishLemmas(t *testing.T) {
	a := profileAnalyzer(t, "precision")
	i := slices.IndexFunc(a.byLanguage["es"], func(r *localRecognizer) bool {
		got, _ := r.analyze(newTextIndex("en 23004 hoy"))
		return r.entity == "LOCATION" && slices.Contains(r.context, "domicilio") && len(got) == 1
	})
	require.GreaterOrEqual(t, i, 0)
	postal := a.byLanguage["es"][i]
	for text, boosted := range map[string]bool{
		"Domicilio en el 46002 a efectos de notificación.":                       true,
		"Alta cursada con domicilio en 23004 Jaén.":                              true,
		"No se registró cambio de domicilio. La pieza 24920 está descatalogada.": true,
	} {
		results, err := postal.analyze(newTextIndex(text))
		require.NoError(t, err)
		require.Len(t, results, 1, text)
		require.Equal(t, boosted, supportiveContext(tokenize(text, "es"), results[0].Start, postal.context, "es"), text)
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
		require.True(t, supportiveContext(tokenize(c.text, c.lang), utf8.RuneCountInString(c.text)-1, []string{c.context}, c.lang), c.text)
	}
}

func TestContextCrossesSentenceEnd(t *testing.T) {
	got, err := profileAnalyzer(t, "throughput").Analyze(context.Background(), "passport no. GB1234567", "en")
	require.NoError(t, err)
	i := slices.IndexFunc(got, func(r Result) bool { return r.Entity == "UK_PASSPORT" && r.Start == 13 && r.End == 22 })
	require.GreaterOrEqual(t, i, 0)
	require.InDelta(t, 0.45, got[i].Score, 1e-9)
}

func TestDefaultAnalyzer(t *testing.T) {
	a, err := New()
	require.NoError(t, err)
	require.Contains(t, a.Entities("en"), "CREDIT_CARD")
	require.Empty(t, a.Entities("de"))
	got, err := a.Analyze(context.Background(), "Call 212-555-0123 or mail jane@example.com, card 4111 1111 1111 1111.", "en")
	require.NoError(t, err)
	entities := map[string]bool{}
	for _, r := range got {
		entities[r.Entity] = true
	}
	for _, e := range []string{"PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD"} {
		require.True(t, entities[e], "%s missing from %v", e, got)
	}

	only, err := New(WithEntities("EMAIL_ADDRESS"), WithScoreThreshold(0.9))
	require.NoError(t, err)
	got, err = only.Analyze(context.Background(), "mail jane@example.com, card 4111 1111 1111 1111", "en")
	require.NoError(t, err)
	require.Equal(t, []Result{{Entity: "EMAIL_ADDRESS", Start: 5, End: 21, Score: 1}}, got)
}

func TestRegistryEntityScoreThresholds(t *testing.T) {
	a, err := New(WithRegistry([]byte("score_thresholds: {PHONE_NUMBER: 0.5}\nrecognizers: [{name: PhoneRecognizer}]")))
	require.NoError(t, err)
	got, err := a.Analyze(context.Background(), "phone 212-555-0123, fax 212-555-0199", "en")
	require.NoError(t, err)
	require.Equal(t, []Result{{Entity: "PHONE_NUMBER", Start: 6, End: 18, Score: 0.75}}, got)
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
	require.NoError(t, err)
	require.Contains(t, a.Entities("en"), "PERSON")
	require.NotContains(t, a.Entities("de"), "PERSON")
	got, err := a.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	got[1].Score = math.Round(got[1].Score*100) / 100
	require.Equal(t, []Result{
		{Entity: "EMAIL_ADDRESS", Start: 39, End: 55, Score: 1},
		{Entity: "PERSON", Start: 7, End: 17, Score: 0.65},
	}, got, "context boosts the full name, the threshold drops LOCATION and merge drops the inner span")

	a, err = New(WithEntities("LOCATION"), WithRecognizers(ner))
	require.NoError(t, err)
	got, err = a.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	require.Equal(t, []Result{{Entity: "LOCATION", Start: 27, End: 32, Score: 0.3}}, got)

	boom := fakeNER{err: context.DeadlineExceeded}
	a, err = New(WithRecognizers(boom))
	require.NoError(t, err)
	_, err = a.Analyze(context.Background(), text, "en")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestStopWordsLoadForEveryRegistryLanguage(t *testing.T) {
	for lang, stop := range map[string]string{"ar": "في", "fi": "ja", "it": "il", "nl": "het", "pl": "jest", "pt": "uma", "ru": "это", "sv": "och", "tr": "ve"} {
		require.False(t, tokenize(stop+" numero", lang)[0].keyword, lang)
		require.True(t, tokenize(stop+" numero", lang)[1].keyword, lang)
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
		a, err := New(WithLanguages(c.language))
		require.NoError(t, err)
		got, err := a.Analyze(context.Background(), c.text, c.language)
		require.NoError(t, err)
		ids := slices.DeleteFunc(got, func(r Result) bool { return r.Entity == "PHONE_NUMBER" && c.language != "pt" && c.language != "nl" })
		require.Len(t, ids, 1, c.text)
		assert.Equal(t, c.entity, ids[0].Entity, c.text)
		assert.InDelta(t, c.score, ids[0].Score, 1e-9, c.text)
		i := strings.LastIndexFunc(c.text, unicode.IsDigit)
		bad := c.text[:i] + string('0'+(c.text[i]-'0'+1)%10) + c.text[i+1:]
		got, err = a.Analyze(context.Background(), bad, c.language)
		require.NoError(t, err)
		assert.Empty(t, slices.DeleteFunc(got, func(r Result) bool { return r.Entity == "PHONE_NUMBER" && c.language != "pt" && c.language != "nl" }), bad)
	}
	a, err := New(WithLanguages("pt"))
	require.NoError(t, err)
	got, err := a.Analyze(context.Background(), "CPF 111.111.111-11", "pt")
	require.NoError(t, err)
	assert.Empty(t, got, "repeated digits pass the check digits but are not issued")
	a, err = New(WithLanguages("nl"))
	require.NoError(t, err)
	got, err = a.Analyze(context.Background(), "BSN 000000000", "nl")
	require.NoError(t, err)
	assert.Empty(t, got)
	a, err = New(WithLanguages("ru"))
	require.NoError(t, err)
	got, err = a.Analyze(context.Background(), "СНИЛС 001-001-001 23", "ru")
	require.NoError(t, err)
	require.Len(t, got, 1, "SNILS up to 001-001-998 carries no checksum")
	a, err = New(WithLanguages("ar"))
	require.NoError(t, err)
	got, err = a.Analyze(context.Background(), "رقم الإقامة ٢١٠٠٠٠٠٠٠٥", "ar")
	require.NoError(t, err)
	require.Len(t, got, 1, "Arabic-Indic digits match")
	assert.Equal(t, Result{Entity: "SA_NATIONAL_ID", Start: 12, End: 22, Score: got[0].Score}, got[0])
}

func TestEnsemble(t *testing.T) {
	text := "Anna paid with 4111111111111111. Annabel and Anna agreed."
	first := fakeNER{results: []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.6}, {Entity: "PERSON", Start: 15, End: 31, Score: 0.9}}}
	second := fakeNER{results: []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.5}}}
	a, err := New(WithEntities("PERSON", "CREDIT_CARD"), WithRecognizers(first, second), WithEnsemble())
	require.NoError(t, err)
	got, err := a.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	for i := range got {
		got[i].Score = math.Round(got[i].Score*100) / 100
	}
	require.Equal(t, []Result{
		{Entity: "CREDIT_CARD", Start: 15, End: 31, Score: 1},
		{Entity: "PERSON", Start: 0, End: 4, Score: 0.7},
		{Entity: "PERSON", Start: 45, End: 49, Score: 0.7},
	}, got, "agreement boosts Anna, the repeat inherits it, Annabel stays and the validated card beats PERSON")
}

func TestSplitTables(t *testing.T) {
	text := "Intro, one, two\n| Name | Phone |\n|---|---|\n| Jane | 212-555-0123 |\nid,\"card\",city\n1,\"4111\",Rome\nend"
	got, cells := splitTables(text)
	require.Equal(t, "Intro, one, two\n\n Name \n Phone \n\n\n---\n---\n\n\n Jane \n 212-555-0123 \n\nid\n\"card\"\ncity\n1\n\"4111\"\nRome\nend", got)
	headers := map[string]string{}
	for _, c := range cells {
		headers[string([]rune(text)[c.start:c.end])] = c.header
	}
	require.Equal(t, "Phone", headers[" 212-555-0123 "])
	require.Equal(t, "card", headers["\"4111\""])
	require.NotContains(t, headers, " Name ")
}

func TestWithTablesUsesHeaderAsContext(t *testing.T) {
	text := "name\tphone\tcity\nJane\t212-555-0123\tParis\n"
	plain, err := New()
	require.NoError(t, err)
	got, err := plain.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	require.Contains(t, got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.4})
	tables, err := New(WithTables())
	require.NoError(t, err)
	got, err = tables.Analyze(context.Background(), text, "en")
	require.NoError(t, err)
	require.Contains(t, got, Result{Entity: "PHONE_NUMBER", Start: 21, End: 33, Score: 0.75})
}
