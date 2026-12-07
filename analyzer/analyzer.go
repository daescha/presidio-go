// Package analyzer finds PII entities in text with Presidio's predefined recognizers ported to Go.
package analyzer

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	regexp2 "github.com/dlclark/regexp2/v2"
	"go.yaml.in/yaml/v3"

	"github.com/daescha/presidio-go/recognizers"
)

const (
	contextPrefixCount   = 2
	contextSuffixCount   = 1
	contextBoost         = 0.35
	contextMinScore      = 0.4
	agreementBoost       = 0.1
	regexTimeout         = 60 * time.Second
	pythonIgnoreCase     = 2
	pythonMultiline      = 8
	pythonDotAll         = 16
	pythonUnicode        = 32
	pythonKnownRegexBits = pythonIgnoreCase | pythonMultiline | pythonDotAll | pythonUnicode
)

// Result is one detected entity.
type Result = recognizers.Result

// Explanation is recognizers.Explanation.
type Explanation = recognizers.Explanation

type patternDef struct {
	Name  string  `json:"name" yaml:"name"`
	Regex string  `json:"regex" yaml:"regex"`
	Score float64 `json:"score" yaml:"score"`
}

type predefinedSet struct {
	Recognizers map[string]struct {
		Entity           string       `json:"entity"`
		Language         string       `json:"language"`
		Patterns         []patternDef `json:"patterns"`
		Context          []string     `json:"context"`
		Custom           bool         `json:"custom"`
		ReplacementPairs [][2]string  `json:"replacement_pairs"`
	} `json:"recognizers"`
	Others map[string][]string `json:"others"`
	Tables struct {
		IbanPerCountry               map[string]string   `json:"iban_per_country"`
		InVehicleTwoFactorPrefix     []string            `json:"in_vehicle_two_factor_prefix"`
		InVehicleDistricts           map[string][]string `json:"in_vehicle_districts"`
		InVehicleDiplomaticCodes     []string            `json:"in_vehicle_diplomatic_codes"`
		InVehicleForeignMissionCodes []int               `json:"in_vehicle_foreign_mission_codes"`
	} `json:"tables"`
	StopWords map[string][]string `json:"stop_words"`
	stops     map[string]map[string]bool
	ibanRegex map[string]*regexp2.Regexp
}

var predefined = func() *predefinedSet {
	p := &predefinedSet{stops: map[string]map[string]bool{}, ibanRegex: map[string]*regexp2.Regexp{}}
	if err := json.Unmarshal(recognizers.JSON, p); err != nil {
		panic(err)
	}
	for lang, words := range p.StopWords {
		p.stops[lang] = map[string]bool{}
		for _, w := range words {
			p.stops[lang][w] = true
		}
	}
	for cc, rx := range p.Tables.IbanPerCountry {
		p.ibanRegex[cc] = regexp2.MustCompile(`\A(?:`+rx+`)`, regexp2.Multiline|regexp2.Singleline)
	}
	return p
}()

func ibanFormat(s string) bool {
	re := predefined.ibanRegex[s[:min(2, len(s))]]
	if re == nil {
		return false
	}
	ok, err := re.MatchString(s)
	return err == nil && ok
}

type languageConf struct {
	Language string   `yaml:"language"`
	Context  []string `yaml:"context"`
}

func (l *languageConf) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		l.Language = n.Value
		return nil
	}
	type raw languageConf
	return n.Decode((*raw)(l))
}

type recognizerConf struct {
	Name               string             `yaml:"name"`
	ClassName          string             `yaml:"class_name"`
	Type               string             `yaml:"type"`
	Enabled            *bool              `yaml:"enabled"`
	SupportedLanguages []languageConf     `yaml:"supported_languages"`
	SupportedLanguage  string             `yaml:"supported_language"`
	SupportedEntity    string             `yaml:"supported_entity"`
	SupportedEntities  []string           `yaml:"supported_entities"`
	Patterns           []patternDef       `yaml:"patterns"`
	Context            []string           `yaml:"context"`
	ScoreThresholds    map[string]float64 `yaml:"score_thresholds"`
	SupportedRegions   []string           `yaml:"supported_regions"`
	Leniency           *int               `yaml:"leniency"`
	EntityMapping      map[string]string  `yaml:"entity_mapping"`
}

type localPattern struct {
	name, regex  string
	re, anchored *regexp2.Regexp
	gate         *regexp.Regexp
	fold         bool
	score        float64
	tune         *patternTune
}

const (
	tuneUndecided = iota
	tunePlain
	tuneGated
	tuneCalls = 64
)

// patternTune times the first calls with and without the gate and keeps the faster, since both yield the same matches.
type patternTune struct {
	calls atomic.Int64
	mode  atomic.Int32
	cost  [2]atomic.Int64
}

func (t *patternTune) record(gated bool, n int64, start time.Time) {
	cost := &t.cost[0]
	if gated {
		cost = &t.cost[1]
	}
	cost.Add(int64(time.Since(start)))
	if n == 2*tuneCalls {
		mode := int32(tunePlain)
		if t.cost[1].Load() < t.cost[0].Load() {
			mode = tuneGated
		}
		t.mode.Store(mode)
	}
}

type localRecognizer struct {
	class, entity, language string
	patterns                []localPattern
	context                 []string
	replacementPairs        [][2]string
	thresholds              map[string]float64
	checks                  checks
	phone                   *phoneConf
}

type options struct {
	languages, entities []string
	threshold           float64
	registry            []byte
	external            []Recognizer
	ensemble            bool
	tables              bool
}

// Option configures New.
type Option func(*options)

// WithLanguages sets the languages to load; it defaults to the registry's supported_languages, else "en".
func WithLanguages(languages ...string) Option { return func(o *options) { o.languages = languages } }

// WithEntities limits Analyze to these entity types; none means every served entity.
func WithEntities(entities ...string) Option { return func(o *options) { o.entities = entities } }

// WithScoreThreshold drops results scoring below threshold unless a recognizer sets its own.
func WithScoreThreshold(threshold float64) Option {
	return func(o *options) { o.threshold = threshold }
}

// WithRegistry takes a Presidio recognizer-registry YAML; without it every predefined recognizer runs.
func WithRegistry(registry []byte) Option { return func(o *options) { o.registry = registry } }

// WithEnsemble boosts agreeing recognizers, lets validated patterns win and repeats external results at each occurrence.
func WithEnsemble() Option { return func(o *options) { o.ensemble = true } }

// WithTables breaks matches at table cell boundaries and lets a column header act as context for its cells.
func WithTables() Option { return func(o *options) { o.tables = true } }

// Recognizer is an external recognizer, such as an NER model; its results take the built-ins' context, threshold and merge path.
type Recognizer interface {
	// Entities lists the entity types served in language; none skips the language.
	Entities(language string) []string
	// Context lists words near a result that raise its score, as a Presidio recognizer's context does.
	Context(language string) []string
	// Analyze returns the entities found in text, with Start and End counted in runes.
	Analyze(ctx context.Context, text, language string) ([]Result, error)
}

// WithRecognizers adds external recognizers that run after the built-in ones.
func WithRecognizers(recognizers ...Recognizer) Option {
	return func(o *options) { o.external = append(o.external, recognizers...) }
}

// Analyzer runs Presidio's pattern recognizers and its phone recognizer in process.
type Analyzer struct {
	byLanguage map[string][]*localRecognizer
	unported   map[string]map[string]bool
	threshold  float64
	minScores  map[string]float64
	entities   []string
	external   []Recognizer
	ensemble   bool
	tables     bool
	yielding   map[string][]string
}

// New builds an Analyzer from opts and fails on a registry or pattern it cannot load.
func New(opts ...Option) (*Analyzer, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	var registry struct {
		SupportedLanguages []string            `yaml:"supported_languages"`
		GlobalRegexFlags   *int                `yaml:"global_regex_flags"`
		ScoreThresholds    map[string]float64  `yaml:"score_thresholds"`
		Recognizers        []recognizerConf    `yaml:"recognizers"`
		YieldToValidated   map[string][]string `yaml:"yield_to_validated"`
	}
	if o.registry == nil {
		for _, name := range slices.Sorted(maps.Keys(predefined.Recognizers)) {
			registry.Recognizers = append(registry.Recognizers, recognizerConf{Name: name, SupportedLanguage: predefined.Recognizers[name].Language})
		}
		registry.Recognizers = append(registry.Recognizers, recognizerConf{Name: "PhoneRecognizer"})
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(o.registry))
		dec.KnownFields(true)
		if err := dec.Decode(&registry); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("registry: %w", err)
		}
	}
	languages := orSlice(o.languages, registry.SupportedLanguages, []string{"en"})
	flags := *cmp.Or(registry.GlobalRegexFlags, new(26))
	if flags&^pythonKnownRegexBits != 0 {
		return nil, fmt.Errorf("global_regex_flags %d sets flags without a Go mapping", flags)
	}
	options := regexp2.None
	for bit, opt := range map[int]regexp2.RegexOptions{pythonIgnoreCase: regexp2.IgnoreCase, pythonMultiline: regexp2.Multiline, pythonDotAll: regexp2.Singleline} {
		if flags&bit != 0 {
			options |= opt
		}
	}

	a := &Analyzer{byLanguage: map[string][]*localRecognizer{}, unported: map[string]map[string]bool{}, threshold: o.threshold, minScores: registry.ScoreThresholds, entities: o.entities, external: o.external, ensemble: o.ensemble, tables: o.tables, yielding: registry.YieldToValidated}
	for _, conf := range registry.Recognizers {
		if conf.Enabled != nil && !*conf.Enabled {
			continue
		}
		class := cmp.Or(conf.ClassName, conf.Name)
		def, known := predefined.Recognizers[class]
		_, ported := recognizerChecks[class]
		custom := conf.Type == "custom" || conf.Type == "" && (len(conf.Patterns) > 0 || !known && predefined.Others[class] == nil)
		for _, lang := range recognizerLanguages(conf, languages) {
			if !slices.Contains(languages, lang.Language) {
				continue
			}
			r := &localRecognizer{class: class, language: lang.Language, thresholds: conf.ScoreThresholds}
			patterns, context := conf.Patterns, lang.Context
			switch {
			case custom:
				r.class = "PatternRecognizer"
				r.entity = cmp.Or(conf.SupportedEntity, first(conf.SupportedEntities))
				r.checks = recognizerChecks[conf.Name]
			case known && (!def.Custom || ported):
				r.entity = cmp.Or(conf.SupportedEntity, def.Entity)
				r.replacementPairs, r.checks = def.ReplacementPairs, recognizerChecks[class]
				patterns = orSlice(patterns, def.Patterns)
				context = orSlice(context, def.Context)
			case class == "PhoneRecognizer" && *cmp.Or(conf.Leniency, new(1)) <= 1:
				r.entity = cmp.Or(conf.SupportedEntity, "PHONE_NUMBER")
				r.phone = &phoneConf{regions: orSlice(conf.SupportedRegions, phoneRegions), leniency: *cmp.Or(conf.Leniency, new(1))}
				context = orSlice(context, phoneContext)
			default:
				claimed := orSlice(slices.Collect(maps.Values(conf.EntityMapping)), predefined.Others[class], predefined.Others["SpacyRecognizer"])
				if known {
					claimed = append(slices.Clone(claimed), cmp.Or(conf.SupportedEntity, def.Entity))
				}
				for _, e := range claimed {
					if a.unported[lang.Language] == nil {
						a.unported[lang.Language] = map[string]bool{}
					}
					a.unported[lang.Language][e] = true
				}
				continue
			}
			r.context = context
			for _, p := range patterns {
				re, err := regexp2.Compile(p.Regex, options)
				if err != nil {
					return nil, fmt.Errorf("%s pattern %q: %w", class, p.Name, err)
				}
				re.MatchTimeout = regexTimeout
				lp := localPattern{name: p.Name, regex: p.Regex, re: re, score: p.Score, tune: &patternTune{}, fold: options&regexp2.IgnoreCase != 0 || strings.Contains(p.Regex, "(?i")}
				if lp.gate = gateRegex(p.Regex, options&regexp2.IgnoreCase != 0, options&regexp2.Singleline != 0); lp.gate != nil {
					lp.anchored = regexp2.MustCompile(`\G(?:`+p.Regex+`)`, options)
					lp.anchored.MatchTimeout = regexTimeout
				}
				r.patterns = append(r.patterns, lp)
			}
			a.byLanguage[lang.Language] = append(a.byLanguage[lang.Language], r)
		}
	}
	return a, nil
}

func recognizerLanguages(conf recognizerConf, languages []string) []languageConf {
	if conf.SupportedLanguage != "" {
		return []languageConf{{Language: conf.SupportedLanguage, Context: conf.Context}}
	}
	if len(conf.SupportedLanguages) == 0 {
		out := make([]languageConf, len(languages))
		for i, lang := range languages {
			out[i] = languageConf{Language: lang, Context: conf.Context}
		}
		return out
	}
	return conf.SupportedLanguages
}

// Entities lists the entity types the analyzer fully serves in language, leaving out those a registry NER claims.
func (a *Analyzer) Entities(language string) []string {
	var out []string
	for _, r := range a.byLanguage[language] {
		if !a.unported[language][r.entity] {
			out = append(out, r.entity)
		}
	}
	for _, x := range a.external {
		out = append(out, x.Entities(language)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CallOption configures one Analyze call.
type CallOption func(*call)

type call struct {
	explain bool
	allow   []string
	deny    map[string][]string
}

// Explain sets Result.Explanation on every result.
func Explain() CallOption { return func(c *call) { c.explain = true } }

// AllowList drops results whose matched text equals one of words.
func AllowList(words ...string) CallOption {
	return func(c *call) {
		for _, w := range words {
			c.allow = append(c.allow, `(?-i:`+regexp2.Escape(w)+`)`)
		}
	}
}

// AllowListRegex drops results whose matched text fully matches one of patterns.
func AllowListRegex(patterns ...string) CallOption {
	return func(c *call) {
		for _, p := range patterns {
			c.allow = append(c.allow, `(?:`+p+`)`)
		}
	}
}

// DenyList reports every whole-word, case-insensitive occurrence of words as entity with score 1.
func DenyList(entity string, words ...string) CallOption {
	return func(c *call) {
		if c.deny == nil {
			c.deny = map[string][]string{}
		}
		c.deny[entity] = append(c.deny[entity], words...)
	}
}

// Analyze runs the recognizers for language over text and stops early when ctx ends.
func (a *Analyzer) Analyze(ctx context.Context, text, language string, opts ...CallOption) ([]Result, error) {
	var c call
	for _, o := range opts {
		o(&c)
	}
	var allow *regexp2.Regexp
	if len(c.allow) > 0 {
		var err error
		if allow, err = regexp2.Compile(`\A(?:`+strings.Join(c.allow, "|")+`)\z`, regexp2.Multiline|regexp2.Singleline|regexp2.IgnoreCase); err != nil {
			return nil, fmt.Errorf("allow list: %w", err)
		}
	}
	entities := orSlice(a.entities, a.Entities(language))
	if len(a.entities) == 0 {
		entities = slices.AppendSeq(slices.Clone(entities), maps.Keys(c.deny))
	}
	original := text
	if strings.ContainsFunc(text, func(c rune) bool { return c >= '٠' && c <= '٩' || c >= '۰' && c <= '۹' }) {
		text = asciiDigits.Replace(text)
	}
	var cells []tableCell
	if a.tables {
		text, cells = splitTables(text)
	}
	local := a.byLanguage[language]
	var results []Result
	var sources []int
	var checked []bool
	var tokens []token
	add := func(source int, found []Result, context []string, thresholds map[string]float64) {
		for _, res := range found {
			if !slices.Contains(entities, res.Entity) {
				continue
			}
			if len(context) > 0 {
				if tokens == nil {
					tokens = tokenize(text, language)
				}
				header := slices.IndexFunc(cells, func(c tableCell) bool { return c.start <= res.Start && res.Start < c.end })
				word := supportiveContext(tokens, res.Start, context, language)
				if word == "" && header >= 0 {
					word = supportiveContext(tokenize(cells[header].header, language), 0, context, language)
				}
				if word != "" {
					boosted := min(max(res.Score+contextBoost, contextMinScore), 1)
					if res.Explanation != nil {
						res.Explanation.ContextWord, res.Explanation.ScoreContextImprovement = word, boosted-res.Score
					}
					res.Score = boosted
				}
			}
			threshold, ok := thresholds[res.Entity]
			if !ok {
				if threshold, ok = thresholds["default"]; !ok {
					threshold = a.threshold
				}
			}
			if res.Score >= max(threshold, a.minScores[res.Entity]) {
				results = append(results, res)
				sources = append(sources, source)
				checked = append(checked, source < len(local) && local[source].checks.validate != nil)
			}
		}
	}
	index := newTextIndex(text)
	index.explain = c.explain
	for i, r := range local {
		if !slices.Contains(entities, r.entity) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, err := r.analyze(index)
		if err != nil {
			return nil, err
		}
		add(i, found, r.context, r.thresholds)
	}
	for i, x := range a.external {
		if !slices.ContainsFunc(x.Entities(language), func(e string) bool { return slices.Contains(entities, e) }) {
			continue
		}
		found, err := x.Analyze(ctx, original, language)
		if err != nil {
			return nil, err
		}
		if c.explain {
			for k := range found {
				found[k].Explanation = &Explanation{Recognizer: strings.TrimPrefix(fmt.Sprintf("%T", x), "*"), OriginalScore: found[k].Score}
			}
		}
		add(len(local)+i, found, x.Context(language), nil)
	}
	for entity, words := range c.deny {
		quoted := make([]string, len(words))
		for i, w := range words {
			quoted[i] = regexp2.Escape(w)
		}
		re := regexp2.MustCompile(`(?:^|(?<=\W))(?:`+strings.Join(quoted, "|")+`)(?:(?=\W)|$)`, regexp2.Multiline|regexp2.Singleline|regexp2.IgnoreCase)
		var found []Result
		for m, _ := re.FindStringMatch(original); m != nil; m, _ = re.FindNextMatch(m) {
			res := Result{Entity: entity, Start: m.RuneIndex, End: m.RuneIndex + m.RuneLength, Score: 1}
			if c.explain {
				res.Explanation = &Explanation{Recognizer: "DenyList", Pattern: re.String(), OriginalScore: 1}
			}
			found = append(found, res)
		}
		add(len(local)+len(a.external), found, nil, nil)
	}
	if allow != nil {
		runes := []rune(original)
		results = slices.DeleteFunc(results, func(r Result) bool {
			ok, _ := allow.MatchString(string(runes[r.Start:r.End]))
			return ok
		})
	}
	if len(a.yielding) > 0 {
		var kept []Result
		var keptSources []int
		for i, r := range results {
			beaten := false
			for j, o := range results {
				beaten = beaten || checked[j] && slices.Contains(a.yielding[r.Entity], o.Entity) && o.Start <= r.Start && r.End <= o.End
			}
			if !beaten {
				kept, keptSources = append(kept, r), append(keptSources, sources[i])
			}
		}
		results, sources = kept, keptSources
	}
	if a.ensemble {
		results = ensemble(original, results, sources, len(local))
	}
	results = recognizers.Merge(results)
	for _, r := range results {
		if r.Explanation != nil {
			r.Explanation.Score = r.Score
		}
	}
	return results, nil
}

func ensemble(text string, results []Result, sources []int, firstExternal int) []Result {
	var out []Result
	var runes []rune
	inWord := func(k int) bool {
		return k >= 0 && k < len(runes) && (unicode.IsLetter(runes[k]) || unicode.IsDigit(runes[k]))
	}
	for i, r := range results {
		external := sources[i] >= firstExternal
		agreed, beaten := false, false
		for j, o := range results {
			if j == i || o.Start >= r.End || r.Start >= o.End {
				continue
			}
			agreed = agreed || o.Entity == r.Entity && sources[j] != sources[i]
			beaten = beaten || external && sources[j] < firstExternal && o.Entity != r.Entity && o.Score >= 1
		}
		if beaten {
			continue
		}
		if agreed {
			r.Score = min(r.Score+agreementBoost, 1)
		}
		out = append(out, r)
		if !external {
			continue
		}
		if runes == nil {
			runes = []rune(text)
		}
		needle := string(runes[r.Start:r.End])
		for at, offset := 0, 0; ; {
			k := strings.Index(text[at:], needle)
			if k < 0 {
				break
			}
			offset += utf8.RuneCountInString(text[at : at+k])
			start, end := offset, offset+r.End-r.Start
			at += k + len(needle)
			offset = end
			if start != r.Start && !inWord(start-1) && !inWord(end) {
				out = append(out, Result{Entity: r.Entity, Start: start, End: end, Score: r.Score})
			}
		}
	}
	return out
}

func (r *localRecognizer) analyze(t *textIndex) ([]Result, error) {
	if r.phone != nil {
		out := r.phoneResults(t.text)
		if t.explain {
			for i := range out {
				out[i].Explanation = &Explanation{Recognizer: r.class, OriginalScore: out[i].Score}
			}
		}
		return out, nil
	}
	var out []Result
	for _, p := range r.patterns {
		err := p.matches(t, func(m *regexp2.Match) {
			var res Result
			var ok bool
			if r.class == "IbanRecognizer" {
				res, ok = r.ibanResult(m, p.score)
			} else {
				res, ok = r.score(m.String(), m.RuneIndex, m.RuneIndex+m.RuneLength, p.score)
			}
			if ok && t.explain {
				res.Explanation = &Explanation{Recognizer: r.class, PatternName: p.name, Pattern: p.regex, OriginalScore: p.score}
				if r.checks.validate != nil && res.Score != p.score {
					res.Explanation.Validation = new(true)
				}
			}
			if ok {
				out = append(out, res)
			}
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.class, err)
		}
	}
	if r.class == "IbanRecognizer" {
		return out, nil
	}
	return recognizers.Merge(out), nil
}

// matches yields the regexp2 matches of p in order; the RE2 gate skips to where a match can start.
func (p localPattern) matches(t *textIndex, yield func(*regexp2.Match)) error {
	gated := p.gate != nil && (!p.fold || !t.foldUnsafe)
	if gated {
		switch p.tune.mode.Load() {
		case tunePlain:
			gated = false
		case tuneUndecided:
			if n := p.tune.calls.Add(1); n <= 2*tuneCalls {
				gated = n%2 == 0
				defer p.tune.record(gated, n, time.Now())
			}
		}
	}
	for pos := 0; pos <= len(t.runes); {
		re := p.re
		if gated {
			if pos = t.next(p.gate, pos); pos < 0 {
				return nil
			}
			re = p.anchored
		}
		m, err := re.FindRunesMatchStartingAt(t.runes, pos)
		if err != nil {
			return err
		}
		if m == nil {
			if !gated {
				return nil
			}
			pos++
			continue
		}
		pos = m.RuneIndex + max(m.RuneLength, 1)
		yield(m)
	}
	return nil
}

func (r *localRecognizer) ibanResult(m *regexp2.Match, base float64) (Result, bool) {
	groups := m.Groups()
	runes := []rune(m.String())
	for g := len(groups) - 1; g >= 1; g-- {
		end := m.RuneIndex + m.RuneLength
		if c := groups[g].Captures; len(c) > 0 && c[len(c)-1].RuneIndex+c[len(c)-1].RuneLength > 0 {
			end = c[len(c)-1].RuneIndex + c[len(c)-1].RuneLength
		}
		if end <= m.RuneIndex {
			continue
		}
		span := string(runes[:min(end-m.RuneIndex, len(runes))])
		score := base
		switch r.checks.validate(r, span) {
		case valid:
			score = 1
		case invalid:
			score = 0
		}
		if score > 0 {
			return Result{Entity: r.entity, Start: m.RuneIndex, End: end, Score: score}, true
		}
	}
	return Result{}, false
}

func (r *localRecognizer) score(span string, start, end int, score float64) (Result, bool) {
	if span == "" {
		return Result{}, false
	}
	if r.checks.validate != nil {
		switch r.checks.validate(r, span) {
		case valid:
			score = 1
		case invalid:
			score = 0
		}
	}
	if r.checks.invalidate != nil && r.checks.invalidate(r, span) {
		score = 0
	}
	return Result{Entity: r.entity, Start: start, End: end, Score: score}, score > 0
}

type token struct {
	start   int
	end     int
	lower   string
	lemma   string
	keyword bool
}

func lemmaTable(gz []byte) func() map[string]string {
	return sync.OnceValue(func() map[string]string {
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			panic(err)
		}
		var m map[string]string
		if err := json.NewDecoder(zr).Decode(&m); err != nil {
			panic(err)
		}
		return m
	})
}

var esLemmas, enLemmas, itLemmas = lemmaTable(recognizers.ESLemmas), lemmaTable(recognizers.ENLemmas), lemmaTable(recognizers.ITLemmas)

// lemmaOnlyContext matches context words on lemmas alone, as Presidio does; tests use it to compare with Python
var lemmaOnlyContext bool

// asciiDigits maps Arabic-Indic and Persian digits one rune to one rune, so result offsets stay valid for the input
var asciiDigits = strings.NewReplacer("٠", "0", "١", "1", "٢", "2", "٣", "3", "٤", "4", "٥", "5", "٦", "6", "٧", "7", "٨", "8", "٩", "9",
	"۰", "0", "۱", "1", "۲", "2", "۳", "3", "۴", "4", "۵", "5", "۶", "6", "۷", "7", "۸", "8", "۹", "9")

// umlauts folds German umlaut plurals onto their singular stem, e.g. Städte onto stadt
var umlauts = strings.NewReplacer("ä", "a", "ö", "o", "ü", "u")

func tokenize(text, language string) []token {
	runes := []rune(text)
	stops := predefined.stops[language]
	var tokens []token
	add := func(start, end int) {
		text := string(runes[start:end])
		lower, lemma := strings.ToLower(text), text
		switch language {
		case "es":
			lemma = cmp.Or(esLemmas()[text], text)
		case "en":
			lemma = cmp.Or(enLemmas()[lower], text)
		case "it":
			lemma = cmp.Or(itLemmas()[lower], text)
		}
		// Italian elisions such as d' and l' are stop words with their apostrophe, which the tokenizer splits off
		elided := end < len(runes) && (runes[end] == '\'' || runes[end] == '’')
		punct := !strings.ContainsFunc(lower, func(c rune) bool { return !unicode.IsPunct(c) })
		stop := stops[lower] || elided && stops[lower+"'"]
		tokens = append(tokens, token{start: start, end: end, lower: lower, lemma: strings.ToLower(lemma), keyword: !punct && !stop && strings.ToLower(lemma) != "be" && !strings.Contains(lower, ":")})
	}
	for i := 0; i < len(runes); {
		j := i
		for j < len(runes) && unicode.IsSpace(runes[j]) {
			j++
		}
		if j > i {
			if i > 0 && runes[i] == ' ' {
				i++
			}
			if j > i {
				add(i, j)
			}
			i = j
			continue
		}
		for j < len(runes) && !unicode.IsSpace(runes[j]) {
			j++
		}
		chunk := string(runes[i:j])
		if strings.Contains(chunk, "@") || strings.Contains(chunk, "://") || strings.HasPrefix(strings.ToLower(chunk), "www.") {
			k := j
			for k > i && strings.ContainsRune(`.,;:!?)]}"'`, runes[k-1]) {
				k--
			}
			add(i, k)
			for ; k < j; k++ {
				add(k, k+1)
			}
			i = j
			continue
		}
		for k := i; k < j; {
			e := k
			for e < j && (wordRune(runes[e]) || e > k && e+1 < j && joins(runes[e-1], runes[e], runes[e+1])) {
				e++
			}
			if e == k {
				e++
			}
			add(k, e)
			k = e
		}
		i = j
	}
	return tokens
}

func wordRune(c rune) bool {
	return unicode.IsLetter(c) || unicode.IsDigit(c) || unicode.IsMark(c) || c == '_' || !unicode.IsPunct(c) && !unicode.IsSymbol(c)
}

func joins(before, c, after rune) bool {
	alnum := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	switch c {
	case '.', ',', ':':
		return alnum(before) && alnum(after)
	case '/':
		return unicode.IsDigit(before) && unicode.IsDigit(after)
	}
	return false
}

// Russian inflects by suffix, so its context words match word starts; a substring match would find инн inside длинный
// supportiveContext returns the context word found near start, or "" when there is none.
func supportiveContext(tokens []token, start int, context []string, language string) string {
	idx := slices.IndexFunc(tokens, func(t token) bool { return t.start == start || start < t.end })
	if idx < 0 {
		return ""
	}
	var words []string
	for _, step := range [...]struct{ dir, n int }{{-1, contextPrefixCount + 1}, {1, contextSuffixCount + 1}} {
		for i, left := idx, step.n; i >= 0 && i < len(tokens) && left > 0; i += step.dir {
			if tokens[i].keyword {
				words = append(words, tokens[i].lemma)
				if !lemmaOnlyContext {
					words = append(words, tokens[i].lower, umlauts.Replace(tokens[i].lower))
				}
				left--
			}
		}
	}
	for _, c := range context {
		c = strings.ToLower(c)
		if slices.ContainsFunc(words, func(w string) bool {
			return language == "ru" && strings.HasPrefix(w, c) || language != "ru" && strings.Contains(w, c)
		}) {
			return c
		}
	}
	return ""
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func orSlice[T any](values ...[]T) []T {
	for _, v := range values {
		if len(v) > 0 {
			return v
		}
	}
	return nil
}
