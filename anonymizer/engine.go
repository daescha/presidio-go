// Package anonymizer replaces, masks, hashes, encrypts or redacts detected spans as Presidio's anonymizer does.
package anonymizer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/daescha/presidio-go/recognizers"
)

// Result is one detected entity.
type Result = recognizers.Result

// Operator returns the replacement for one span; an error aborts the whole call.
type Operator func(entity, text string) (string, error)

// Replace swaps a span for value, or for "<ENTITY>" when value is empty, as Presidio's replace operator does.
func Replace(value string) Operator {
	return func(entity, _ string) (string, error) {
		if value == "" {
			return "<" + entity + ">", nil
		}
		return value, nil
	}
}

// Keep leaves the span unchanged, as Presidio's keep operator does.
func Keep() Operator {
	return func(_, text string) (string, error) { return text, nil }
}

// Redact removes the span, as Presidio's redact operator does.
func Redact() Operator {
	return func(string, string) (string, error) { return "", nil }
}

// Mask replaces up to chars runes with char, counted from the end when fromEnd is set, as Presidio's mask does.
func Mask(char rune, chars int, fromEnd bool) Operator {
	return func(_, text string) (string, error) {
		rs := []rune(text)
		n := min(max(chars, 0), len(rs))
		start := 0
		if fromEnd {
			start = len(rs) - n
		}
		for i := start; i < start+n; i++ {
			rs[i] = char
		}
		return string(rs), nil
	}
}

// Hash replaces the span with its hex SHA-256 digest, as Presidio's hash operator does by default.
func Hash() Operator {
	return func(_, text string) (string, error) {
		sum := sha256.Sum256([]byte(text))
		return hex.EncodeToString(sum[:]), nil
	}
}

// Encrypt matches Presidio's encrypt: AES-CBC, PKCS7, random IV prefix, URL-safe base64; key is 16, 24 or 32 bytes.
func Encrypt(key []byte) Operator {
	return func(_, text string) (string, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return "", fmt.Errorf("encrypt: %w", err)
		}
		pad := aes.BlockSize - len(text)%aes.BlockSize
		buf := make([]byte, aes.BlockSize, aes.BlockSize+len(text)+pad)
		rand.Read(buf)
		buf = append(append(buf, text...), bytes.Repeat([]byte{byte(pad)}, pad)...)
		cipher.NewCBCEncrypter(block, buf[:aes.BlockSize]).CryptBlocks(buf[aes.BlockSize:], buf[aes.BlockSize:])
		return base64.URLEncoding.EncodeToString(buf), nil
	}
}

// Decrypt reverses Encrypt and Presidio's encrypt operator.
func Decrypt(key []byte) Operator {
	return func(_, text string) (string, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return "", fmt.Errorf("decrypt: %w", err)
		}
		buf, err := base64.URLEncoding.DecodeString(text)
		if err != nil {
			return "", fmt.Errorf("decrypt: %w", err)
		}
		if len(buf) < 2*aes.BlockSize || len(buf)%aes.BlockSize != 0 {
			return "", errors.New("decrypt: ciphertext is not a whole number of blocks")
		}
		ct := buf[aes.BlockSize:]
		cipher.NewCBCDecrypter(block, buf[:aes.BlockSize]).CryptBlocks(ct, ct)
		pad := int(ct[len(ct)-1])
		if pad == 0 || pad > aes.BlockSize || !bytes.Equal(ct[len(ct)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
			return "", errors.New("decrypt: invalid padding")
		}
		return string(ct[:len(ct)-pad]), nil
	}
}

// Span is one resolved span, in the order the engine calls its operators.
type Span struct {
	Entity string
	Text   string
}

// Option configures one Anonymize or Deanonymize call.
type Option func(*callConfig)

type callConfig struct {
	prepare func([]Span) error
}

// WithPrepare calls fn with every span before any operator runs, so operators can serve results fetched in bulk.
func WithPrepare(fn func(spans []Span) error) Option {
	return func(c *callConfig) { c.prepare = fn }
}

type engineSpan struct {
	entity     string
	start, end int
	score      float64
}

func toSpans(results []Result) []*engineSpan {
	backing := make([]engineSpan, len(results))
	spans := make([]*engineSpan, len(results))
	for i, r := range results {
		backing[i] = engineSpan{entity: r.Entity, start: r.Start, end: r.End, score: r.Score}
		spans[i] = &backing[i]
	}
	return spans
}

// Anonymize follows Presidio's AnonymizerEngine; operators map entity types, with "DEFAULT" as fallback, to operators.
func Anonymize(text string, results []Result, operators map[string]Operator, opts ...Option) (string, error) {
	spans := toSpans(results)
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	spans = removeConflicts(spans)
	spans = mergeWhitespace([]rune(text), spans)
	return operateReverse(text, spans, operators, Replace(""), opts)
}

// Deanonymize follows Presidio's DeanonymizeEngine: it applies operators without conflict resolution.
func Deanonymize(text string, results []Result, operators map[string]Operator, opts ...Option) (string, error) {
	return operateReverse(text, toSpans(results), operators, Keep(), opts)
}

// removeConflicts mirrors _remove_conflicts_and_get_text_manipulation_data; pointers let merges reach later iterations.
func removeConflicts(sorted []*engineSpan) []*engineSpan {
	var tmp []*engineSpan
	others := slices.Clone(sorted)
	for _, r := range sorted {
		others = removePtr(others, r)
		merged := false
		for _, o := range others {
			if o.entity != r.entity || intersects(r, o) == 0 {
				continue
			}
			o.start = min(r.start, o.start)
			o.end = max(r.end, o.end)
			o.score = max(r.score, o.score)
			merged = true
			break
		}
		if !merged {
			others = append(others, r)
			tmp = append(tmp, r)
		}
	}

	var unique []*engineSpan
	others = slices.Clone(tmp)
	for _, r := range tmp {
		others = removePtr(others, r)
		if !slices.ContainsFunc(others, func(o *engineSpan) bool { return hasConflict(r, o) }) {
			others = append(others, r)
			unique = append(unique, r)
		}
	}
	return unique
}

func mergeWhitespace(orig []rune, spans []*engineSpan) []*engineSpan {
	var merged []*engineSpan
	var prev *engineSpan
	for _, r := range spans {
		if prev != nil && prev.entity == r.entity && allSpaces(orig[prev.end:r.start]) {
			merged = merged[:len(merged)-1]
			r.start = prev.start
		}
		merged = append(merged, r)
		prev = r
	}
	return merged
}

func operateReverse(text string, spans []*engineSpan, operators map[string]Operator, fallback Operator, opts []Option) (string, error) {
	orig := []rune(text)
	last := len(orig)
	ordered := slices.Clone(spans)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].start != ordered[j].start {
			return ordered[i].start > ordered[j].start
		}
		return ordered[i].end > ordered[j].end
	})

	items := make([]Span, len(ordered))
	for i, s := range ordered {
		items[i] = Span{Entity: s.entity, Text: string(orig[s.start:s.end])}
	}
	var cfg callConfig
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.prepare != nil {
		if err := cfg.prepare(items); err != nil {
			return "", err
		}
	}

	type edit struct {
		repl       string
		start, end int
	}
	edits := make([]edit, 0, len(ordered))
	total := len(orig)
	for i, s := range ordered {
		op, ok := operators[s.entity]
		if !ok {
			if op, ok = operators["DEFAULT"]; !ok {
				op = fallback
			}
		}
		repl, err := op(s.entity, items[i].Text)
		if err != nil {
			return "", err
		}
		endIdx := min(s.end, last)
		last = s.start
		edits = append(edits, edit{start: s.start, end: endIdx, repl: repl})
		total += utf8.RuneCountInString(repl) - (endIdx - s.start)
	}

	out := make([]rune, 0, total)
	prev := 0
	for _, e := range slices.Backward(edits) {
		out = append(out, orig[prev:e.start]...)
		out = append(out, []rune(e.repl)...)
		prev = e.end
	}
	out = append(out, orig[prev:]...)
	return string(out), nil
}

func intersects(a, b *engineSpan) int {
	if a.end < b.start || b.end < a.start {
		return 0
	}
	return min(a.end, b.end) - max(a.start, b.start)
}

func hasConflict(a, b *engineSpan) bool {
	if a.start == b.start && a.end == b.end {
		return a.score <= b.score
	}
	return b.start <= a.start && b.end >= a.end
}

func allSpaces(rs []rune) bool {
	return len(rs) > 0 && !slices.ContainsFunc(rs, func(c rune) bool { return c != ' ' })
}

func removePtr(spans []*engineSpan, target *engineSpan) []*engineSpan {
	if i := slices.Index(spans, target); i >= 0 {
		return slices.Delete(spans, i, i+1)
	}
	return spans
}
