package anonymizer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// testdata/gen_golden.py records these cases from presidio_anonymizer with the same deterministic operators.
var (
	hexOperator    Operator = func(_, span string) (string, error) { return "<" + hex.EncodeToString([]byte(span)) + ">", nil }
	revealOperator Operator = func(_, span string) (string, error) { return "R(" + span + ")", nil }
)

func TestEnginePresidioParity(t *testing.T) {
	raw, err := os.ReadFile("../testdata/anonymize_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	type golden struct {
		Name, Text, Expected string
		Results              []Result
	}
	var g struct{ Anonymize, Deanonymize []golden }
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Anonymize) == 0 || len(g.Deanonymize) == 0 {
		t.Fatalf("empty golden: %d anonymize, %d deanonymize", len(g.Anonymize), len(g.Deanonymize))
	}
	for _, tc := range g.Anonymize {
		got, err := Anonymize(tc.Text, tc.Results, map[string]Operator{"DEFAULT": hexOperator})
		if err != nil || got != tc.Expected {
			t.Fatalf("anonymize %s: got %q, %v, want %q", tc.Name, got, err, tc.Expected)
		}
	}
	for _, tc := range g.Deanonymize {
		got, err := Deanonymize(tc.Text, tc.Results, map[string]Operator{"DEFAULT": revealOperator})
		if err != nil || got != tc.Expected {
			t.Fatalf("deanonymize %s: got %q, %v, want %q", tc.Name, got, err, tc.Expected)
		}
	}
}

func TestOperators(t *testing.T) {
	text := "Anna pays with 4111111111111111 from jane@example.com"
	results := []Result{
		{Entity: "PERSON", Start: 0, End: 4, Score: 0.85},
		{Entity: "CREDIT_CARD", Start: 15, End: 31, Score: 1},
		{Entity: "EMAIL_ADDRESS", Start: 37, End: 53, Score: 1},
	}
	got, err := Anonymize(text, results, map[string]Operator{"CREDIT_CARD": Mask('*', 12, false), "EMAIL_ADDRESS": Redact()})
	if err != nil {
		t.Fatal(err)
	}
	if want := "<PERSON> pays with ************1111 from "; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	got, err = Anonymize(text, results[:1], map[string]Operator{"DEFAULT": Hash(), "CREDIT_CARD": Replace("[card]")})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("Anna"))
	if want := hex.EncodeToString(sum[:]) + " pays with 4111111111111111 from jane@example.com"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, want := must(Mask('_', 9, true)("", "Anna")), "____"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	got, err = Anonymize(text, results, map[string]Operator{"DEFAULT": Keep()})
	if err != nil {
		t.Fatal(err)
	}
	if want := text; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	custom := func(entity, span string) (string, error) { return strings.ToLower(entity) + ":" + span, nil }
	got, err = Anonymize(text, results[1:2], map[string]Operator{"CREDIT_CARD": custom})
	if err != nil {
		t.Fatal(err)
	}
	if want := "Anna pays with credit_card:4111111111111111 from jane@example.com"; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	boom := errors.New("boom")
	_, err = Anonymize(text, results, map[string]Operator{"DEFAULT": func(string, string) (string, error) { return "", boom }})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want %v", err, boom)
	}
}

func TestWithPrepare(t *testing.T) {
	text := "Anna  Anna pays 4111111111111111"
	results := []Result{
		{Entity: "PERSON", Start: 0, End: 4, Score: 0.85},
		{Entity: "PERSON", Start: 6, End: 10, Score: 0.85},
		{Entity: "CREDIT_CARD", Start: 16, End: 32, Score: 1},
		{Entity: "PHONE_NUMBER", Start: 20, End: 30, Score: 0.4},
	}
	var got []Span
	_, err := Anonymize(text, results, map[string]Operator{"DEFAULT": Keep()}, WithPrepare(func(spans []Span) error {
		got = spans
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := []Span{{Entity: "CREDIT_CARD", Text: "4111111111111111"}, {Entity: "PERSON", Text: "Anna  Anna"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	boom := errors.New("boom")
	_, err = Deanonymize(text, results, nil, WithPrepare(func([]Span) error { return boom }))
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want %v", err, boom)
	}
}

func must(s string, err error) string {
	if err != nil {
		panic(err)
	}
	return s
}

func FuzzAnonymize(f *testing.F) {
	f.Add("card ", "4111", " end")
	f.Add("", "user@example.com", "")
	f.Add("名前: ", "山田 太郎", " 🎉")
	f.Add("é ", "\U0001F600x", "\u200d")
	f.Fuzz(func(t *testing.T, prefix, secret, suffix string) {
		if secret == "" || !utf8.ValidString(prefix) || !utf8.ValidString(secret) || !utf8.ValidString(suffix) {
			t.Skip()
		}
		start := utf8.RuneCountInString(prefix)
		results := []Result{{Entity: "X", Start: start, End: start + utf8.RuneCountInString(secret), Score: 0.9}}
		got, err := Anonymize(prefix+secret+suffix, results, map[string]Operator{"DEFAULT": hexOperator})
		if err != nil {
			t.Fatal(err)
		}
		tagged := "<" + hex.EncodeToString([]byte(secret)) + ">"
		if want := prefix + tagged + suffix; got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
		results[0].End = start + utf8.RuneCountInString(tagged)
		back, err := Deanonymize(got, results, map[string]Operator{"X": func(_, span string) (string, error) {
			b, err := hex.DecodeString(strings.Trim(span, "<>"))
			return string(b), err
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := back, prefix+secret+suffix; got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func BenchmarkAnonymize(b *testing.B) {
	text := "Customer called about card 4111111111111111 last Tuesday and asked us to mail jane.doe@example.com."
	var results []Result
	for _, s := range []string{"4111111111111111", "last Tuesday", "jane.doe@example.com"} {
		i := strings.Index(text, s)
		results = append(results, Result{Entity: "X", Start: i, End: i + len(s), Score: 0.9})
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Anonymize(text, results, map[string]Operator{"DEFAULT": Hash()}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestEncryptDecryptPresidioParity(t *testing.T) {
	raw, err := os.ReadFile("../testdata/crypto_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Key, Plain, Python, Go string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty crypto golden")
	}
	for _, tc := range cases {
		dec := Decrypt([]byte(tc.Key))
		if got, want := must(dec("", tc.Python)), tc.Plain; got != want {
			t.Fatalf("python ciphertext, key %d bytes: got %v, want %v", len(tc.Key), got, want)
		}
		if got, want := must(dec("", tc.Go)), tc.Plain; got != want {
			t.Fatalf("go ciphertext, key %d bytes: got %v, want %v", len(tc.Key), got, want)
		}
		ct := must(Encrypt([]byte(tc.Key))("", tc.Plain))
		if again := must(Encrypt([]byte(tc.Key))("", tc.Plain)); again == ct {
			t.Fatalf("random IV: got %v twice", ct)
		}
		if got, want := must(dec("", ct)), tc.Plain; got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	key := []byte(cases[0].Key)
	text := "Anna pays"
	results := []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.85}}
	enc, err := Anonymize(text, results, map[string]Operator{"PERSON": Encrypt(key)})
	if err != nil {
		t.Fatal(err)
	}
	results[0].End = len(enc) - len(" pays")
	got, err := Deanonymize(enc, results, map[string]Operator{"PERSON": Decrypt(key)})
	if err != nil {
		t.Fatal(err)
	}
	if want := text; got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	_, err = Encrypt([]byte("short"))("", "x")
	if err == nil {
		t.Fatal("got nil error, want an error")
	}
	_, err = Decrypt(key)("", "not base64!")
	if err == nil {
		t.Fatal("got nil error, want an error")
	}
	_, err = Decrypt(key)("", "AAAA")
	if err == nil {
		t.Fatal("got nil error, want an error")
	}
}

func TestAnonymizeFields(t *testing.T) {
	records := []map[string]any{
		{"id": 1, "mail": "ann@example.com", "user": map[string]any{"cards": []any{"4111 1111 1111 1111", 7}}},
		{"mail": "bob@example.com"},
	}
	fields := map[string]string{"mail": "EMAIL_ADDRESS", "user.cards": "CREDIT_CARD"}
	if err := AnonymizeFields(records, fields, map[string]Operator{"CREDIT_CARD": Mask('*', 12, false)}); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(records)
	want := `[{"id":1,"mail":"\u003cEMAIL_ADDRESS\u003e","user":{"cards":["************11 1111","*"]}},{"mail":"\u003cEMAIL_ADDRESS\u003e"}]`
	if string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}
