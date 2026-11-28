package anonymizer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// testdata/gen_golden.py records these cases from presidio_anonymizer with the same deterministic operators.
var (
	hexOperator    Operator = func(_, span string) (string, error) { return "<" + hex.EncodeToString([]byte(span)) + ">", nil }
	revealOperator Operator = func(_, span string) (string, error) { return "R(" + span + ")", nil }
)

func TestEnginePresidioParity(t *testing.T) {
	raw, err := os.ReadFile("../testdata/anonymize_golden.json")
	require.NoError(t, err)
	type golden struct {
		Name, Text, Expected string
		Results              []Result
	}
	var g struct{ Anonymize, Deanonymize []golden }
	require.NoError(t, json.Unmarshal(raw, &g))
	require.NotEmpty(t, g.Anonymize)
	require.NotEmpty(t, g.Deanonymize)
	for _, tc := range g.Anonymize {
		got, err := Anonymize(tc.Text, tc.Results, map[string]Operator{"DEFAULT": hexOperator})
		require.NoError(t, err)
		require.Equal(t, tc.Expected, got, "anonymize %s", tc.Name)
	}
	for _, tc := range g.Deanonymize {
		got, err := Deanonymize(tc.Text, tc.Results, map[string]Operator{"DEFAULT": revealOperator})
		require.NoError(t, err)
		require.Equal(t, tc.Expected, got, "deanonymize %s", tc.Name)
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
	require.NoError(t, err)
	require.Equal(t, "<PERSON> pays with ************1111 from ", got)

	got, err = Anonymize(text, results[:1], map[string]Operator{"DEFAULT": Hash(), "CREDIT_CARD": Replace("[card]")})
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("Anna"))
	require.Equal(t, hex.EncodeToString(sum[:])+" pays with 4111111111111111 from jane@example.com", got)
	require.Equal(t, "____", must(Mask('_', 9, true)("", "Anna")))

	got, err = Anonymize(text, results, map[string]Operator{"DEFAULT": Keep()})
	require.NoError(t, err)
	require.Equal(t, text, got)

	custom := func(entity, span string) (string, error) { return strings.ToLower(entity) + ":" + span, nil }
	got, err = Anonymize(text, results[1:2], map[string]Operator{"CREDIT_CARD": custom})
	require.NoError(t, err)
	require.Equal(t, "Anna pays with credit_card:4111111111111111 from jane@example.com", got)

	boom := errors.New("boom")
	_, err = Anonymize(text, results, map[string]Operator{"DEFAULT": func(string, string) (string, error) { return "", boom }})
	require.ErrorIs(t, err, boom)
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
		require.NoError(t, err)
		tagged := "<" + hex.EncodeToString([]byte(secret)) + ">"
		require.Equal(t, prefix+tagged+suffix, got)
		results[0].End = start + utf8.RuneCountInString(tagged)
		back, err := Deanonymize(got, results, map[string]Operator{"X": func(_, span string) (string, error) {
			b, err := hex.DecodeString(strings.Trim(span, "<>"))
			return string(b), err
		}})
		require.NoError(t, err)
		require.Equal(t, prefix+secret+suffix, back)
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
	require.NoError(t, err)
	var cases []struct{ Key, Plain, Python, Go string }
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.NotEmpty(t, cases)
	for _, tc := range cases {
		dec := Decrypt([]byte(tc.Key))
		require.Equal(t, tc.Plain, must(dec("", tc.Python)), "python ciphertext, key %d bytes", len(tc.Key))
		require.Equal(t, tc.Plain, must(dec("", tc.Go)), "go ciphertext, key %d bytes", len(tc.Key))
		ct := must(Encrypt([]byte(tc.Key))("", tc.Plain))
		require.NotEqual(t, ct, must(Encrypt([]byte(tc.Key))("", tc.Plain)), "random IV")
		require.Equal(t, tc.Plain, must(dec("", ct)))
	}

	key := []byte(cases[0].Key)
	text := "Anna pays"
	results := []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.85}}
	enc, err := Anonymize(text, results, map[string]Operator{"PERSON": Encrypt(key)})
	require.NoError(t, err)
	results[0].End = len(enc) - len(" pays")
	got, err := Deanonymize(enc, results, map[string]Operator{"PERSON": Decrypt(key)})
	require.NoError(t, err)
	require.Equal(t, text, got)

	_, err = Encrypt([]byte("short"))("", "x")
	require.Error(t, err)
	_, err = Decrypt(key)("", "not base64!")
	require.Error(t, err)
	_, err = Decrypt(key)("", "AAAA")
	require.Error(t, err)
}
