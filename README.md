# presidio-go

A Go port of [Microsoft Presidio](https://github.com/microsoft/presidio)'s pattern recognizers and anonymizer engine.
It finds PII such as credit cards, IBANs, emails, phone numbers and national IDs in text, then replaces, masks,
hashes or redacts it, in process and without Python.

## Parity with Presidio

- `recognizers/recognizers.json` holds the patterns, context words and lookup tables of Presidio's predefined recognizers,
  generated from a pinned Presidio release, plus Brazilian CPF and CNPJ, Dutch BSN, Russian INN and SNILS, Emirates ID and Saudi national ID, which Presidio lacks.
  Arabic-Indic and Persian digits match like ASCII digits.
- Each recognizer's checksum validation (Luhn, IBAN, national ID check digits and others) is ported to Go.
- Context enhancement follows Presidio's `LemmaContextAwareEnhancer` with a tokenizer that approximates spaCy's; Context words match a token's text or its spaCy lookup lemma (Spanish, Italian, and English without base forms). German tokens also match with umlauts folded (`Städte` matches `stadt`). Go boosts every case Presidio boosts and also catches lemmatizer misses such as `iban`→`ir`.
- Phone numbers use [nyaruka/phonenumbers](https://github.com/nyaruka/phonenumbers), a Go port of libphonenumber,
  as Presidio's `PhoneRecognizer` uses the Python port.
- The anonymizer engine resolves overlaps, merges whitespace-separated spans and replaces text exactly as
  `presidio_anonymizer` does.
- Golden tests compare results and scores with Presidio's Python output over a multilingual corpus (en, de, es).
  `testdata/analyzer_known_diffs_*.json` lists every result that differs.

Offsets count runes (Unicode code points), as Presidio does in Python.

Presidio's regexes use lookarounds and backreferences, which Go's `regexp` does not support.
The analyzer compiles them with [dlclark/regexp2](https://github.com/dlclark/regexp2).

Outside the module's scope:

- A REST server. Wrap `Analyzer` and `Anonymize` in the HTTP framework of your choice.
- A bundled NER model. The `ner/hugot` and `ner/hashner` sub-modules supply one, or see [NER](#ner).

## Usage

```go
import (
	"github.com/daescha/presidio-go/analyzer"
	"github.com/daescha/presidio-go/anonymizer"
)

a, err := analyzer.New(analyzer.WithLanguages("en"), analyzer.WithScoreThreshold(0.4))
if err != nil {
	return err
}
results, err := a.Analyze(ctx, "Call 212-555-0123 or mail jane@example.com", "en")
if err != nil {
	return err
}
text, err := anonymizer.Anonymize("Call 212-555-0123 or mail jane@example.com", results, map[string]anonymizer.Operator{
	"PHONE_NUMBER": anonymizer.Mask('*', 8, true),
	"DEFAULT":      anonymizer.Replace(""), // "<EMAIL_ADDRESS>"
})
```

- `analyzer.WithRegistry` takes a Presidio recognizer-registry YAML (`recognizer_registry.yaml`), including custom
  pattern recognizers, per-language context and `score_thresholds`. Without it, every predefined recognizer runs.
- `analyzer.WithEntities` limits the entity types; `Analyzer.Entities(language)` lists those the analyzer serves.
- `Analyze` takes per-call `analyzer.AllowList`, `analyzer.AllowListRegex` and `analyzer.DenyList(entity, words...)`, like Presidio's `allow_list` and deny-list recognizers.
- `analyzer.Explain()` sets `Result.Explanation`: recognizer, pattern, original and final score, the context word and validation, like Presidio's `return_decision_process`.
- `Analyzer.AnalyzeFields` maps each field of JSON-like records (nested keys joined by `.`) to its most common entity, and `anonymizer.AnonymizeFields` applies that entity's operator to whole values, like presidio-structured.
- `anonymizer.WithPrepare(fn)` passes every resolved span to `fn` before any operator runs, so operators can serve
  replacements fetched in one bulk call.
- Built-in operators: `Replace`, `Mask`, `Hash` (SHA-256), `Redact`, `Keep`, and `Encrypt`/`Decrypt`, which are
  byte-compatible with Presidio's AES-CBC `encrypt`/`decrypt`. Any `func(entity, text string) (string, error)`
  is an `Operator` too. `"DEFAULT"` applies to entity types without their own operator.
- `Deanonymize` applies operators to given spans without conflict resolution, as Presidio's `DeanonymizeEngine` does;
  pass `Decrypt(key)` to reverse `Encrypt(key)`.

## NER

The module ships no NER model. Plug one in (spaCy, GLiNER or transformers behind a service, say) by implementing
`analyzer.Recognizer` and passing it to `analyzer.WithRecognizers`:

```go
type Recognizer interface {
	Entities(language string) []string // e.g. PERSON, LOCATION, ORGANIZATION, NRP
	Context(language string) []string  // words that boost a nearby result, or nil
	Analyze(ctx context.Context, text, language string) ([]Result, error)
}

a, err := analyzer.New(analyzer.WithRecognizers(myNER))
```

`ner/hugot`'s `WithGLiNER` runs a GLiNER ONNX export, such as
[daescha/gliner_multi-v2.1-onnx](https://huggingface.co/daescha/gliner_multi-v2.1-onnx), exported with gliner 0.2.31.

Its results go through the same entity filter, context enhancement, score threshold and merge as the built-ins, and
`Analyzer.Entities` lists its entity types. Results from elsewhere can also be combined with `recognizers.Merge`.

`analyzer.WithEnsemble` goes beyond Presidio for NER output.
When two recognizers report overlapping spans of one entity, it raises their score by 0.1.
It drops an external result that overlaps a checksum-validated pattern of another entity.
It also repeats each external result at every whole-word occurrence of the same text.

`ner/hashner` runs spaCy CNN models through the [hashner](https://github.com/daescha/hashner) C library; build with
`-tags hashner` and cgo. These exports are distilled for PII from GLiNER labels and OpenPII:

| Language | Model |
|---|---|
| en, de, es | `daescha/hashner-{en,de,es}-pii`; `-small` without word vectors for en and de |
| fr, it, nl, sv | `daescha/hashner-{fr,it,nl,sv}-pii` |
| pt, pl, fi, tr, ru | `daescha/hashner-{pt,pl,fi,tr,ru}-pii` |
| zh | `daescha/hashner-zh-pii`, jieba tokens |

Any spaCy v3 CNN pipeline that hashner's `export.py` accepts also works. The models are on Hugging Face; each card
lists recall and precision on the Gretel and OpenPII eval sets.

`Merge` follows Presidio's `remove_duplicates`. A registry entry for an NER recognizer keeps its entities out of
`Analyzer.Entities`, so a caller sees which entities need an external model.

## Images

`imageredactor.Redact` follows Presidio's `ImageRedactorEngine`: it reads words with an `OCR`, analyzes their text and
fills the boxes of matched words. It returns the filled boxes too, for review. The `ocr/tesseract` module implements
`OCR` with Tesseract through gosseract; it needs cgo and `libtesseract` (`tesseract-devel`, `libtesseract-dev`).

The `dicomredactor` module follows `DicomImageRedactorEngine`: names and IDs from text tags join a `PERSON` deny list, and
the boxes found in each native frame take the frame's lowest pixel value. Compressed (encapsulated) pixel data returns an error.
`dicomredactor.Deidentify` applies the PS3.15 Basic Application Level Confidentiality Profile to the tags: it removes or empties
the listed attributes and private tags and maps UIDs to keyed `2.25` UIDs, so studies stay linked. `gen_profile.py` builds
the tag table from innolitics/dicom-standard.

```go
out, boxes, err := imageredactor.Redact(ctx, img, tesseract.OCR{Languages: []string{"eng"}}, a, "en", color.Black)
```

## Evaluation

`eval.Run` scores any `*analyzer.Analyzer`, NER recognizers included, against labelled documents and reports recall,
precision and analyze time per 1000 runes for each entity type.
`go test ./eval` fails when a score drops more than 0.005 below `testdata/eval_baseline.json`; `-update` rewrites it.
Gretel scores read low on precision for entities its labels often omit, such as emails and phone numbers.

- `testdata/eval_gretel.jsonl.gz`: 300 documents per language from Gretel's Apache-2.0 synthetic PII set.
- `testdata/eval_openpii.jsonl.gz`: 300 documents per language from the validation split of ai4privacy's CC-BY-4.0 openpii set.

```sh
uv run --with pyarrow==22.0.0 tools/gen/gen_eval.py gretel <dir of *_test-*.parquet> --out testdata/eval_gretel.jsonl.gz
uv run --with huggingface_hub hf download ai4privacy/pii-masking-openpii-1.5m data/validation.jsonl --repo-type dataset --local-dir <dir>
uv run tools/gen/gen_eval.py openpii <dir>/data/validation.jsonl --out testdata/eval_openpii.jsonl.gz
```

## Regenerating recognizers.json

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r tools/gen/requirements.txt
python tools/gen/gen_recognizers.py recognizers/recognizers.json
go test ./...
```

`tools/gen/requirements.txt` pins the Presidio release. CI regenerates the file and fails on any difference.
`testdata/gen_golden.py` records the anonymizer goldens the same way.
`testdata/gen_languages.py` records `analyzer_golden_languages.json` with spaCy small models for it, fi, pl and sv and a blank Turkish pipeline; install the models with `--with` wheels from `explosion/spacy-models` releases.

## License

MIT; see `LICENSE`. `NOTICE` credits Presidio, spaCy and libphonenumber.
