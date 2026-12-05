package eval

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/daescha/presidio-go/analyzer"
)

var update = flag.Bool("update", false, "rewrite testdata/eval_baseline.json")

const baselineFile = "../testdata/eval_baseline.json"

type score struct {
	Recall    float64 `json:"recall"`
	Precision float64 `json:"precision"`
}

func datasets() map[string]string {
	sets := map[string]string{"gretel": "../testdata/eval_gretel.jsonl.gz", "openpii": "../testdata/eval_openpii.jsonl.gz"}
	if p := os.Getenv("PRESIDIO_EVAL_AI4PRIVACY"); p != "" {
		sets["ai4privacy"] = p
	}
	return sets
}

func TestRecallDoesNotRegress(t *testing.T) {
	registry, err := os.ReadFile("../testdata/registry/precision.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := analyzer.New(analyzer.WithLanguages("en", "de", "es", "fr", "it", "nl", "sv"), analyzer.WithRegistry(registry))
	if err != nil {
		t.Fatal(err)
	}
	baseline := map[string]map[string]score{}
	if raw, err := os.ReadFile(baselineFile); err == nil {
		if err := json.Unmarshal(raw, &baseline); err != nil {
			t.Fatal(err)
		}
	}
	for name, path := range datasets() {
		docs, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Run(context.Background(), a, docs)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s\n%s", name, rep)
		got := map[string]score{}
		for e, c := range rep.Entities {
			got[e] = score{Recall: c.Recall(), Precision: c.Precision()}
		}
		if *update {
			baseline[name] = got
			continue
		}
		for e, want := range baseline[name] {
			if got[e].Recall < want.Recall-0.005 {
				t.Errorf("%s %s recall: got %v, want >= %v", name, e, got[e].Recall, want.Recall-0.005)
			}
			if got[e].Precision < want.Precision-0.005 {
				t.Errorf("%s %s precision: got %v, want >= %v", name, e, got[e].Precision, want.Precision-0.005)
			}
		}
	}
	if *update {
		raw, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(baselineFile, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
