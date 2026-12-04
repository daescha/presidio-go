package eval

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.NoError(t, err)
	a, err := analyzer.New(analyzer.WithLanguages("en", "de", "es", "fr", "it", "nl", "sv"), analyzer.WithRegistry(registry))
	require.NoError(t, err)
	baseline := map[string]map[string]score{}
	if raw, err := os.ReadFile(baselineFile); err == nil {
		require.NoError(t, json.Unmarshal(raw, &baseline))
	}
	for name, path := range datasets() {
		docs, err := Load(path)
		require.NoError(t, err)
		rep, err := Run(context.Background(), a, docs)
		require.NoError(t, err)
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
			assert.GreaterOrEqual(t, got[e].Recall, want.Recall-0.005, "%s %s recall", name, e)
			assert.GreaterOrEqual(t, got[e].Precision, want.Precision-0.005, "%s %s precision", name, e)
		}
	}
	if *update {
		raw, err := json.MarshalIndent(baseline, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(baselineFile, append(raw, '\n'), 0o644))
	}
}
