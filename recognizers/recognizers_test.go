package recognizers

import (
	"reflect"
	"testing"
)

func TestMerge(t *testing.T) {
	ner := []Result{{Entity: "PERSON", Start: 0, End: 4, Score: 0.85}, {Entity: "EMAIL_ADDRESS", Start: 9, End: 12, Score: 0.5}}
	pattern := []Result{{Entity: "EMAIL_ADDRESS", Start: 8, End: 20, Score: 1}, {Entity: "URL", Start: 0, End: 1, Score: 0}}
	if got, want := Merge(pattern, ner), []Result{pattern[0], ner[0]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
