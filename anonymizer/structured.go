package anonymizer

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// AnonymizeFields replaces each value of a field named as AnalyzeFields names it with its entity's operator.
func AnonymizeFields(records []map[string]any, fields map[string]string, operators map[string]Operator) error {
	var walk func(path string, v any) (any, error)
	walk = func(path string, v any) (any, error) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				out, err := walk(strings.TrimPrefix(path+"."+k, "."), child)
				if err != nil {
					return nil, err
				}
				v[k] = out
			}
			return v, nil
		case []any:
			for i, child := range v {
				out, err := walk(path, child)
				if err != nil {
					return nil, err
				}
				v[i] = out
			}
			return v, nil
		case nil:
			return v, nil
		}
		entity, ok := fields[path]
		if !ok {
			return v, nil
		}
		text := fmt.Sprint(v)
		return Anonymize(text, []Result{{Entity: entity, End: utf8.RuneCountInString(text), Score: 1}}, operators)
	}
	for _, r := range records {
		if _, err := walk("", r); err != nil {
			return err
		}
	}
	return nil
}
