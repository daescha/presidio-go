package analyzer

import (
	"context"
	"fmt"
	"strings"
)

// AnalyzeFields follows presidio-structured: it maps each field, nested keys joined by ".", to its most common entity.
func (a *Analyzer) AnalyzeFields(ctx context.Context, records []map[string]any, language string, opts ...CallOption) (map[string]string, error) {
	counts := map[string]map[string]int{}
	var walk func(path string, v any) error
	walk = func(path string, v any) error {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				if err := walk(strings.TrimPrefix(path+"."+k, "."), child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range v {
				if err := walk(path, child); err != nil {
					return err
				}
			}
		case nil:
		default:
			results, err := a.Analyze(ctx, fmt.Sprint(v), language, opts...)
			if err != nil {
				return err
			}
			for _, r := range results {
				if counts[path] == nil {
					counts[path] = map[string]int{}
				}
				counts[path][r.Entity]++
			}
		}
		return nil
	}
	for _, r := range records {
		if err := walk("", r); err != nil {
			return nil, err
		}
	}
	fields := map[string]string{}
	for path, byEntity := range counts {
		for entity, n := range byEntity {
			if best := fields[path]; n > byEntity[best] || n == byEntity[best] && entity < best {
				fields[path] = entity
			}
		}
	}
	return fields, nil
}
