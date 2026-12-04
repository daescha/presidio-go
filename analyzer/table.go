package analyzer

import (
	"strings"
	"unicode"
)

type tableCell struct {
	start, end int
	header     string
}

// tableSeps marks the separator runes of one line for pipe, tab, quoted CSV and OCR column-gap rows.
var tableSeps = []func(line []rune) []bool{
	func(line []rune) []bool { return mark(line, func(i int, _ bool) bool { return line[i] == '|' }) },
	func(line []rune) []bool { return mark(line, func(i int, _ bool) bool { return line[i] == '\t' }) },
	func(line []rune) []bool {
		return mark(line, func(i int, quoted bool) bool { return line[i] == ',' && !quoted })
	},
	func(line []rune) []bool {
		return mark(line, func(i int, _ bool) bool {
			return line[i] == ' ' && (i > 0 && line[i-1] == ' ' || i+1 < len(line) && line[i+1] == ' ')
		})
	},
}

func mark(line []rune, sep func(i int, quoted bool) bool) []bool {
	out := make([]bool, len(line))
	quoted := false
	for i, c := range line {
		quoted = quoted != (c == '"')
		out[i] = sep(i, quoted)
	}
	return out
}

type tableRow struct {
	kind, start int
	cells       [][2]int
}

func splitRow(line []rune, start int) tableRow {
	for kind, seps := range tableSeps {
		sep := seps(line)
		var cells [][2]int
		for i := 0; i <= len(line); {
			j := i
			for j < len(line) && !sep[j] {
				j++
			}
			cells = append(cells, [2]int{start + i, start + j})
			for i = j; i < len(line) && sep[i]; i++ {
			}
			if i == j {
				i++
			}
		}
		if len(cells) >= 3 || kind < 2 && len(cells) == 2 {
			return tableRow{kind: kind, start: start, cells: cells}
		}
	}
	return tableRow{kind: -1, start: start}
}

// splitTables turns separators of two or more alike rows into newlines, keeping rune offsets, and maps cells to headers.
func splitTables(text string) (string, []tableCell) {
	runes := []rune(text)
	out := []rune(text)
	var rows []tableRow
	for start := 0; start <= len(runes); {
		end := start
		for end < len(runes) && runes[end] != '\n' {
			end++
		}
		rows = append(rows, splitRow(runes[start:end], start))
		start = end + 1
	}
	var cells []tableCell
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[i].kind >= 0 && rows[j].kind == rows[i].kind && len(rows[j].cells) == len(rows[i].cells) {
			j++
		}
		if j-i >= 2 {
			for r, row := range rows[i:j] {
				for c, cell := range row.cells {
					for k := cell[1]; c+1 < len(row.cells) && k < row.cells[c+1][0]; k++ {
						out[k] = '\n'
					}
					if r > 0 {
						h := rows[i].cells[c]
						cells = append(cells, tableCell{cell[0], cell[1], strings.TrimFunc(string(runes[h[0]:h[1]]), func(c rune) bool { return unicode.IsSpace(c) || c == '"' })})
					}
				}
			}
		}
		i = j
	}
	return string(out), cells
}
