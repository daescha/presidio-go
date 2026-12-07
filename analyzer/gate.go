package analyzer

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	gateWord  = `\p{L}\p{M}\p{Nd}\p{Pc}\x{200C}\x{200D}`
	gateSpace = `\s\v\x{85}\x{1C}-\x{1F}\p{Z}`
)

// gateRegex translates a regexp2 pattern into an RE2 pattern that matches a superset of its matches, or returns nil.
func gateRegex(pattern string, ignoreCase, dotAll bool) *regexp.Regexp {
	var b strings.Builder
	for flag, on := range map[string]bool{"i": ignoreCase, "s": dotAll} {
		if on {
			b.WriteString("(?" + flag + ")")
		}
	}
	p := []rune(pattern)
	inClass := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p):
			i++
			e := p[i]
			switch {
			case e == 'd':
				b.WriteString(`\p{Nd}`)
			case e == 'w' && inClass:
				b.WriteString(gateWord)
			case e == 's' && inClass:
				b.WriteString(gateSpace)
			case inClass && (e == 'D' || e == 'W' || e == 'S'):
				if e != 'D' {
					return nil
				}
				b.WriteString(`\P{Nd}`)
			case e == 'b' && inClass:
				b.WriteString(`\x08`)
			case e == 'b' || e == 'B':
			case e == 'D':
				b.WriteString(`\P{Nd}`)
			case e == 'w':
				b.WriteString("[" + gateWord + "]")
			case e == 'W':
				b.WriteString("[^" + gateWord + "]")
			case e == 's':
				b.WriteString("[" + gateSpace + "]")
			case e == 'S':
				b.WriteString("[^" + gateSpace + "]")
			case e == 'A' || e == 'z':
				b.WriteString(`\` + string(e))
			case e == 'Z':
				b.WriteString(`(?m:$)`)
			case e == 'u' && i+4 < len(p):
				b.WriteString(`\x{` + string(p[i+1:i+5]) + `}`)
				i += 4
			case e == 'x' || e == 'p' || e == 'P' || strings.ContainsRune("ntrfva", e) || !unicode.IsLetter(e) && !unicode.IsDigit(e):
				b.WriteString(`\` + string(e))
			default:
				return nil
			}
		case inClass:
			switch {
			case c == ']':
				inClass = false
			case c == '[':
				b.WriteString(`\[`)
				continue
			case c == '-' && i+1 < len(p) && p[i+1] == '[':
				return nil
			}
			b.WriteRune(c)
		case c == '[':
			inClass = true
			b.WriteRune(c)
			if i+1 < len(p) && p[i+1] == '^' {
				b.WriteRune('^')
				i++
			}
			if i+1 < len(p) && p[i+1] == ']' {
				b.WriteString(`\]`)
				i++
			}
		case c == '^' || c == '$':
			b.WriteString("(?m:" + string(c) + ")")
		case c == '(' && i+1 < len(p) && p[i+1] == '?':
			rest := string(p[i+2:])
			switch {
			case strings.HasPrefix(rest, ":"), strings.HasPrefix(rest, ">"):
				b.WriteString("(?:")
				i += 2
			case strings.HasPrefix(rest, "="), strings.HasPrefix(rest, "!"), strings.HasPrefix(rest, "<="), strings.HasPrefix(rest, "<!"):
				end := groupEnd(p, i)
				if end < 0 {
					return nil
				}
				i = end
			case strings.HasPrefix(rest, "<"), strings.HasPrefix(rest, "P<"):
				k := strings.IndexByte(rest, '>')
				if k < 0 {
					return nil
				}
				b.WriteString("(?:")
				i += 2 + utf8.RuneCountInString(rest[:k])
			default:
				k := strings.IndexAny(rest, ":)")
				if k < 0 || strings.Trim(rest[:k], "-ims") != "" {
					return nil
				}
				b.WriteString("(?" + rest[:k+1])
				i += 2 + k
			}
		default:
			b.WriteRune(c)
		}
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

// groupEnd returns the index of the parenthesis closing the group opened at p[start].
func groupEnd(p []rune, start int) int {
	depth, inClass := 0, false
	for i := start; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\':
			i++
		case inClass:
			inClass = c != ']'
		case c == '[':
			inClass = true
			if i+1 < len(p) && p[i+1] == ']' {
				i++
			}
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// textIndex maps between rune and byte offsets of one text; ascii texts need no tables.
type textIndex struct {
	text       string
	runes      []rune
	byteAt     []int
	runeAt     []int32
	ascii      bool
	foldUnsafe bool
	explain    bool
}

func newTextIndex(text string) *textIndex {
	t := &textIndex{text: text, runes: []rune(text), ascii: true}
	for _, r := range t.runes {
		if r >= utf8.RuneSelf {
			t.ascii = false
			break
		}
	}
	if t.ascii {
		return t
	}
	t.byteAt = make([]int, 0, len(t.runes)+1)
	t.runeAt = make([]int32, len(text)+1)
	for b, r := range text {
		t.runeAt[b] = int32(len(t.byteAt))
		t.byteAt = append(t.byteAt, b)
		// RE2 folds case by orbits; regexp2 lowercases, which also joins runes such as U+0130 with i
		if l := unicode.ToLower(r); l != r && !sameFold(r, l) {
			t.foldUnsafe = true
		}
	}
	t.runeAt[len(text)] = int32(len(t.runes))
	t.byteAt = append(t.byteAt, len(text))
	return t
}

func sameFold(r, l rune) bool {
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f == l {
			return true
		}
	}
	return false
}

// next returns the first rune offset at or after from where gate matches, or -1.
func (t *textIndex) next(gate *regexp.Regexp, from int) int {
	b := from
	if !t.ascii {
		b = t.byteAt[from]
	}
	loc := gate.FindStringIndex(t.text[b:])
	if loc == nil {
		return -1
	}
	if t.ascii {
		return b + loc[0]
	}
	return int(t.runeAt[b+loc[0]])
}
