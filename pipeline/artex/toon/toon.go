// Package toon implements a lightweight Token-Oriented Object Notation (TOON)
// encoder tailored for LLM tool recall outputs (tabular database rows).
//
// Spec reference: https://github.com/toon-format/toon
//   count: 2
//   assets[2]{id,type,domain,status_code}:
//     1,service,example.com,200
//     2,endpoint,example.com,401
package toon

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// KV is an ordered top-level key-value header entry.
type KV struct {
	Key   string
	Value any
}

// TableBlock represents a named tabular array in TOON format.
type TableBlock struct {
	Name    string
	Columns []string
	Rows    [][]any
}

// Quote formats a string scalar according to TOON quoting rules.
func Quote(s string) string {
	if !needsQuotes(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func needsQuotes(s string) bool {
	if s == "" {
		return true
	}
	if s == "true" || s == "false" || s == "null" {
		return true
	}
	first, _ := utf8.DecodeRuneInString(s)
	last, _ := utf8.DecodeLastRuneInString(s)
	if unicode.IsSpace(first) || unicode.IsSpace(last) || first == '-' {
		return true
	}
	if looksNumeric(s) {
		return true
	}
	for _, r := range s {
		switch r {
		case ',', ':', '"', '\\', '[', ']', '{', '}', '\n', '\r', '\t':
			return true
		}
		if r < 0x20 {
			return true
		}
	}
	return false
}

func looksNumeric(s string) bool {
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	return false
}

// FormatCell encodes any scalar cell value for a TOON row or key-value line.
func FormatCell(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		if x == "" {
			return ""
		}
		return Quote(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []string:
		if len(x) == 0 {
			return ""
		}
		return Quote(strings.Join(x, "|"))
	case []int64:
		if len(x) == 0 {
			return ""
		}
		parts := make([]string, len(x))
		for i, n := range x {
			parts[i] = strconv.FormatInt(n, 10)
		}
		return Quote(strings.Join(parts, "|"))
	default:
		return Quote(fmt.Sprint(v))
	}
}

// Clip collapses whitespace/newlines to single spaces and truncates at maxRunes.
func Clip(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes <= 0 {
		return s
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "…"
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) == ""
	case []string:
		return len(x) == 0
	case []int64:
		return len(x) == 0
	case bool:
		return !x
	default:
		return false
	}
}

// CompactTable builds a TableBlock from ordered candidate columns and row maps,
// automatically pruning columns that are empty across every row (except cols in alwaysKeep).
func CompactTable(name string, candidateCols []string, rows []map[string]any, alwaysKeep ...string) TableBlock {
	keepSet := make(map[string]bool, len(alwaysKeep))
	for _, k := range alwaysKeep {
		keepSet[k] = true
	}
	activeCols := make([]string, 0, len(candidateCols))
	for _, col := range candidateCols {
		if keepSet[col] {
			activeCols = append(activeCols, col)
			continue
		}
		hasVal := false
		for _, row := range rows {
			if v, ok := row[col]; ok && !isEmptyValue(v) {
				hasVal = true
				break
			}
		}
		if hasVal {
			activeCols = append(activeCols, col)
		}
	}
	matrix := make([][]any, len(rows))
	for i, row := range rows {
		r := make([]any, len(activeCols))
		for j, col := range activeCols {
			r[j] = row[col]
		}
		matrix[i] = r
	}
	return TableBlock{
		Name:    name,
		Columns: activeCols,
		Rows:    matrix,
	}
}

// Encode renders optional scalar header fields and one or more TOON table blocks.
func Encode(headers []KV, tables ...TableBlock) string {
	var b strings.Builder
	for _, h := range headers {
		b.WriteString(h.Key)
		b.WriteString(": ")
		if h.Value == nil {
			b.WriteString("null")
		} else {
			b.WriteString(FormatCell(h.Value))
		}
		b.WriteByte('\n')
	}
	for _, tbl := range tables {
		if len(tbl.Rows) == 0 {
			b.WriteString(tbl.Name)
			b.WriteString("[0]:\n")
			continue
		}
		b.WriteString(tbl.Name)
		b.WriteByte('[')
		b.WriteString(strconv.Itoa(len(tbl.Rows)))
		b.WriteString("]{")
		b.WriteString(strings.Join(tbl.Columns, ","))
		b.WriteString("}:\n")
		for _, row := range tbl.Rows {
			b.WriteString("  ")
			for i, cell := range row {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(FormatCell(cell))
			}
			b.WriteByte('\n')
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
