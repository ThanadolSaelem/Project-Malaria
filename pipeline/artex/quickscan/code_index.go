package quickscan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CodeSymbol represents a discovered function/method/handler in a source repository.
type CodeSymbol struct {
	Name      string         `json:"name"`
	File      string         `json:"file"`
	Line      int            `json:"line"`
	EndLine   int            `json:"end_line"`
	Language  string         `json:"language"`
	Calls     []string       `json:"calls,omitempty"`
	Sinks     []string       `json:"sinks,omitempty"`
	SinkLines map[string]int `json:"sink_lines,omitempty"`
	Sanitized bool           `json:"sanitized"`
}

// CodeRoute represents an HTTP/API route handler mapped to its implementing symbol.
type CodeRoute struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Handler string `json:"handler"`
}

// SinkTrace captures a cross-file or intra-file call path from an HTTP route / entrypoint to a dangerous sink.
type SinkTrace struct {
	Route      string   `json:"route,omitempty"`
	CallChain  []string `json:"call_chain"`
	SinkKind   string   `json:"sink_kind"`
	SinkFile   string   `json:"sink_file"`
	SinkLine   int      `json:"sink_line"`
	Sanitized  bool     `json:"sanitized"`
	Confidence int      `json:"confidence"`
}

// VariantCandidate identifies a sibling function/location sharing the same sink pattern as a confirmed finding.
type VariantCandidate struct {
	SinkKind  string `json:"sink_kind"`
	Symbol    string `json:"symbol"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Reason    string `json:"reason"`
	Sanitized bool   `json:"sanitized"`
}

// CodeIndex holds an offline per-repository symbol, call-graph, route, and sink index
// enabling callers_of, callees_of, routes, trace_to_sink, and variant hunting.
type CodeIndex struct {
	RootDir      string                  `json:"root_dir"`
	FilesIndexed int                     `json:"files_indexed"`
	Symbols      []CodeSymbol            `json:"symbols"`
	Routes       []CodeRoute             `json:"routes"`
	Traces       []SinkTrace             `json:"traces"`
	Variants     []VariantCandidate      `json:"variants,omitempty"`
	byName       map[string][]CodeSymbol // internal lookup
	callersMap   map[string][]string     // callee -> callers
}

var (
	reFuncPy   = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	reFuncJS   = regexp.MustCompile(`(?:^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)`)
	reFuncGo   = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	reFuncJava = regexp.MustCompile(`^\s*(?:public|private|protected)?\s*(?:static\s+)?[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{`)
	reFuncPHP  = regexp.MustCompile(`^\s*(?:public|private|protected)?\s*(?:static\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

	reCallIdent = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{2,40})\s*\(`)

	reRouteExpress = regexp.MustCompile(`(?i)\b(?:app|router)\.(get|post|put|delete|patch|all|use)\s*\(\s*["']([^"']+)["'](?:\s*,\s*([A-Za-z_][A-Za-z0-9_.$]*))?`)
	reRoutePy      = regexp.MustCompile(`(?i)@(?:app|router|bp)\.(get|post|put|delete|patch|route)\s*\(\s*["']([^"']+)["']`)
	reRouteGo      = regexp.MustCompile(`HandleFunc\s*\(\s*["']([^"']+)["']\s*,\s*([A-Za-z0-9_.]+)`)
	reRouteSpring  = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']`)

	indexSinkMatchers = []struct {
		Kind string
		Re   *regexp.Regexp
	}{
		{"sql-injection", regexp.MustCompile(`(?i)\b(?:cursor\.execute|db\.query|db\.exec|sequelize\.query|queryraw|rawquery)\s*\(`)},
		{"command-injection", regexp.MustCompile(`(?i)\b(?:os\.system|subprocess\.(?:popen|call|run|check_output)|exec\.command|child_process\.(?:exec|execsync|spawn|spawnsync)|(?:cp|proc|shell)\.(?:exec|execsync)|execsync|runtime\.getruntime\(\)\.exec|shell_exec|passthru)\s*\(`)},
		{"path-traversal", regexp.MustCompile(`(?i)\b(?:os\.readfile|os\.open|fs\.readfilesync|fs\.readfile|sendfile|file_get_contents)\s*\(`)},
		{"ssrf", regexp.MustCompile(`(?i)\b(?:requests\.(?:get|post)|urllib\.request\.urlopen|http\.get|axios\.(?:get|post)|curl_exec)\s*\(`)},
		{"xss", regexp.MustCompile(`(?i)(?:innerhtml\s*=|dangerouslysetinnerhtml|document\.write\s*\(|res\.send\s*\(\s*["']<)`)},
		{"unsafe-deserialization", regexp.MustCompile(`(?i)\b(?:pickle\.loads?|yaml\.load|unserialize|marshal\.loads|objectinputstream)\b`)},
	}

	reIndexSanitizer = regexp.MustCompile(`(?i)(?:filepath\.clean|filepath\.base|html\.escape|escapehtml|dompurify|preparedstatement|parameterized|\$\d|\?\s*,|yaml\.safe_load|allowlist|whitelist|shlex\.quote|url\.parse)`)

	callKeywords = map[string]bool{
		"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
		"func": true, "function": true, "def": true, "class": true, "new": true, "sizeof": true,
		"len": true, "append": true, "make": true, "print": true, "printf": true, "println": true,
		"string": true, "int": true, "bool": true, "error": true, "fmt": true, "log": true,
	}
)

// BuildCodeIndex scans source files under rootDir (up to 600 files) and constructs an offline
// call graph, HTTP route table, cross-file route-to-sink traces, and variant candidates.
func BuildCodeIndex(rootDir string, files []string) *CodeIndex {
	idx := &CodeIndex{
		RootDir:    rootDir,
		byName:     map[string][]CodeSymbol{},
		callersMap: map[string][]string{},
	}
	if len(files) == 0 && rootDir != "" {
		_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := strings.ToLower(d.Name())
				if name == ".git" || name == "node_modules" || name == "vendor" || name == "dist" || name == "build" || name == ".next" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			if len(files) < 600 {
				files = append(files, path)
			}
			return nil
		})
	}

	limit := len(files)
	if limit > 600 {
		limit = 600
	}

	for _, fpath := range files[:limit] {
		fullPath := fpath
		if rootDir != "" && !filepath.IsAbs(fullPath) {
			fullPath = filepath.Join(rootDir, fullPath)
		}
		lang := detectIndexLang(fullPath)
		if lang == "" {
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
			continue
		}
		idx.FilesIndexed++
		rel := fullPath
		if rootDir != "" {
			if r, rerr := filepath.Rel(rootDir, fullPath); rerr == nil {
				rel = filepath.ToSlash(r)
			}
		}
		lines := strings.Split(string(raw), "\n")
		fileSyms := extractFileSymbols(rel, lang, lines)
		fileRoutes := extractFileRoutes(rel, lang, lines, fileSyms)
		idx.Symbols = append(idx.Symbols, fileSyms...)
		idx.Routes = append(idx.Routes, fileRoutes...)
	}

	for _, sym := range idx.Symbols {
		idx.byName[sym.Name] = append(idx.byName[sym.Name], sym)
	}
	for _, sym := range idx.Symbols {
		for _, callee := range sym.Calls {
			if _, known := idx.byName[callee]; known && callee != sym.Name {
				idx.callersMap[callee] = appendUnique(idx.callersMap[callee], sym.Name)
			}
		}
	}

	idx.Traces = idx.TraceRoutesToSinks(3, 40)
	idx.Variants = idx.FindVariants("", 30)
	return idx
}

func detectIndexLang(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".go":
		return "go"
	case ".java":
		return "java"
	case ".php":
		return "php"
	default:
		return ""
	}
}

func extractFileSymbols(rel, lang string, lines []string) []CodeSymbol {
	var syms []CodeSymbol
	var cur *CodeSymbol

	flush := func(endLine int) {
		if cur != nil {
			cur.EndLine = endLine
			syms = append(syms, *cur)
			cur = nil
		}
	}

	for i, line := range lines {
		ln := i + 1
		var fnName string
		switch lang {
		case "python":
			if m := reFuncPy.FindStringSubmatch(line); len(m) >= 2 {
				fnName = m[1]
			}
		case "javascript", "typescript":
			if m := reFuncJS.FindStringSubmatch(line); len(m) >= 3 {
				if m[1] != "" {
					fnName = m[1]
				} else {
					fnName = m[2]
				}
			} else if rm := reRouteExpress.FindStringSubmatch(line); len(rm) >= 3 {
				// Inline Express/Fastify/Koa route handler (anonymous arrow or inline function)
				fnName = fmt.Sprintf("route_%s_%d", strings.ToLower(rm[1]), ln)
				if idxFn := strings.Index(line, "function "); idxFn >= 0 {
					rest := strings.TrimSpace(line[idxFn+len("function "):])
					if paren := strings.IndexByte(rest, '('); paren > 0 {
						cand := strings.TrimSpace(rest[:paren])
						if cand != "" && !strings.ContainsAny(cand, " \t{}") {
							fnName = cand
						}
					}
				}
			}
		case "go":
			if m := reFuncGo.FindStringSubmatch(line); len(m) >= 2 {
				fnName = m[1]
			}
		case "java":
			if m := reFuncJava.FindStringSubmatch(line); len(m) >= 2 {
				fnName = m[1]
			}
		case "php":
			if m := reFuncPHP.FindStringSubmatch(line); len(m) >= 2 {
				fnName = m[1]
			}
		}
		if fnName != "" {
			flush(ln - 1)
			cur = &CodeSymbol{
				Name:     fnName,
				File:     rel,
				Line:     ln,
				Language: lang,
			}
		}
		if cur == nil {
			continue
		}
		// Skip single-line comments so comment prose never triggers false sink matches.
		trimLine := strings.TrimSpace(line)
		if strings.HasPrefix(trimLine, "//") || strings.HasPrefix(trimLine, "#") || strings.HasPrefix(trimLine, "/*") || strings.HasPrefix(trimLine, "*") {
			continue
		}
		if reIndexSanitizer.MatchString(line) {
			cur.Sanitized = true
		}
		for _, sm := range indexSinkMatchers {
			if sm.Re.MatchString(line) {
				cur.Sinks = appendUnique(cur.Sinks, sm.Kind)
				if cur.SinkLines == nil {
					cur.SinkLines = map[string]int{}
				}
				if _, exists := cur.SinkLines[sm.Kind]; !exists {
					cur.SinkLines[sm.Kind] = ln
				}
			}
		}
		for _, cm := range reCallIdent.FindAllStringSubmatch(line, 12) {
			if len(cm) >= 2 {
				callee := cm[1]
				if !callKeywords[strings.ToLower(callee)] && callee != cur.Name {
					cur.Calls = appendUnique(cur.Calls, callee)
				}
			}
		}
	}
	flush(len(lines))
	return syms
}

func extractFileRoutes(rel, lang string, lines []string, syms []CodeSymbol) []CodeRoute {
	var routes []CodeRoute
	nextSymbolAfter := func(lineNo int) string {
		for _, s := range syms {
			if s.Line >= lineNo && s.Line <= lineNo+4 {
				return s.Name
			}
		}
		return ""
	}
	for i, line := range lines {
		ln := i + 1
		switch lang {
		case "javascript", "typescript":
			if m := reRouteExpress.FindStringSubmatch(line); len(m) >= 3 {
				handler := ""
				if len(m) >= 4 {
					cand := strings.TrimSpace(m[3])
					if cand != "" && cand != "function" && cand != "async" {
						handler = cand
					}
				}
				if handler == "" {
					handler = nextSymbolAfter(ln)
				}
				routes = append(routes, CodeRoute{Method: strings.ToUpper(m[1]), Path: m[2], File: rel, Line: ln, Handler: handler})
			}
		case "python":
			if m := reRoutePy.FindStringSubmatch(line); len(m) >= 3 {
				routes = append(routes, CodeRoute{Method: strings.ToUpper(m[1]), Path: m[2], File: rel, Line: ln, Handler: nextSymbolAfter(ln)})
			}
		case "go":
			if m := reRouteGo.FindStringSubmatch(line); len(m) >= 3 {
				h := m[2]
				if dot := strings.LastIndexByte(h, '.'); dot >= 0 {
					h = h[dot+1:]
				}
				routes = append(routes, CodeRoute{Method: "ANY", Path: m[1], File: rel, Line: ln, Handler: h})
			}
		case "java":
			if m := reRouteSpring.FindStringSubmatch(line); len(m) >= 3 {
				routes = append(routes, CodeRoute{Method: strings.ToUpper(m[1]), Path: m[2], File: rel, Line: ln, Handler: nextSymbolAfter(ln)})
			}
		}
	}
	return routes
}

// CallersOf returns all known symbols that call targetSymbol across the indexed repository.
func (idx *CodeIndex) CallersOf(targetSymbol string) []string {
	if idx == nil {
		return nil
	}
	out := append([]string(nil), idx.callersMap[strings.TrimSpace(targetSymbol)]...)
	sort.Strings(out)
	return out
}

// CalleesOf returns all known symbols invoked by sourceSymbol.
func (idx *CodeIndex) CalleesOf(sourceSymbol string) []string {
	if idx == nil {
		return nil
	}
	var out []string
	for _, s := range idx.byName[strings.TrimSpace(sourceSymbol)] {
		for _, c := range s.Calls {
			if _, ok := idx.byName[c]; ok {
				out = appendUnique(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

// TraceRoutesToSinks performs bounded BFS from every discovered HTTP route handler across
// cross-file function calls up to maxDepth hops to locate reachable dangerous sinks.
func (idx *CodeIndex) TraceRoutesToSinks(maxDepth, maxTraces int) []SinkTrace {
	if idx == nil || len(idx.Routes) == 0 {
		return nil
	}
	if maxDepth <= 0 {
		maxDepth = 3
	}
	if maxTraces <= 0 {
		maxTraces = 40
	}
	var traces []SinkTrace
	seen := map[string]bool{}

	for _, rt := range idx.Routes {
		if rt.Handler == "" {
			continue
		}
		type qItem struct {
			name  string
			chain []string
			depth int
		}
		queue := []qItem{{name: rt.Handler, chain: []string{rt.Handler}, depth: 0}}
		visited := map[string]bool{rt.Handler: true}

		for len(queue) > 0 && len(traces) < maxTraces {
			cur := queue[0]
			queue = queue[1:]
			for _, sym := range idx.byName[cur.name] {
				for _, sk := range sym.Sinks {
					key := fmt.Sprintf("%s|%s|%s|%d", rt.Path, sk, sym.File, sym.Line)
					if !seen[key] {
						seen[key] = true
						conf := 82
						if len(cur.chain) == 1 {
							conf = 88
						}
						if sym.Sanitized {
							conf = 45
						}
						sinkLn := sym.Line
						if sl, ok := sym.SinkLines[sk]; ok && sl > 0 {
							sinkLn = sl
						}
						traces = append(traces, SinkTrace{
							Route:      fmt.Sprintf("%s %s", rt.Method, rt.Path),
							CallChain:  append([]string(nil), cur.chain...),
							SinkKind:   sk,
							SinkFile:   sym.File,
							SinkLine:   sinkLn,
							Sanitized:  sym.Sanitized,
							Confidence: conf,
						})
					}
				}
				if cur.depth < maxDepth {
					for _, callee := range sym.Calls {
						if !visited[callee] {
							if _, exists := idx.byName[callee]; exists {
								visited[callee] = true
								nextChain := append(append([]string(nil), cur.chain...), callee)
								queue = append(queue, qItem{name: callee, chain: nextChain, depth: cur.depth + 1})
							}
						}
					}
				}
			}
		}
	}
	return traces
}

// FindVariants searches the entire indexed repository for sibling functions containing the same
// unsanitized sink family (or all unsanitized sinks when sinkFilter is empty).
func (idx *CodeIndex) FindVariants(sinkFilter string, maxOut int) []VariantCandidate {
	if idx == nil {
		return nil
	}
	if maxOut <= 0 {
		maxOut = 30
	}
	filter := strings.ToLower(strings.TrimSpace(sinkFilter))
	var out []VariantCandidate
	for _, sym := range idx.Symbols {
		if sym.Sanitized {
			continue
		}
		for _, sk := range sym.Sinks {
			if filter != "" && !strings.Contains(strings.ToLower(sk), filter) {
				continue
			}
			callers := idx.CallersOf(sym.Name)
			reason := fmt.Sprintf("Unsanitized %s sink inside %s() (%d caller(s))", sk, sym.Name, len(callers))
			out = append(out, VariantCandidate{
				SinkKind:  sk,
				Symbol:    sym.Name,
				File:      sym.File,
				Line:      sym.Line,
				Reason:    reason,
				Sanitized: sym.Sanitized,
			})
			if len(out) >= maxOut {
				return out
			}
		}
	}
	return out
}

// ToCandidateFindings converts high-confidence unsanitized route-to-sink traces into validated SAST findings.
func (idx *CodeIndex) ToCandidateFindings() []CandidateFinding {
	if idx == nil {
		return nil
	}
	var out []CandidateFinding
	for _, tr := range idx.Traces {
		if tr.Sanitized {
			continue
		}
		sev := "medium"
		if tr.SinkKind == "sql-injection" || tr.SinkKind == "command-injection" || tr.SinkKind == "unsafe-deserialization" {
			sev = "high"
		}
		out = append(out, CandidateFinding{
			VulnClass:  tr.SinkKind,
			Name:       fmt.Sprintf("Cross-File Route-to-Sink %s (%s -> %s)", tr.SinkKind, tr.Route, strings.Join(tr.CallChain, " -> ")),
			Severity:   sev,
			Summary:    fmt.Sprintf("Code-Index traced HTTP route %s across %d hop(s) (%s) to an unsanitized %s sink at %s:%d.", tr.Route, len(tr.CallChain), strings.Join(tr.CallChain, " -> "), tr.SinkKind, tr.SinkFile, tr.SinkLine),
			Evidence:   fmt.Sprintf("code-index route=%s chain=%s sink=%s at %s:%d", tr.Route, strings.Join(tr.CallChain, "->"), tr.SinkKind, tr.SinkFile, tr.SinkLine),
			FilePath:   tr.SinkFile,
			Line:       tr.SinkLine,
			RuleID:     "code-index-" + tr.SinkKind,
			SourceTool: "code-index",
			POELevel:   "L1",
			Confidence: tr.Confidence,
			Confirmed:  false, // queued for AI IFA confirmation in S4
		})
	}
	return out
}
