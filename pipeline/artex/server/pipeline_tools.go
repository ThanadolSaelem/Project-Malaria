package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/quickscan"
	actool "github.com/Autumn-27/norma/tool"
)

func splitTargets(single string, list []string) []string {
	var raw []string
	if strings.TrimSpace(single) != "" {
		raw = append(raw, single)
	}
	raw = append(raw, list...)
	seen := map[string]bool{}
	var out []string
	for _, entry := range raw {
		for _, tok := range strings.FieldsFunc(entry, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
		}) {
			t := strings.TrimSpace(tok)
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func appendUniqueStr(dst *[]string, seen map[string]bool, val string) {
	v := strings.TrimSpace(val)
	if v == "" || seen[v] {
		return
	}
	seen[v] = true
	*dst = append(*dst, v)
}

func buildTargetMeta(targets []string, extraScope, explicitCompany string) (companyName string, scopeLines []string, ssTargets []string, primary string) {
	seenScope := map[string]bool{}
	seenSS := map[string]bool{}
	var derivedCompany string

	for _, t := range targets {
		if primary == "" {
			primary = t
		}
		if _, _, err := net.ParseCIDR(t); err == nil {
			appendUniqueStr(&scopeLines, seenScope, t)
			appendUniqueStr(&ssTargets, seenSS, t)
			if derivedCompany == "" {
				derivedCompany = t
			}
			continue
		}
		if strings.Contains(t, "://") {
			if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
				host := strings.ToLower(u.Hostname())
				root, _ := db.RootDomain(host)
				if derivedCompany == "" {
					if root != "" {
						derivedCompany = root
					} else {
						derivedCompany = host
					}
				}
				if root != "" {
					appendUniqueStr(&scopeLines, seenScope, root)
				}
				appendUniqueStr(&scopeLines, seenScope, host)
				appendUniqueStr(&ssTargets, seenSS, t)
				continue
			}
		}
		if _, host, _, ok := parseTarget(t); ok && host != "" {
			if net.ParseIP(host) != nil {
				appendUniqueStr(&scopeLines, seenScope, host)
				appendUniqueStr(&ssTargets, seenSS, host)
				if derivedCompany == "" {
					derivedCompany = host
				}
			} else {
				root, _ := db.RootDomain(host)
				if derivedCompany == "" {
					if root != "" {
						derivedCompany = root
					} else {
						derivedCompany = host
					}
				}
				if root != "" {
					appendUniqueStr(&scopeLines, seenScope, root)
				}
				appendUniqueStr(&scopeLines, seenScope, host)
				appendUniqueStr(&ssTargets, seenSS, host)
			}
			continue
		}
		appendUniqueStr(&scopeLines, seenScope, t)
		appendUniqueStr(&ssTargets, seenSS, t)
		if derivedCompany == "" {
			derivedCompany = t
		}
	}

	if strings.TrimSpace(extraScope) != "" {
		for _, line := range strings.FieldsFunc(extraScope, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';'
		}) {
			appendUniqueStr(&scopeLines, seenScope, line)
		}
	}

	companyName = strings.TrimSpace(explicitCompany)
	if companyName == "" {
		companyName = derivedCompany
	}
	return companyName, scopeLines, ssTargets, primary
}

func (s *Server) seedTargetAssets(as *db.AssetStore, targets []string, taskID int64) []int64 {
	if as == nil {
		return nil
	}
	seen := map[int64]bool{}
	var ids []int64
	addID := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, raw := range targets {
		if _, _, err := net.ParseCIDR(raw); err == nil {
			continue
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				scheme := strings.ToLower(u.Scheme)
				if scheme == "http" || scheme == "https" {
					if id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: raw, TaskID: taskID}); err == nil {
						addID(id)
					}
					continue
				}
				raw = u.Hostname()
			}
		}
		scheme, host, port, ok := parseTarget(raw)
		if !ok || host == "" {
			continue
		}
		if net.ParseIP(host) != nil {
			if id, err := as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID}); err == nil {
				addID(id)
			}
			if port > 0 && (strings.Contains(raw, ":") || scheme == "http" || scheme == "https") {
				if id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL:    fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port))),
					IP:     host,
					TaskID: taskID,
				}); err == nil {
					addID(id)
				}
			}
			continue
		}
		if id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, TaskID: taskID}); err == nil {
			addID(id)
		}
		if strings.Contains(raw, ":") && (scheme == "http" || scheme == "https") {
			if id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:    fmt.Sprintf("%s://%s:%d", scheme, host, port),
				TaskID: taskID,
			}); err == nil {
				addID(id)
			}
		}
	}
	return ids
}

func (s *Server) registerCompanyScopeAndAssets(
	targets []string,
	companyName string,
	explicitCompanyID int64,
	extraScope string,
	taskID int64,
	reason string,
) (companyID int64, finalCompany string, assetIDs []int64, err error) {
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		return 0, "", nil, fmt.Errorf("asset/company store unavailable")
	}
	derivedName, scopeLines, _, _ := buildTargetMeta(targets, extraScope, companyName)
	finalCompany = derivedName

	if explicitCompanyID > 0 {
		c, gerr := cs.GetCompany(explicitCompanyID)
		if gerr != nil || c == nil {
			return 0, "", nil, fmt.Errorf("company #%d not found", explicitCompanyID)
		}
		companyID = c.ID
		finalCompany = c.Name
	} else {
		if finalCompany == "" {
			return 0, "", nil, fmt.Errorf("company name or target is required")
		}
		companyID, err = cs.UpsertByName(finalCompany)
		if err != nil {
			return 0, "", nil, err
		}
	}
	if len(scopeLines) > 0 {
		if reason == "" {
			reason = "pipeline:" + finalCompany
		}
		cs.AddScope(companyID, scopeLines, reason)
	}
	assetIDs = s.seedTargetAssets(as, targets, taskID)
	_ = cs.RecomputeAttribution()
	if taskID > 0 && s.m.pg != nil {
		_, _ = s.m.pg.SyncTaskCompanyAssets(taskID)
	}
	return companyID, finalCompany, assetIDs, nil
}

func (s *Server) resolveInheritedGateRules(ctx context.Context) (*bool, []db.TaskInterceptRuleInput, error) {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	if !ok || scope.Enabled == nil || !scope.Enabled() {
		return nil, nil, nil
	}
	on := true
	var blockRules []db.TaskInterceptRuleInput
	if callerID, err := strconv.ParseInt(scope.TaskID, 10, 64); err == nil && callerID > 0 {
		block, _, err := s.m.Assets().TaskInterceptRulesSplit(callerID)
		if err != nil {
			return nil, nil, fmt.Errorf("read the block rules of the calling task: %w", err)
		}
		for _, r := range block {
			blockRules = append(blockRules, db.TaskInterceptRuleInput{
				Enabled: r.Enabled, Action: r.Action, Kind: r.Kind, Pattern: r.Pattern, Note: r.Note,
			})
		}
	}
	return &on, blockRules, nil
}

func (s *Server) launchScopeSentryAssessment(ctx context.Context, projectName, ssTargetText, scanName string) (projID, taskID, nodeName, templateID string, warnings []string) {
	if strings.TrimSpace(ssTargetText) == "" {
		return "", "", "", "", []string{"ScopeSentry skipped: no valid targets extracted"}
	}
	ssCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	_, _ = s.ensureScopeSentryMCP(ssCtx)
	cl, err := s.scopeSentryClient(ssCtx)
	if err != nil {
		return "", "", "", "", []string{"ScopeSentry unreachable: " + err.Error()}
	}
	defer cl.Close()

	// Pick first online node (fallback to any registered node).
	for _, onlineOnly := range []bool{true, false} {
		if text, nerr := cl.Call(ssCtx, "list_nodes", map[string]any{"online_only": onlineOnly}); nerr == nil {
			var env struct {
				List []struct {
					Name  string `json:"name"`
					State string `json:"state"`
				} `json:"list"`
			}
			if json.Unmarshal([]byte(text), &env) == nil && len(env.List) > 0 {
				nodeName = env.List[0].Name
				break
			}
		}
	}
	if nodeName == "" {
		warnings = append(warnings, "ScopeSentry has no registered scanner nodes; created project only without starting scan task")
	}

	// Pick "default" scan template (fallback to first template).
	if text, terr := cl.Call(ssCtx, "list_scan_templates", map[string]any{"pageIndex": 1, "pageSize": 20}); terr == nil {
		var env struct {
			List []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"list"`
		}
		if json.Unmarshal([]byte(text), &env) == nil && len(env.List) > 0 {
			templateID = env.List[0].ID
			for _, tpl := range env.List {
				if strings.EqualFold(strings.TrimSpace(tpl.Name), "default") {
					templateID = tpl.ID
					break
				}
			}
		}
	}

	projArgs := map[string]any{
		"name":    projectName,
		"target":  ssTargetText,
		"tag":     "artex-pipeline",
		"allNode": true,
	}
	if templateID != "" {
		projArgs["template"] = templateID
	}
	if nodeName != "" {
		projArgs["node"] = []string{nodeName}
	}
	if text, perr := cl.Call(ssCtx, "create_project", projArgs); perr != nil {
		warnings = append(warnings, "ScopeSentry create_project failed: "+perr.Error())
		return "", "", nodeName, templateID, warnings
	} else {
		var resp struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(text), &resp) == nil {
			projID = resp.ID
		}
	}

	if nodeName == "" {
		return projID, "", nodeName, templateID, warnings
	}

	uniqueScanName := fmt.Sprintf("%s-%s", strings.TrimSpace(scanName), time.Now().UTC().Format("0102-150405"))
	scanArgs := map[string]any{
		"name":    uniqueScanName,
		"target":  ssTargetText,
		"node":    []string{nodeName},
		"allNode": true,
	}
	if templateID != "" {
		scanArgs["template"] = templateID
	}
	if projID != "" {
		scanArgs["project"] = []string{projID}
		scanArgs["bindProject"] = projID
		scanArgs["targetSource"] = "project"
	} else {
		scanArgs["targetSource"] = "general"
	}
	if text, serr := cl.Call(ssCtx, "create_scan_task", scanArgs); serr != nil {
		warnings = append(warnings, "ScopeSentry create_scan_task failed: "+serr.Error())
	} else {
		var resp struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(text), &resp) == nil {
			taskID = resp.ID
		}
	}
	return projID, taskID, nodeName, templateID, warnings
}

func (s *Server) pushMemoryObservation(ctx context.Context, entityName, entityType string, observations []string) {
	if strings.TrimSpace(entityName) == "" || len(observations) == 0 {
		return
	}
	memURL := strings.TrimSpace(os.Getenv("MEMORY_MCP_URL"))
	if memURL == "" {
		memURL = "http://memory-mcp:8002/mcp"
	}
	mctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	cl, err := mcphttp.New(mctx, "memory", memURL, nil, false, 3)
	if err != nil {
		return
	}
	defer cl.Close()
	_, _ = cl.Call(mctx, "memory_add", map[string]any{
		"name":         entityName,
		"entity_type":  entityType,
		"observations": observations,
	})
}

type targetAssessmentParams struct {
	Target             string
	Targets            []string
	Company            string
	CompanyID          int64
	Scope              string
	Description        string
	Goal               string
	LaunchScopeSentry  bool
	LaunchArtexTask    bool
	PauseArtexTask     bool
	SeedFirstIntent    bool
	AttachExisting     bool
	EnsureConversation bool
	ConversationID     int64
	ConversationAgent  string
	WorkspacePath      string
	LLMProfileID       int64
	ScanEngineOverride string
}

type targetAssessmentResult struct {
	CompanyID            int64             `json:"company_id"`
	CompanyName          string            `json:"company_name"`
	Scope                []string          `json:"scope,omitempty"`
	AssetIDs             []int64           `json:"asset_ids,omitempty"`
	TaskAssetsLinked     int64             `json:"task_assets_linked"`
	ScopeSentryProjectID string            `json:"scopesentry_project_id,omitempty"`
	ScopeSentryTaskID    string            `json:"scopesentry_task_id,omitempty"`
	ScopeSentryNode      string            `json:"scopesentry_node,omitempty"`
	ScopeSentryTemplate  string            `json:"scopesentry_template,omitempty"`
	TaskID               int64             `json:"task_id"`
	ConversationID       int64             `json:"conversation_id,omitempty"`
	AlreadyOnboarded     bool              `json:"already_onboarded,omitempty"`
	Routes               map[string]string `json:"routes"`
	Warnings             []string          `json:"warnings,omitempty"`
}

func targetHostKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if _, host, _, ok := parseTarget(s); ok && host != "" {
		return strings.ToLower(host)
	}
	return strings.ToLower(s)
}

func sameTargetOrRoot(a, b string) bool {
	ha, hb := targetHostKey(a), targetHostKey(b)
	if ha == "" || hb == "" {
		return false
	}
	if ha == hb {
		return true
	}
	ra, _ := db.RootDomain(ha)
	rb, _ := db.RootDomain(hb)
	return ra != "" && ra == rb
}

func isPlatformSelfURL(raw string, host string, port int) bool {
	lh := strings.ToLower(host)
	isLocal := lh == "127.0.0.1" || lh == "localhost" || lh == "::1" || lh == "host.docker.internal"
	if !isLocal {
		return false
	}
	switch port {
	case 3000, 3080, 4000, 5432, 5433, 8001, 8002, 8003, 8004, 8007, 8009, 8082, 8787, 8788, 9000:
		return true
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			p := u.Port()
			if p == "3000" || p == "8787" || p == "3080" || p == "8082" {
				return true
			}
			// Default HTTP without explicit lab port on localhost UI paths.
			if p == "" && (strings.HasPrefix(u.Path, "/function/") || strings.HasPrefix(u.Path, "/system/") || strings.HasPrefix(u.Path, "/scopesentry/")) {
				return true
			}
		}
	}
	return false
}

func isReferenceHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch h {
	case "github.com", "gist.github.com", "raw.githubusercontent.com",
		"nvd.nist.gov", "cve.org", "www.cve.org", "cve.mitre.org", "cwe.mitre.org",
		"owasp.org", "www.owasp.org", "portswigger.net", "exploit-db.com", "www.exploit-db.com",
		"hackerone.com", "developer.mozilla.org", "stackoverflow.com",
		"google.com", "www.google.com", "bing.com", "duckduckgo.com", "wikipedia.org", "en.wikipedia.org":
		return true
	}
	return false
}

// extractUnlinkedChatTargets returns target URLs/hosts/IPs found in an operator
// chat message that are not already tracked in this conversation's links.
func (s *Server) extractUnlinkedChatTargets(convID int64, userMsg string) []string {
	targets, urls := intercept.ExtractTextTargets(userMsg)
	if len(targets) == 0 && len(urls) == 0 {
		return nil
	}
	var existingLinks []db.ConversationLink
	if convID > 0 && s.m.pg != nil {
		existingLinks, _ = s.m.pg.ListConversationLinks(convID)
	}
	alreadyLinked := func(candidate string) bool {
		for _, l := range existingLinks {
			if sameTargetOrRoot(l.Target, candidate) {
				return true
			}
		}
		return false
	}

	var out []string
	seenHost := map[string]bool{}
	for _, rawURL := range urls {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || u.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		port := 0
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		host := strings.ToLower(u.Hostname())
		if isPlatformSelfURL(rawURL, host, port) || isReferenceHost(host) || seenHost[host] || alreadyLinked(rawURL) {
			continue
		}
		seenHost[host] = true
		out = append(out, strings.TrimSpace(rawURL))
	}
	for _, t := range targets {
		host := strings.ToLower(t.Host)
		if host == "" || seenHost[host] || isPlatformSelfURL("", host, t.Port) || isReferenceHost(host) || alreadyLinked(host) {
			continue
		}
		seenHost[host] = true
		val := t.Host
		if t.Port > 0 && !strings.Contains(val, "/") {
			val = net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
		}
		out = append(out, val)
	}
	return out
}

func (s *Server) findMatchingActiveTaskLinkByTarget(primaryTarget string) *db.ConversationLink {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(primaryTarget) == "" {
		return nil
	}
	rows, qerr := s.m.pg.Query(`
		SELECT l.conversation_id, l.task_id, COALESCE(l.company_id, 0), l.scopesentry_project_id, l.scopesentry_task_id, l.target
		FROM conversation_links l
		JOIN tasks t ON t.id = l.task_id
		WHERE l.task_id IS NOT NULL AND t.deleted_at IS NULL
		ORDER BY l.created_at DESC, l.id DESC
		LIMIT 50`)
	if qerr != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var row db.ConversationLink
		var rtid, rcid int64
		if scanErr := rows.Scan(&row.ConversationID, &rtid, &rcid, &row.ScopeSentryProjectID, &row.ScopeSentryTaskID, &row.Target); scanErr != nil {
			continue
		}
		if !sameTargetOrRoot(row.Target, primaryTarget) {
			continue
		}
		if t, ok := s.m.Task(strconv.FormatInt(rtid, 10)); ok && t != nil && !isTerminalStatus(s.deriveTaskStatus(t)) {
			row.TaskID = &rtid
			if rcid > 0 {
				row.CompanyID = &rcid
			}
			return &row
		}
	}
	return nil
}

func (s *Server) runTargetAssessment(ctx context.Context, params targetAssessmentParams) (*targetAssessmentResult, error) {
	targets := splitTargets(params.Target, params.Targets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("target or targets is required")
	}

	derivedName, scopeLines, ssTargets, primaryTarget := buildTargetMeta(targets, params.Scope, params.Company)
	convID := intercept.ConvIDFromContext(ctx)
	if convID == 0 && params.ConversationID > 0 {
		convID = params.ConversationID
	}

	var existingLink *db.ConversationLink
	if convID > 0 && s.m.pg != nil {
		if links, err := s.m.pg.ListConversationLinks(convID); err == nil {
			for i := range links {
				if sameTargetOrRoot(links[i].Target, primaryTarget) {
					l := links[i]
					existingLink = &l
					break
				}
			}
		}
	} else if convID == 0 && params.AttachExisting && s.m.pg != nil {
		existingLink = s.findMatchingActiveTaskLinkByTarget(primaryTarget)
	}

	// If this conversation (or active shared workspace) already onboarded the same target and satisfies task creation,
	// return the existing links rather than duplicating companies, tasks, and scans.
	if existingLink != nil && (!params.LaunchArtexTask || (existingLink.TaskID != nil && *existingLink.TaskID > 0)) {
		var cid, tid, linkedAssets int64
		if existingLink.CompanyID != nil {
			cid = *existingLink.CompanyID
		}
		if existingLink.TaskID != nil {
			tid = *existingLink.TaskID
		}
		if tid > 0 && s.assetStore() != nil {
			if byType, cerr := s.assetStore().CountsByTypeForTask(tid); cerr == nil {
				for _, cnt := range byType {
					linkedAssets += int64(cnt)
				}
			}
		}
		cname := derivedName
		if cid > 0 && s.companyStore() != nil {
			if c, cerr := s.companyStore().GetCompany(cid); cerr == nil && c != nil {
				cname = c.Name
			}
		}
		linkedConv := existingLink.ConversationID
		if linkedConv == 0 && tid > 0 && params.EnsureConversation {
			linkedConv, _, _ = s.ensureLinkedConversation(tid, primaryTarget, existingLink.ScopeSentryProjectID, existingLink.ScopeSentryTaskID, cid, params.ConversationAgent)
		}
		isolatedWS := strings.TrimSpace(params.WorkspacePath)
		if isolatedWS == "" || isLegacyUnscopedSharedPath(isolatedWS) || (tid > 0 && !workspacePathBelongsToScope(isolatedWS, tid, linkedConv)) {
			if tid > 0 {
				primaryWS, _ := ensureTaskAssetsWorkspaces(tid, targets)
				if primaryWS != "" {
					if linkedConv > 0 {
						migrateConvUploadsToTaskWorkspace(linkedConv, primaryWS)
					}
					isolatedWS = primaryWS
				} else {
					isolatedWS = ""
				}
			} else {
				isolatedWS = ""
			}
		}
		if tid > 0 && (params.EnsureConversation || linkedConv > 0) {
			_ = s.saveSharedContext(sharedWorkspaceContext{
				TaskID:         tid,
				ConversationID: linkedConv,
				Target:         primaryTarget,
				WorkspacePath:  isolatedWS,
				Source:         "start_target_assessment",
			})
		}
		routes := map[string]string{
			"assets":      "/function/assets",
			"tasks":       fmt.Sprintf("/function/tasks/detail?id=%d", tid),
			"scopesentry": "/scopesentry/asset-information/index",
			"findings":    "/function/findings",
		}
		if linkedConv > 0 {
			routes["chat"] = fmt.Sprintf("/chat?c=%d", linkedConv)
		}
		return &targetAssessmentResult{
			CompanyID:            cid,
			CompanyName:          cname,
			Scope:                scopeLines,
			TaskAssetsLinked:     linkedAssets,
			ScopeSentryProjectID: existingLink.ScopeSentryProjectID,
			ScopeSentryTaskID:    existingLink.ScopeSentryTaskID,
			TaskID:               tid,
			ConversationID:       linkedConv,
			AlreadyOnboarded:     true,
			Routes:               routes,
		}, nil
	}

	explicitCID := params.CompanyID
	if explicitCID == 0 && existingLink != nil && existingLink.CompanyID != nil {
		explicitCID = *existingLink.CompanyID
	}

	companyID, finalCompany, assetIDs, err := s.registerCompanyScopeAndAssets(
		targets, derivedName, explicitCID, params.Scope, 0, "assessment:"+primaryTarget,
	)
	if err != nil {
		return nil, err
	}

	var warnings []string
	var ssProjectID, ssTaskID, ssNode, ssTemplate string
	if existingLink != nil && existingLink.ScopeSentryProjectID != "" {
		ssProjectID = existingLink.ScopeSentryProjectID
		ssTaskID = existingLink.ScopeSentryTaskID
	} else if params.LaunchScopeSentry {
		ssTargetText := strings.Join(ssTargets, "\n")
		ssProjectID, ssTaskID, ssNode, ssTemplate, warnings = s.launchScopeSentryAssessment(
			ctx, finalCompany, ssTargetText, "artex-"+finalCompany,
		)
	}

	var artexTaskID int64
	var linkedAssetCount int64
	if params.LaunchArtexTask {
		var llmIDs []int64
		if params.LLMProfileID > 0 {
			if _, ok := s.loadProfileConfig(params.LLMProfileID); !ok {
				return nil, fmt.Errorf("LLM profile #%d not found or not usable", params.LLMProfileID)
			}
			llmIDs = []int64{params.LLMProfileID}
		}
		gate, blockRules, gerr := s.resolveInheritedGateRules(ctx)
		if gerr != nil {
			return nil, gerr
		}
		desc := strings.TrimSpace(params.Description)
		if desc == "" {
			desc = fmt.Sprintf("Assessment: %s (%s)", finalCompany, primaryTarget)
		}
		goal := strings.TrimSpace(params.Goal)
		if goal == "" {
			goal = fmt.Sprintf("Investigate %s (%s) according to the operator's objective, verify all claims and observations with concrete evidence, and register discovered assets, facts, and confirmed findings.", strings.Join(targets, ", "), strings.Join(scopeLines, ", "))
		}
		t, terr := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name:           desc,
			CompanyIDs:     []int64{companyID},
			LLMProfileIDs:  llmIDs,
			InterceptRules: blockRules,
			TargetGate:     gate,
		})
		if terr != nil {
			return nil, fmt.Errorf("create ARTEX task failed: %w", terr)
		}
		artexTaskID, _ = strconv.ParseInt(t.ID, 10, 64)
		if artexTaskID > 0 {
			extraIDs := s.seedTargetAssets(s.assetStore(), targets, artexTaskID)
			if len(extraIDs) > 0 {
				assetIDs = extraIDs
			}
			if cs := s.companyStore(); cs != nil {
				_ = cs.RecomputeAttribution()
			}
			_, _ = s.m.pg.SyncTaskCompanyAssets(artexTaskID)
			if as := s.assetStore(); as != nil {
				if byType, cerr := as.CountsByTypeForTask(artexTaskID); cerr == nil {
					for _, cnt := range byType {
						linkedAssetCount += int64(cnt)
					}
				}
			}
		}
		scNow := s.loadSharedContext()
		effectiveEngine := strings.ToLower(strings.TrimSpace(params.ScanEngineOverride))
		if effectiveEngine == "" {
			effectiveEngine = strings.ToLower(strings.TrimSpace(scNow.ScanEngine))
		}
		if params.PauseArtexTask {
			s.seed(t, desc+" "+goal)
			s.engine.Pause(t.ID, agent.AbortPausedByUser)
			_ = s.m.ApplyTaskPause(t.ID)
		} else if effectiveEngine == "quick" && artexTaskID > 0 {
			// Respect Quick Scan mode selected in /chat: keep Deep Scan workers paused
			// and launch the deterministic Gate Pipeline + Single-Model Quick Scan orchestrator.
			s.seed(t, desc+" "+goal)
			s.engine.Pause(t.ID, agent.AbortPausedByUser)
			_ = s.m.ApplyTaskPause(t.ID)
			op := strings.TrimSpace(scNow.ScanMode)
			if op == "" {
				op = "full"
			}
			quickPID, _ := s.quickScanLLMSettings()
			if params.LLMProfileID > 0 {
				quickPID = params.LLMProfileID
			}
			prof := db.TaskScanProfile{
				TaskID:              artexTaskID,
				ScanMode:            op,
				ScanEngine:          "quick",
				QuickModelProfileID: quickPID,
				QuickGates:          scNow.QuickGates,
				BundleID:            scNow.BundleID,
			}
			_ = s.m.pg.UpsertTaskScanProfile(prof)
			if _, qerr := s.startQuickScan(artexTaskID, t, &prof, ScanOperationOptions{
				Operation:           op,
				ScanEngine:          "quick",
				BundleID:            scNow.BundleID,
				TemplateID:          scNow.ComplianceTemplate,
				QuickModelProfileID: quickPID,
				QuickGates:          scNow.QuickGates,
			}); qerr != nil {
				log.Printf("[pipeline] startQuickScan on task #%d failed: %v", artexTaskID, qerr)
			}
		} else {
			s.launchTask(t, desc+" "+goal, params.SeedFirstIntent)
		}
	}

	if convID > 0 && s.m.pg != nil {
		var tidPtr *int64
		if artexTaskID > 0 {
			tidPtr = &artexTaskID
			// Upgrade an earlier taskless pentest/chat link instead of leaving two rows.
			if existingLink != nil && (existingLink.TaskID == nil || *existingLink.TaskID <= 0) {
				_, _ = s.m.pg.Exec(`DELETE FROM conversation_links WHERE id=$1 AND task_id IS NULL`, existingLink.ID)
			}
		}
		cid := companyID
		if lerr := s.m.pg.UpsertConversationLink(db.ConversationLink{
			ConversationID:       convID,
			TaskID:               tidPtr,
			CompanyID:            &cid,
			ScopeSentryProjectID: ssProjectID,
			ScopeSentryTaskID:    ssTaskID,
			Target:               primaryTarget,
		}); lerr != nil {
			log.Printf("[pipeline] upsert conversation link failed (conv=%d): %v", convID, lerr)
		}
	} else if convID == 0 && artexTaskID > 0 && params.EnsureConversation && s.m.pg != nil {
		if cid, _, cerr := s.ensureLinkedConversation(artexTaskID, primaryTarget, ssProjectID, ssTaskID, companyID, params.ConversationAgent); cerr == nil {
			convID = cid
		}
	}

	// Auto-create isolated per-task + per-asset workspace folders (/workspace/shared/tasks/task-<id>/<asset-slug>/)
	// and migrate any pre-task uploads from this conversation into the new task folder.
	effectiveWS := strings.TrimSpace(params.WorkspacePath)
	if isLegacyUnscopedSharedPath(effectiveWS) || (artexTaskID > 0 && !workspacePathBelongsToScope(effectiveWS, artexTaskID, convID)) {
		effectiveWS = ""
	}
	if artexTaskID > 0 {
		primaryWS, _ := ensureTaskAssetsWorkspaces(artexTaskID, targets)
		if primaryWS != "" {
			if convID > 0 {
				migrateConvUploadsToTaskWorkspace(convID, primaryWS)
			}
			if effectiveWS == "" || strings.Contains(filepath.ToSlash(effectiveWS), "/shared/chats/conv-") {
				effectiveWS = primaryWS
			}
		}
	}

	if artexTaskID > 0 && (convID > 0 || params.EnsureConversation) {
		_ = s.saveSharedContext(sharedWorkspaceContext{
			TaskID:         artexTaskID,
			ConversationID: convID,
			Target:         primaryTarget,
			WorkspacePath:  effectiveWS,
			Source:         "start_target_assessment",
		})
	}

	go s.pushMemoryObservation(context.Background(), finalCompany, "target_organization", []string{
		fmt.Sprintf("primary_target=%s company_id=%d scopes=%s", primaryTarget, companyID, strings.Join(scopeLines, ",")),
		fmt.Sprintf("scopesentry_project_id=%s scopesentry_task_id=%s artex_task_id=%d", ssProjectID, ssTaskID, artexTaskID),
	})

	routes := map[string]string{
		"assets":      "/function/assets",
		"tasks":       fmt.Sprintf("/function/tasks/detail?id=%d", artexTaskID),
		"scopesentry": "/scopesentry/asset-information/index",
		"findings":    "/function/findings",
	}
	if convID > 0 {
		routes["chat"] = fmt.Sprintf("/chat?c=%d", convID)
	}

	return &targetAssessmentResult{
		CompanyID:            companyID,
		CompanyName:          finalCompany,
		Scope:                scopeLines,
		AssetIDs:             assetIDs,
		TaskAssetsLinked:     linkedAssetCount,
		ScopeSentryProjectID: ssProjectID,
		ScopeSentryTaskID:    ssTaskID,
		ScopeSentryNode:      ssNode,
		ScopeSentryTemplate:  ssTemplate,
		TaskID:               artexTaskID,
		ConversationID:       convID,
		Routes:               routes,
		Warnings:             warnings,
	}, nil
}

type autoPipelineResult struct {
	TaskID           int64                   `json:"task_id"`
	ConversationID   int64                   `json:"conversation_id,omitempty"`
	Target           string                  `json:"target,omitempty"`
	WorkspacePath    string                  `json:"workspace_path,omitempty"`
	MissionBrief     *quickscan.MissionBrief `json:"mission_brief,omitempty"`
	Created          bool                    `json:"created"`
	AlreadyOnboarded bool                    `json:"already_onboarded,omitempty"`
	Routes           map[string]string       `json:"routes,omitempty"`
}

// isTaskCapableChatAgent returns true for every operational security chat agent
// (auto, pentest/Penetration Testing, retester/Vulnerability Retest, and any
// custom security assistant agent) so ALL of them can act as Unified Chat Commanders
// dispatching & steering real Mission Task Workers. Only lightweight `chatbot`,
// automated `reporter`, and internal task-execution roles are excluded.
func isTaskCapableChatAgent(agentKey string) bool {
	switch strings.ToLower(strings.TrimSpace(agentKey)) {
	case "", "chatbot", "reporter", "goals", "planner", "worker", "mainagent":
		return false
	default:
		return true
	}
}

func hasImageAttachment(atts []chatAttachment) bool {
	for _, a := range atts {
		if agent.IsImagePath(a.Path) || agent.IsImagePath(a.Abs) || agent.IsImagePath(a.Name) {
			return true
		}
	}
	return false
}

func (s *Server) recordTaskMissionBriefFact(taskID int64, brief quickscan.MissionBrief) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil || t.Store == nil {
		return
	}
	briefJSON, _ := json.Marshal(brief)
	summary := fmt.Sprintf("[Case Assessment Brief] nature=%s · engine=%s · framing=%s · %s",
		brief.MissionNature, brief.RecommendedEngine, brief.ReportFraming, firstLine(brief.CoreQuestion, 140))
	_, _ = t.Store.AddNode(db.KindFact, map[string]any{
		"summary":    summary,
		"detail":     brief.FormatForTaskGoal("") + "\n\nJSON:\n" + string(briefJSON),
		"source":     "operator_input",
		"confidence": "observed",
	}, 10, "confirmed", "mission-brief", nil)
}

func firstWorkspacePathFromAttachments(atts []chatAttachment) string {
	for _, a := range atts {
		p := strings.TrimSpace(a.Path)
		if strings.HasPrefix(p, sharedWorkspaceRoot) && !isLegacyUnscopedSharedPath(p) {
			return p
		}
		abs := strings.TrimSpace(a.Abs)
		if strings.HasPrefix(abs, sharedWorkspaceRoot) && !isLegacyUnscopedSharedPath(abs) {
			return abs
		}
	}
	return ""
}

// ensureAutoPipeline deterministically creates or attaches an ARTEX Mission + linked
// conversation for ANY actionable prompt — whether it contains URLs/IPs/domains OR
// attached files / shared /workspace folders — so the operator never has to manually
// instruct the model to "create task".
func (s *Server) ensureAutoPipeline(ctx context.Context, prompt, workspacePath string, convID int64, agentKey string, atts []chatAttachment, allowPromptOnly bool) (*autoPipelineResult, error) {
	return s.ensureAutoPipelineWithEngine(ctx, prompt, workspacePath, convID, agentKey, atts, allowPromptOnly, "", 0)
}

func (s *Server) ensureAutoPipelineWithEngine(ctx context.Context, prompt, workspacePath string, convID int64, agentKey string, atts []chatAttachment, allowPromptOnly bool, engineOverride string, llmProfileID int64) (*autoPipelineResult, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("server unavailable")
	}
	// NEVER fall back to global shared_context.WorkspacePath here — only use an explicit
	// argument or an attachment from THIS turn so unrelated tasks can never cross-contaminate.
	wsPath := strings.TrimSpace(workspacePath)
	if isLegacyUnscopedSharedPath(wsPath) {
		wsPath = ""
	}
	if wsPath == "" {
		wsPath = firstWorkspacePathFromAttachments(atts)
	}

	targets := s.extractUnlinkedChatTargets(convID, prompt)
	goal := strings.TrimSpace(prompt)
	if goal == "" && len(atts) > 0 {
		goal = fmt.Sprintf("Inspect and audit attached artifact(s): %s", atts[0].Name)
	}
	if len(goal) > 450 {
		goal = goal[:450] + "..."
	}

	if len(targets) > 0 {
		effBriefEngine := strings.ToLower(strings.TrimSpace(engineOverride))
		if effBriefEngine == "" {
			effBriefEngine = "deep"
		}
		runWorkers := isTaskCapableChatAgent(agentKey) && effBriefEngine != "quick"
		brief := s.assessMissionBriefWithLLM(ctx, prompt, effBriefEngine, targets, wsPath, atts, llmProfileID)
		structuredGoal := brief.FormatForTaskGoal(goal)
		res, err := s.runTargetAssessment(ctx, targetAssessmentParams{
			Targets:            targets,
			Goal:               structuredGoal,
			LaunchScopeSentry:  brief.MissionNature == "vulnerability_assessment" || brief.MissionNature == "penetration_test" || brief.MissionNature == "attack_surface_recon",
			LaunchArtexTask:    true,
			PauseArtexTask:     !runWorkers,
			SeedFirstIntent:    runWorkers,
			AttachExisting:     convID == 0,
			EnsureConversation: true,
			ConversationID:     convID,
			ConversationAgent:  agentKey,
			WorkspacePath:      wsPath,
			LLMProfileID:       llmProfileID,
			ScanEngineOverride: engineOverride,
		})
		if err != nil {
			return nil, err
		}
		if res.TaskID > 0 && !res.AlreadyOnboarded {
			s.recordTaskMissionBriefFact(res.TaskID, brief)
		}
		finalWS := wsPath
		if res.TaskID > 0 {
			if iso := s.resolveTaskIsolatedWorkspace(res.TaskID, targets[0]); iso != "" && (finalWS == "" || strings.Contains(filepath.ToSlash(finalWS), "/shared/chats/conv-")) {
				finalWS = iso
			}
		}
		return &autoPipelineResult{
			TaskID:           res.TaskID,
			ConversationID:   res.ConversationID,
			Target:           strings.Join(targets, ", "),
			WorkspacePath:    finalWS,
			MissionBrief:     &brief,
			Created:          !res.AlreadyOnboarded,
			AlreadyOnboarded: res.AlreadyOnboarded,
			Routes:           res.Routes,
		}, nil
	}

	// File / Folder / Workspace-only audit pipeline: if the conversation already has a task, reuse it.
	if convID > 0 {
		if links, err := s.m.pg.ListConversationLinks(convID); err == nil {
			for _, l := range links {
				if l.TaskID != nil && *l.TaskID > 0 {
					if _, ok := s.m.Task(strconv.FormatInt(*l.TaskID, 10)); ok {
						taskWS := wsPath
						if taskWS == "" || !workspacePathBelongsToScope(taskWS, *l.TaskID, convID) {
							taskWS = s.resolveTaskIsolatedWorkspace(*l.TaskID, l.Target)
						}
						_ = s.saveSharedContext(sharedWorkspaceContext{
							TaskID:         *l.TaskID,
							ConversationID: convID,
							Target:         l.Target,
							WorkspacePath:  taskWS,
							Source:         "auto_pipeline",
						})
						return &autoPipelineResult{
							TaskID:           *l.TaskID,
							ConversationID:   convID,
							Target:           l.Target,
							WorkspacePath:    taskWS,
							Created:          false,
							AlreadyOnboarded: true,
						}, nil
					}
				}
			}
		}
	}

	if len(atts) == 0 && wsPath == "" && !allowPromptOnly {
		return nil, nil
	}

	label := ""
	if wsPath != "" {
		label = filepath.Base(wsPath)
	} else if len(atts) > 0 {
		label = strings.TrimSpace(atts[0].Name)
	} else {
		label = firstLine(goal, 48)
	}
	if label == "" || label == "." || label == "/" {
		label = "workspace"
	}

	title := fmt.Sprintf("Audit: %s", label)
	if len(title) > 96 {
		title = title[:96]
	}
	effBriefEngine := strings.ToLower(strings.TrimSpace(engineOverride))
	if effBriefEngine == "" {
		effBriefEngine = "deep"
	}
	fileBrief := s.assessMissionBriefWithLLM(ctx, prompt, effBriefEngine, nil, wsPath, atts, llmProfileID)
	fullGoal := fileBrief.FormatForTaskGoal(goal)
	if wsPath != "" {
		fullGoal = fmt.Sprintf("%s\n(Isolated Workspace: %s)", fullGoal, wsPath)
	}
	var fileTaskLLMs []int64
	if llmProfileID > 0 {
		fileTaskLLMs = []int64{llmProfileID}
	}
	t, terr := s.m.CreateTaskWithOptions(title, fullGoal, db.TaskCreateOptions{
		Name:          title,
		LLMProfileIDs: fileTaskLLMs,
	})
	if terr != nil {
		return nil, fmt.Errorf("create ARTEX audit task failed: %w", terr)
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	effEngine := strings.ToLower(strings.TrimSpace(engineOverride))
	if effEngine == "" {
		effEngine = strings.ToLower(strings.TrimSpace(s.loadSharedContext().ScanEngine))
	}
	if effEngine == "" {
		effEngine = "deep"
	}
	if isTaskCapableChatAgent(agentKey) && effEngine == "deep" {
		// In Deep Scan mode, ANY operational security chat agent (Auto, Penetration Testing,
		// Vulnerability Retest, or custom security agent) launches real autonomous Mission
		// Task Workers instead of leaving the task Paused while chat runs Bash inline.
		s.launchTask(t, title+" "+fullGoal, true)
	} else {
		s.seed(t, title+" "+fullGoal)
		// Keep background workers paused while Quick Scan runs its deterministic gate pipeline.
		s.engine.Pause(t.ID, agent.AbortPausedByUser)
		_ = s.m.ApplyTaskPause(t.ID)
	}

	targetLabel := label
	if tid > 0 {
		if isoDir, ierr := ensureTaskAssetWorkspace(tid, targetLabel); ierr == nil && isoDir != "" {
			if convID > 0 {
				migrateConvUploadsToTaskWorkspace(convID, isoDir)
			}
			if wsPath == "" || strings.Contains(filepath.ToSlash(wsPath), "/shared/chats/conv-") {
				wsPath = isoDir
			}
		}
	}
	if wsPath != "" && targetLabel == "" {
		targetLabel = wsPath
	}
	if convID > 0 {
		_ = s.m.pg.UpsertConversationLink(db.ConversationLink{
			ConversationID: convID,
			TaskID:         &tid,
			Target:         targetLabel,
		})
	} else {
		if cid, _, cerr := s.ensureLinkedConversation(tid, targetLabel, "", "", 0, agentKey); cerr == nil {
			convID = cid
		}
	}

	_ = s.saveSharedContext(sharedWorkspaceContext{
		TaskID:         tid,
		ConversationID: convID,
		Target:         targetLabel,
		WorkspacePath:  wsPath,
		Source:         "auto_pipeline",
	})

	routes := map[string]string{
		"tasks":    fmt.Sprintf("/function/tasks/detail?id=%d", tid),
		"findings": "/function/findings",
	}
	if convID > 0 {
		routes["chat"] = fmt.Sprintf("/chat?c=%d", convID)
	}
	if tid > 0 {
		s.recordTaskMissionBriefFact(tid, fileBrief)
	}
	return &autoPipelineResult{
		TaskID:         tid,
		ConversationID: convID,
		Target:         targetLabel,
		WorkspacePath:  wsPath,
		MissionBrief:   &fileBrief,
		Created:        true,
		Routes:         routes,
	}, nil
}

// chatOnlyIntentGuard returns a system prompt block injected when the fail-safe
// intent gate decides a chat turn is conversational or a quick read-only check.
func chatOnlyIntentGuard(intent quickscan.ChatScanIntent, activeMode string) string {
	modeLabel := strings.TrimSpace(activeMode)
	if modeLabel == "" {
		modeLabel = "deep"
	}
	modelInfo := strings.TrimSpace(intent.ModelUsed)
	if modelInfo == "" {
		modelInfo = "hard_control"
	}
	return fmt.Sprintf(
		"[System Intent Guard — CHAT / QUICK-CHECK ONLY (NO MISSION TASK CREATED)]\n"+
			"Intent router decision: category=%s · confidence=%.2f · classifier=%s · reason=%s · active_chat_mode=%s.\n"+
			"CRITICAL SAFETY RULES:\n"+
			"1. Do NOT create any new Mission Task and do NOT call start_target_assessment, spawn_task, or assign_quick_scan_pipeline.\n"+
			"2. Do NOT run active vulnerability scanning, directory brute-forcing, nuclei, sqlmap, exploitation, or multi-step TodoWrite pentest loops.\n"+
			"3. Answer the user directly in clean Thai (or English when asked). STRICT SCRIPT PURITY: NEVER mix Chinese/Han (CJK) characters, Japanese Kana, or Lao script into your thinking, drafting, syllable counting, or final reply — verify every line before outputting. You ARE FULLY ALLOWED AND ENCOURAGED to call `Skill(name=\"<skill>\")` for ANY available skill (including `thai-clear-technical-writing`, `ncsa-tlp-report`, `thai-cyber-report`, `report-generation`, `computer-use`, and all security/methodology skills) — Chat Only mode NEVER blocks reading or applying skills, and NEVER blocks `computer_use`! Whenever the user asks about Thai phrasing, wording, rewriting, polishing, translating, or layout tightening (even for a short sentence, slide, memo, or quick Q&A without building a full report), ALWAYS call `Skill(name=\"thai-clear-technical-writing\")` first and apply its full rules verbatim without reduction. You MAY also use `computer_use` to open/browse websites or inspect/control macOS apps when requested, or run minimal read-only single checks they explicitly asked for (e.g., `curl -sI` for HTTP headers, `openssl s_client` for TLS cert, `dig` for DNS) or read-only platform lookups for existing tasks/findings/reports.\n"+
			"4. If the user asked to scan while in `chat` (Chat Only) mode, politely remind them that Chat Only mode is locked ON and they can switch to Quick Scan / Deep Scan or type `/scan <target>` (or `/quickscan` / `/deepscan`) to launch a scan.\n"+
			"5. If the user mentioned a target URL/IP for a quick check or ambiguous question, briefly add one short note at the end that no Mission Task was created and they can say `เริ่มสแกน <target>` or `/scan <target>` when ready to run a full scan.\n\n",
		intent.Category, intent.Confidence, modelInfo, intent.Reason, modeLabel,
	)
}

// maybeAutoOnboardChatTurn deterministically honors the operator's explicit
// 3-way mode selector (Chat Only | Quick Scan | Deep Scan) and explicit slash
// commands (/scan, /quickscan, /deepscan, /pentest, /sast). LLM intent
// auto-detection is intentionally disabled so the model never confuses modes or
// misinterprets prompts against the user's explicit UI selection.
func (s *Server) maybeAutoOnboardChatTurn(ctx context.Context, c *db.Conversation, userMsg string, atts []chatAttachment) string {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return ""
	}
	if !isTaskCapableChatAgent(c.AgentKey) {
		return ""
	}

	scNow := s.loadSharedContext()
	convProfileID := int64(0)
	if c.LLMProfileID != nil && *c.LLMProfileID > 0 {
		convProfileID = *c.LLMProfileID
	}
	// STRICT ISOLATION: NEVER inherit global scNow.WorkspacePath across unrelated chats/tasks!
	// Only accept a workspace path explicitly attached in THIS turn.
	wsPath := firstWorkspacePathFromAttachments(atts)
	sastWsPath := ""
	if wsPath != "" && hasAnalyzableSourceFiles(wsPath) {
		sastWsPath = wsPath
	}
	fallbackTargets := s.extractUnlinkedChatTargets(c.ID, userMsg)

	// Deterministic mode check ONLY (no LLM auto-detect classifier):
	// 1. Explicit slash commands (/scan, /quickscan, /deepscan, /pentest, /sast) always run.
	// 2. Chat Only mode strictly blocks task creation / active scanning.
	// 3. Quick Scan & Deep Scan modes act directly when a target/workspace/attachment is present.
	effEngine := strings.ToLower(strings.TrimSpace(scNow.ScanEngine))
	explicitSlashCmd := strings.HasPrefix(strings.TrimSpace(userMsg), "/")
	if hard, decided := quickscan.CheckHardIntentControls(userMsg, scNow.ScanEngine); decided {
		if !hard.ShouldCreateTask {
			return chatOnlyIntentGuard(hard, scNow.ScanEngine)
		}
		if hard.OverrideEngine != "" {
			effEngine = hard.OverrideEngine
		} else if effEngine == "" || effEngine == "chat" {
			effEngine = "quick"
		}
	}
	if effEngine == "" {
		effEngine = "deep"
	}

	// VISION-FIRST CASE INTAKE:
	// When the operator attaches image(s) (e.g. an incident alert email screenshot containing
	// critical non-standard ports like :8080, file inventories, or exact context) without an
	// explicit slash command, DO NOT blindly auto-launch a text-only Quick Scan or Deep Scan!
	// Let the Vision-capable chat model read EVERY detail inside the image(s) first, formulate
	// an unbiased Case Assessment Brief, and then launch the properly-scoped Mission Task!
	if !explicitSlashCmd && hasImageAttachment(atts) {
		return fmt.Sprintf(
			"[System Vision-First Case Assessment Intake — READ ATTACHED IMAGE(S) BEFORE LAUNCHING ANY SCAN]\n"+
				"The operator attached image evidence/context in this turn (UI mode=%s). Automatic text-only scanning was intentionally held back so you can inspect the image(s) completely first and avoid launching a blind/VA-biased scan on incomplete details.\n"+
				"MANDATORY WORKFLOW:\n"+
				"1. Carefully read EVERY concrete detail inside the attached image(s) + text: exact URLs, non-standard ports (e.g. :8080, :8443), IP addresses, hostnames, filenames, timestamps, alert claims, and what the sender/operator is actually asking.\n"+
				"2. Formulate a concise, unbiased Case Assessment Brief covering: (a) Mission Nature & Core Question (e.g. incident compromise triage vs OSINT vs forensics vs VA/pentest — NEVER assume Web VA by default!), (b) Expected Outputs/Deliverables, (c) Tailored Investigation Steps, and (d) Out-of-Scope Noise to ignore.\n"+
				"3. If active investigation/task execution is needed, delegate immediately to a formal Mission Task via `start_target_assessment(targets=[...ALL exact targets & ports from image+text...], goal=\"[CASE ASSESSMENT BRIEF] ...\")` (or `assign_quick_scan_pipeline` ONLY if deterministic DAST/SAST gates directly match the brief) — passing the FULL Case Assessment Brief in `goal` so Planner/Workers investigate the real question instead of running generic VA.\n\n",
			effEngine,
		)
	}

	if effEngine == "quick" {
		// Pure status/summary questions (e.g. "สถานะการตรวจสอบเป็นยังไงบ้าง") with no new
		// targets or code uploads must NEVER auto-launch a Quick Scan (especially not SAST!).
		if !explicitSlashCmd && len(fallbackTargets) == 0 && sastWsPath == "" && isStatusOrQuestionOnlyMsg(userMsg) {
			return ""
		}

		// If the operator explicitly asks to expand/re-run DAST or specific gates (e.g. "ขยายไป DAST G4-G6")
		// on a conversation that is ALREADY linked to a task, resolve that linked task's target
		// so DAST runs cleanly on the existing asset instead of falling back to SAST!
		lowMsg := strings.ToLower(strings.TrimSpace(userMsg))
		wantsFollowupDAST := strings.Contains(lowMsg, "dast") ||
			strings.Contains(lowMsg, "ขยายไป") ||
			strings.Contains(lowMsg, "retest") ||
			strings.Contains(lowMsg, "test_only") ||
			strings.Contains(lowMsg, "explore_only") ||
			strings.Contains(lowMsg, "g1") || strings.Contains(lowMsg, "g2") ||
			strings.Contains(lowMsg, "g3") || strings.Contains(lowMsg, "g4") ||
			strings.Contains(lowMsg, "g5") || strings.Contains(lowMsg, "g6")
		wantsExplicitSAST := strings.Contains(lowMsg, "sast") ||
			strings.Contains(lowMsg, "ตรวจโค้ด") ||
			strings.Contains(lowMsg, "สแกนโค้ด") ||
			strings.Contains(lowMsg, "source code")

		effectiveTargets := append([]string(nil), fallbackTargets...)
		var linkedTaskID int64
		if len(effectiveTargets) == 0 && (wantsFollowupDAST || wantsExplicitSAST || explicitSlashCmd) {
			if links, lerr := s.m.pg.ListConversationLinks(c.ID); lerr == nil {
				for _, l := range links {
					if l.TaskID != nil && *l.TaskID > 0 {
						linkedTaskID = *l.TaskID
						if wantsFollowupDAST && strings.TrimSpace(l.Target) != "" {
							effectiveTargets = append(effectiveTargets, strings.TrimSpace(l.Target))
						}
						if wantsExplicitSAST && sastWsPath == "" {
							if taskDir := s.resolveExistingTaskWorkspace(*l.TaskID); taskDir != "" && hasAnalyzableSourceFiles(taskDir) {
								sastWsPath = taskDir
							}
						}
						break
					}
				}
			}
		}

		// Run unbiased Context-First Case Assessment BEFORE locking into Quick Scan VA gates!
		if len(effectiveTargets) > 0 || sastWsPath != "" || wantsExplicitSAST || strings.Contains(lowMsg, "quick scan") || explicitSlashCmd {
			brief := s.assessMissionBriefWithLLM(ctx, userMsg, "quick", effectiveTargets, sastWsPath, atts, convProfileID)

			// Context-Aware Smart Escalation: if the case is NOT a generic Web VA / SAST
			// (e.g., Incident Compromise Triage, OSINT/C2 Attribution, Malware/Artifact Forensics)
			// and the operator did NOT explicitly demand DAST G1..G6 / SAST / /quickscan,
			// route to an Autonomous Mission Task driven by the Case Assessment Brief instead
			// of wasting time on generic OWASP VA gates!
			if !explicitSlashCmd && !wantsFollowupDAST && !wantsExplicitSAST && !strings.Contains(lowMsg, "quick scan") && !brief.FitsQuickScan() {
				res, rerr := s.ensureAutoPipelineWithEngine(ctx, userMsg, wsPath, c.ID, c.AgentKey, atts, false, "deep", convProfileID)
				if rerr == nil && res != nil && res.TaskID > 0 {
					if res.AlreadyOnboarded && isTaskCapableChatAgent(c.AgentKey) {
						resumed, taskStatus := s.steerAndEnsureDeepTaskRunning(res.TaskID, brief.FormatForTaskGoal(userMsg))
						actionLabel := "steered"
						if resumed {
							actionLabel = "resumed"
						}
						return formatDeepScanDelegatorDirective(res.TaskID, res.Target, actionLabel, taskStatus, "", &brief)
					}
					detailRaw, _ := json.Marshal(res)
					return formatDeepScanDelegatorDirective(res.TaskID, res.Target, "created (context-routed from Quick Scan)", "running", string(detailRaw), &brief)
				}
			}

			assigned := s.parseQuickScanDirectiveWithLLM(ctx, userMsg, sastWsPath, effectiveTargets, scNow.ComplianceTemplate, scNow.ScanMode, convProfileID)
			// Honor explicit should_start_scan=false from dispatcher unless operator used a slash command.
			if !explicitSlashCmd && assigned.ShouldStartScan != nil && !*assigned.ShouldStartScan {
				return ""
			}
			// Apply Case Brief's tailored gate subset when operator didn't specify explicit gates.
			if len(assigned.QuickGates) == 0 && len(brief.QuickGates) > 0 {
				assigned.QuickGates = brief.QuickGates
			}
			// Guard: NEVER run SAST on a legacy global folder or a non-code (image/PDF only) path!
			if assigned.ScanKind == "sast" {
				if assigned.SourcePath == "" || isLegacyUnscopedSharedPath(assigned.SourcePath) || !hasAnalyzableSourceFiles(assigned.SourcePath) {
					return ""
				}
			}
			if (assigned.ScanKind == "dast" && assigned.TargetURL != "") || (assigned.ScanKind == "sast" && assigned.SourcePath != "") {
				// Ensure the task exists cleanly (paused for Deep Scan) before assigning Quick Scan.
				var tid int64
				var taskObj *Task
				briefGoal := brief.FormatForTaskGoal(userMsg)
				if assigned.ScanKind == "dast" && assigned.TargetURL != "" {
					if linkedTaskID > 0 && len(fallbackTargets) == 0 {
						if existingT, ok := s.m.Task(strconv.FormatInt(linkedTaskID, 10)); ok && existingT != nil {
							tid = linkedTaskID
							taskObj = existingT
						}
					}
					if tid <= 0 {
						targets := append([]string{assigned.TargetURL}, assigned.ExtraURLs...)
						res, rerr := s.runTargetAssessment(ctx, targetAssessmentParams{
							Targets:            targets,
							Goal:               briefGoal,
							LaunchScopeSentry:  false,
							LaunchArtexTask:    true,
							PauseArtexTask:     true, // keep Deep Scan workers paused; Quick Scan runs below with full LLM-assigned params
							SeedFirstIntent:    false,
							AttachExisting:     false,
							EnsureConversation: true,
							ConversationID:     c.ID,
							ConversationAgent:  c.AgentKey,
							WorkspacePath:      wsPath,
							LLMProfileID:       convProfileID,
							ScanEngineOverride: "quick",
						})
						if rerr == nil && res != nil && res.TaskID > 0 {
							tid = res.TaskID
							taskObj, _ = s.m.Task(strconv.FormatInt(tid, 10))
							s.recordTaskMissionBriefFact(tid, brief)
						}
					}
				} else {
					res, rerr := s.ensureAutoPipelineWithEngine(ctx, userMsg, assigned.SourcePath, c.ID, c.AgentKey, atts, true, "quick", convProfileID)
					if rerr == nil && res != nil && res.TaskID > 0 {
						tid = res.TaskID
						taskObj, _ = s.m.Task(strconv.FormatInt(tid, 10))
					}
				}

				if tid > 0 && taskObj != nil {
					quickPID, _ := s.quickScanLLMSettings()
					if convProfileID > 0 {
						quickPID = convProfileID
					}
					profSource := ""
					if assigned.ScanKind == "sast" {
						profSource = assigned.SourcePath
					}
					prof := db.TaskScanProfile{
						TaskID:              tid,
						ScanMode:            assigned.Operation,
						ScanEngine:          "quick",
						QuickModelProfileID: quickPID,
						QuickGates:          assigned.QuickGates,
						SourcePath:          profSource,
						BundleID:            scNow.BundleID,
					}
					_ = s.m.pg.UpsertTaskScanProfile(prof)
					qRes, qErr := s.startQuickScan(tid, taskObj, &prof, ScanOperationOptions{
						Operation:           assigned.Operation,
						ScanEngine:          "quick",
						TargetURL:           assigned.TargetURL,
						ExtraURLs:           assigned.ExtraURLs,
						SourcePath:          profSource,
						UserInstruction:     briefGoal,
						BundleID:            scNow.BundleID,
						TemplateID:          assigned.TemplateID,
						QuickModelProfileID: quickPID,
						QuickGates:          assigned.QuickGates,
						ExcludePaths:        assigned.ExcludePaths,
						AuthHeaders:         assigned.AuthHeaders,
						ProxyURL:            assigned.ProxyURL,
						RateLimitRPS:        assigned.RateLimitRPS,
					})
					if qErr == nil {
						assignSummary := fmt.Sprintf("[QuickScan LLM Assignment] Task #%d · %s (%s) · nature=%s · model=%s",
							tid, strings.ToUpper(assigned.ScanKind), assigned.Operation, brief.MissionNature, assigned.ModelUsed)
						detailObj := map[string]any{
							"task_id":       tid,
							"mission_brief": brief,
							"assignment":    assigned,
							"launch":        qRes,
							"routes":        map[string]string{"tasks": fmt.Sprintf("/function/tasks/detail?id=%d", tid), "findings": "/function/findings"},
						}
						detailRaw, _ := json.Marshal(detailObj)
						_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{
							Worker:  "quickscan",
							Kind:    "text",
							Summary: assignSummary,
							Detail:  string(detailRaw),
						})
						return fmt.Sprintf(
							"[System Quick Scan LLM Dispatcher] Context Assessment Brief (%s) & Quick Scan assignment ALREADY started on Task #%d:\n%s\n"+
								"CRITICAL INSTRUCTIONS:\n"+
								"1. Do NOT run duplicate curl/nmap/Bash recon or TodoWrite pentest loops in this chat — Quick Scan is already executing on Task #%d.\n"+
								"2. Reply concisely in Thai presenting: (a) what the system assessed this case needs (Mission Nature, Core Question, Expected Outputs), (b) the exact Quick Scan parameters (target/source, operation, gates, model), and (c) the clickable link /function/tasks/detail?id=%d.\n\n",
							brief.MissionNature, tid, string(detailRaw), tid, tid,
						)
					}
					log.Printf("[pipeline] LLM-assigned Quick Scan failed on task #%d: %v", tid, qErr)
				}
			}
		}
		// Quick Scan mode had explicit scan intent but no concrete target/source yet;
		// do NOT silently fall through to Deep Scan — let chat ask the user for the target.
		return ""
	}

	res, err := s.ensureAutoPipelineWithEngine(ctx, userMsg, "", c.ID, c.AgentKey, atts, false, effEngine, convProfileID)
	if err != nil {
		log.Printf("[pipeline] auto-onboard chat conv=%d failed: %v", c.ID, err)
		return ""
	}
	if res == nil || res.TaskID <= 0 {
		return ""
	}
	// If this conversation already had a linked task (e.g. originally created Paused by Quick Scan)
	// and the operator is now in Deep Scan mode asking Auto to investigate/test/continue deeper,
	// inject their instruction as a task hint and resume the autonomous Mission Task instead of
	// letting /chat run ad-hoc Bash loops inline!
	if res.AlreadyOnboarded {
		if effEngine == "deep" && isTaskCapableChatAgent(c.AgentKey) && wantsDeepMissionExecution(userMsg) {
			resumed, taskStatus := s.steerAndEnsureDeepTaskRunning(res.TaskID, userMsg)
			if resumed || taskStatus == "running" || taskStatus == "queued" {
				actionLabel := "steered"
				if resumed {
					actionLabel = "resumed"
				}
				return formatDeepScanDelegatorDirective(res.TaskID, res.Target, actionLabel, taskStatus, "", res.MissionBrief)
			}
		}
		return ""
	}
	summary := fmt.Sprintf("[Auto-Pipeline] Created ARTEX Mission Task #%d (%s)", res.TaskID, res.Target)
	if res.WorkspacePath != "" {
		summary += fmt.Sprintf(" · Shared Folder: %s", res.WorkspacePath)
	}
	detailRaw, _ := json.Marshal(res)
	_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{
		Worker:  c.AgentKey,
		Kind:    "text",
		Summary: summary,
		Detail:  string(detailRaw),
	})
	if effEngine == "quick" {
		return fmt.Sprintf(
			"[System Auto-Onboard Pipeline — QUICK SCAN RUNNING] Mission Task #%d is ALREADY created and the Quick Scan Gate Pipeline (deterministic scanners + single-model Quick Scan orchestrator) is actively running in the background for %s:\n%s\n"+
				"CRITICAL INSTRUCTIONS:\n"+
				"1. Do NOT run duplicate curl/nmap/Bash recon or TodoWrite pentest loops in this chat — Quick Scan is already executing Gates G1–G6 on Task #%d.\n"+
				"2. Reply concisely in Thai confirming that Quick Scan has started on Task #%d, share the link /function/tasks/detail?id=%d (Governance & Safety tab) so the operator can watch the live Gate Scorecard & Trust Score, and ask if they want to wait for results or run anything else.\n\n",
			res.TaskID, res.Target, string(detailRaw), res.TaskID, res.TaskID, res.TaskID,
		)
	}
	if isTaskCapableChatAgent(c.AgentKey) {
		return formatDeepScanDelegatorDirective(res.TaskID, res.Target, "created", "running", string(detailRaw), res.MissionBrief)
	}
	return fmt.Sprintf(
		"[System Auto-Onboard Pipeline] Mission Task #%d is ALREADY created and linked for %s:\n%s\n"+
			"End-to-End Pipeline Instructions:\n"+
			"1. Do NOT ask the user to create a task or call start_target_assessment again for this target.\n"+
			"2. Inspect the target or attached files/shared workspace thoroughly using Read/Bash/Skill/MCP tools; record confirmed technical observations via record_fact and vulnerabilities via report_finding on Task #%d.\n"+
			"3. When producing a formal/detailed report (or when the user requested a full end-to-end report), call generate_task_report(task_id=\"%d\") so Report Studio launches a persistent background job filling every template section & table via the Completeness Gate and immediately returns job_id + report_tab_url without blocking.\n\n",
		res.TaskID, res.Target, string(detailRaw), res.TaskID, res.TaskID,
	)
}

// wantsDeepMissionExecution detects when an operator in Deep Scan mode is asking for
// active investigation/testing/continuation on an already-linked task (as opposed to
// asking a status question, pure report generation, or general chat).
func wantsDeepMissionExecution(userMsg string) bool {
	if isStatusOrQuestionOnlyMsg(userMsg) {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(userMsg))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "/deepscan") || strings.HasPrefix(low, "/scan") || strings.HasPrefix(low, "/pentest") {
		return true
	}
	// Pure report generation requests should run Report Studio directly, not wake deep recon workers.
	isReportOnly := (strings.Contains(low, "รายงาน") || strings.Contains(low, "report") || strings.Contains(low, "docx")) &&
		!strings.Contains(low, "สแกน") && !strings.Contains(low, "ตรวจเพิ่ม") && !strings.Contains(low, "เจาะ") && !strings.Contains(low, "scan") && !strings.Contains(low, "test")
	if isReportOnly {
		return false
	}
	execTokens := []string{
		"สแกน", "ตรวจเพิ่ม", "ตรวจลึก", "ตรวจเชิงลึก", "ตรวจสอบ", "ทดสอบ", "เจาะ", "ขยาย",
		"ทำต่อ", "รันต่อ", "ลุยต่อ", "เริ่มงาน", "เปิด task", "รัน task",
		"deep scan", "deepscan", "pentest", "scan", "audit", "exploit", "fuzz", "investigate", "test ",
	}
	for _, tok := range execTokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func (s *Server) steerAndEnsureDeepTaskRunning(taskID int64, userMsg string) (resumed bool, status string) {
	if s == nil || s.m == nil || taskID <= 0 {
		return false, ""
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return false, ""
	}
	cleanMsg := strings.TrimSpace(userMsg)
	if t.Store != nil && cleanMsg != "" {
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": cleanMsg}, 0, "active", "operator", nil)
	}
	curStatus := s.resolvedTaskStatus(t)
	if curStatus == "paused" {
		if queued, err := s.admitPausedTask(t); err == nil {
			if queued {
				return true, "queued"
			}
			return true, "running"
		}
	}
	// If the linked task had already settled to a terminal state (e.g. "done"/"stopped"/"timeout")
	// and the operator asks to continue/investigate further in the same chat, ensure there is at
	// least one open goal node and cleanly revive the task so Planner + Workers execute!
	if isTerminalStatus(curStatus) {
		if t.Store != nil {
			if hasOpen, err := t.Store.HasOpenGoal(); err == nil && !hasOpen && cleanMsg != "" {
				goalText := cleanMsg
				if len(goalText) > 500 {
					goalText = goalText[:500] + "..."
				}
				if gid, aerr := t.Store.AddNode(db.KindGoal, map[string]any{"text": goalText}, 10, "open", "operator", nil); aerr == nil && gid > 0 {
					if origin, _ := t.Store.OriginFactID(); origin > 0 {
						_ = t.Store.Link(origin, db.RelSpawns, gid)
					}
				}
			}
		}
		s.reviveTask(t)
		after := s.resolvedTaskStatus(t)
		if after == "" {
			after = "running"
		}
		return true, after
	}
	if curStatus == "running" {
		t.Notify()
	}
	return false, curStatus
}

func formatDeepScanDelegatorDirective(taskID int64, target, actionLabel, taskStatus, detailJSON string, brief *quickscan.MissionBrief) string {
	header := fmt.Sprintf("[System Auto-Onboard Pipeline — DEEP SCAN MISSION %s (%s)] Autonomous Mission Task #%d (Planner + Workers + Exploration Graph) is %s for %s",
		strings.ToUpper(actionLabel), taskStatus, taskID, actionLabel, strings.TrimSpace(target))
	if brief != nil {
		header += "\n" + brief.FormatForTaskGoal("")
	}
	if detailJSON != "" {
		header += "\nDetails: " + detailJSON
	}
	return fmt.Sprintf(
		"%s\n"+
			"CRITICAL UNIFIED COMMANDER RULES (Deep Scan Mode — All Operational Chat Agents):\n"+
			"1. Do NOT run duplicate curl/nmap/Bash recon, exploitation scripts, or TodoWrite pentest loops in this chat — Autonomous Mission Task #%d's Planner & Workers are ALREADY executing this mission in Tasks & Graph according to the Case Assessment Brief above (and running Bash inline here duplicates work and competes for the same local GPU slot).\n"+
			"2. Do NOT ask the user to create a task or call start_target_assessment again for this target.\n"+
			"3. Act as the Unified Chat Commander: reply concisely in Thai presenting (a) what the system assessed this case requires (ประเภทเคส, คำถามหลัก, ผลลัพธ์ที่คาดหวัง, แนวทางการตรวจ, และสิ่งที่ไม่เกี่ยวข้องที่จะข้าม), (b) confirmation that Autonomous Mission Task #%d is %s (%s), and (c) clickable live links (/function/tasks/detail?id=%d, /function/assets, /function/findings). You can steer workers via add_task_hint and inspect worker results via get_task_graph / list_task_worker_traces anytime.\n"+
			"4. When the operator asks for a formal report once findings are ready, call generate_task_report(task_id=\"%d\") — NEVER hand-build .docx files in Bash when Report Studio is available.\n\n",
		header, taskID, taskID, actionLabel, taskStatus, taskID, taskID,
	)
}

func reportStudioBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("REPORT_STUDIO_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/reports"
}

func (s *Server) toolListReportTemplates() actool.CoreTool {
	return roTool(
		"list_report_templates",
		"List all available Report Studio templates (.docx and .md, including built-in NCSA TLP:AMBER, Full Pentest, Script Forensics, and custom user-uploaded templates) along with their extracted required sections and tables.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, reportStudioBaseURL()+"/templates", nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cl := &http.Client{Timeout: 15 * time.Second}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("cannot reach Report Studio API: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf(fmt.Sprintf("Report Studio HTTP %d: %s", resp.StatusCode, string(raw))), nil
			}
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) toolGenerateTaskReport() actool.CoreTool {
	return wrTool(
		"generate_task_report",
		"Launch a deep, template-driven Word (.docx) and Markdown (.md) technical report generation job for an ARTEX Mission Task via Report Studio's multi-pass Section-by-Section Completeness Gate. Runs asynchronously on the backend by default (wait=false) so it returns immediately with job_id and report_tab_url (/function/tasks/detail?id=<tid>&tab=report) without hitting tool/turn timeouts, and automatically deduplicates if a job for this task is already running. IMPORTANT: Before calling this tool, ensure all newly confirmed vulnerabilities and technical discoveries from this chat are persisted via report_finding and record_fact.",
		objSchema(map[string]any{
			"task_id":               strParam("optional ARTEX task id (defaults to the current conversation's linked task or active shared task)"),
			"template_id":           strParam("optional template id from list_report_templates (defaults to the user's default template)"),
			"model":                 strParam("optional model alias to write sections (default: orchestrator)"),
			"workspace_path":        strParam("optional shared /workspace/... folder path to include per-file inventory in the report"),
			"extra_notes":           strParam("optional focus notes or key highlights to emphasize in the report"),
			"title":                 strParam("optional custom report title"),
			"wait":                  map[string]any{"type": "boolean", "description": "optional: wait synchronously until generation completes (default false; keep false to avoid context deadline exceeded)"},
			"confirm_all_persisted": map[string]any{"type": "boolean", "description": "optional: set true only after confirming zero new findings/facts remain unrecorded via report_finding/record_fact"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID              json.RawMessage `json:"task_id"`
				TemplateID          string          `json:"template_id"`
				Model               string          `json:"model"`
				WorkspacePath       string          `json:"workspace_path"`
				ExtraNotes          string          `json:"extra_notes"`
				Title               string          `json:"title"`
				Wait                bool            `json:"wait"`
				ConfirmAllPersisted bool            `json:"confirm_all_persisted"`
			}
			_ = json.Unmarshal(in, &a)

			convID := intercept.ConvIDFromContext(ctx)
			tid := parseProfileID(a.TaskID)
			if tid <= 0 {
				if convID > 0 && s.m != nil && s.m.pg != nil {
					if links, err := s.m.pg.ListConversationLinks(convID); err == nil {
						for _, l := range links {
							if l.TaskID != nil && *l.TaskID > 0 {
								tid = *l.TaskID
								break
							}
						}
					}
				}
			}
			active := s.loadSharedContext()
			if tid <= 0 {
				tid = active.TaskID
			}

			// Pre-Report Persistence Gate: if this chat ran multiple technical probes
			// (Bash/computer_use/ExecuteExtraTool/WebFetch) without recording ANY
			// report_finding or record_fact in this chat, pause once and instruct the
			// agent to persist new discoveries first (or confirm_all_persisted=true).
			if !a.ConfirmAllPersisted && convID > 0 && tid > 0 {
				if gateMsg := s.checkChatPreReportPersistence(convID, tid); gateMsg != nil {
					return jsonResult(gateMsg)
				}
			}
			wsPath := strings.TrimSpace(a.WorkspacePath)
			if isLegacyUnscopedSharedPath(wsPath) {
				wsPath = ""
			}
			if wsPath == "" && tid > 0 {
				if active.TaskID == tid && workspacePathBelongsToScope(active.WorkspacePath, tid, 0) {
					wsPath = active.WorkspacePath
				} else {
					wsPath = s.resolveExistingTaskWorkspace(tid)
				}
			}

			payload, _ := json.Marshal(map[string]any{
				"task_id":        tid,
				"template_id":    strings.TrimSpace(a.TemplateID),
				"model":          strings.TrimSpace(a.Model),
				"workspace_path": wsPath,
				"extra_notes":    strings.TrimSpace(a.ExtraNotes),
				"title":          strings.TrimSpace(a.Title),
				"wait":           a.Wait,
			})

			// Async dispatch (default) uses a detached short timeout so even near-end-of-turn
			// wrap-up calls succeed cleanly in <1s without inheriting an expiring turn ctx.
			var reqCtx context.Context
			var cancel context.CancelFunc
			httpTimeout := 25 * time.Second
			if a.Wait {
				reqCtx, cancel = context.WithTimeout(ctx, 10*time.Minute)
				httpTimeout = 10 * time.Minute
			} else {
				reqCtx, cancel = context.WithTimeout(context.Background(), 25*time.Second)
			}
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, reportStudioBaseURL()+"/generate", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			cl := &http.Client{Timeout: httpTimeout}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("Report Studio generate failed: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf(fmt.Sprintf("Report Studio HTTP %d: %s", resp.StatusCode, string(raw))), nil
			}
			var parsed struct {
				OK     bool           `json:"ok"`
				Error  string         `json:"error"`
				JobID  string         `json:"job_id"`
				Reused bool           `json:"reused"`
				Job    map[string]any `json:"job"`
				Report map[string]any `json:"report"`
			}
			if json.Unmarshal(raw, &parsed) == nil && parsed.OK {
				if parsed.Report != nil {
					return jsonResult(map[string]any{
						"ok":                true,
						"status":            "completed",
						"task_id":           parsed.Report["task_id"],
						"report_id":         parsed.Report["id"],
						"title":             parsed.Report["title"],
						"template_name":     parsed.Report["template_name"],
						"stats":             parsed.Report["stats"],
						"download_docx_url": parsed.Report["download_docx_url"],
						"download_md_url":   parsed.Report["download_md_url"],
						"report_tab_url":    fmt.Sprintf("/function/tasks/detail?id=%d&tab=report", tid),
						"note":              "Report generated via Completeness Gate. Present both download_docx_url and download_md_url as clickable links to the operator.",
					})
				}
				if parsed.JobID != "" {
					status := "queued"
					stage := ""
					if parsed.Job != nil {
						if st, ok := parsed.Job["status"].(string); ok && st != "" {
							status = st
						}
						if sg, ok := parsed.Job["stage"].(string); ok {
							stage = sg
						}
					}
					return jsonResult(map[string]any{
						"ok":             true,
						"status":         status,
						"reused":         parsed.Reused,
						"task_id":        tid,
						"job_id":         parsed.JobID,
						"stage":          stage,
						"report_tab_url": fmt.Sprintf("/function/tasks/detail?id=%d&tab=report", tid),
						"status_url":     fmt.Sprintf("/model-studio-api/reports/job?job_id=%s", parsed.JobID),
						"note":           "Report Studio background job started on the backend. It continues independently after this turn finishes — tell the operator to track live progress and download .docx/.md in the Report tab (report_tab_url).",
					})
				}
			}
			return actool.Text(string(raw)), nil
		},
	)
}

type chatPersistenceCounts struct {
	TechToolCalls        int
	ReportFindingCalls   int
	RecordFactCalls      int
	ExistingTaskFindings int
	ExistingTaskFacts    int
}

// evaluatePreReportPersistenceGate enforces the Pre-Report Persistence Check:
// if a /chat session ran >=3 technical probes (Bash/computer_use/ExecuteExtraTool/WebFetch)
// without persisting ANY finding (`report_finding`) or fact (`record_fact`), return a
// structured warning payload requiring the agent to persist discoveries first (or explicitly
// confirm `confirm_all_persisted: true` when genuinely zero new findings/facts exist).
func evaluatePreReportPersistenceGate(taskID int64, counts chatPersistenceCounts) map[string]any {
	if taskID <= 0 || counts.TechToolCalls < 3 || counts.ReportFindingCalls > 0 || counts.RecordFactCalls > 0 {
		return nil
	}
	return map[string]any{
		"ok":                       false,
		"needs_persistence":        true,
		"task_id":                  taskID,
		"tech_tool_calls_in_chat":  counts.TechToolCalls,
		"report_finding_in_chat":   counts.ReportFindingCalls,
		"record_fact_in_chat":      counts.RecordFactCalls,
		"existing_task_findings":   counts.ExistingTaskFindings,
		"existing_task_facts":      counts.ExistingTaskFacts,
		"instruction": fmt.Sprintf(
			"PRE-REPORT PERSISTENCE GATE: You executed %d technical investigation tool call(s) in this chat linked to Task #%d "+
				"(DB currently has %d finding(s) and %d fact(s)), yet you called report_finding 0 times and record_fact 0 times in this conversation! "+
				"Note: Task status 'Paused' ONLY pauses background Deep Scan workers — Task #%d's database is 100%% writable. "+
				"BEFORE generating any report, call list_findings(task_id=%d), then persist every newly confirmed vulnerability via report_finding(task_id=%d, ...) "+
				"and consolidate key technical observations (ports, banners, TLS/NTLM info, auth/negative checks) via record_fact(task_id=%d, ...). "+
				"Once persisted — OR if you verified genuinely zero new findings/facts exist beyond what is already recorded — call generate_task_report(task_id=\"%d\", confirm_all_persisted=true).",
			counts.TechToolCalls, taskID, counts.ExistingTaskFindings, counts.ExistingTaskFacts,
			taskID, taskID, taskID, taskID, taskID,
		),
	}
}

func (s *Server) checkChatPreReportPersistence(convID, taskID int64) map[string]any {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 || taskID <= 0 {
		return nil
	}
	var c chatPersistenceCounts
	_ = s.m.pg.QueryRow(`
		SELECT
			COALESCE(SUM(CASE WHEN tool IN ('Bash', 'computer_use', 'ExecuteExtraTool', 'WebFetch') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN tool = 'report_finding' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN tool = 'record_fact' THEN 1 ELSE 0 END), 0)
		FROM conversation_activities
		WHERE conversation_id = $1 AND kind = 'tool_use'`, convID).Scan(&c.TechToolCalls, &c.ReportFindingCalls, &c.RecordFactCalls)
	_ = s.m.pg.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id = $1`, taskID).Scan(&c.ExistingTaskFindings)
	_ = s.m.pg.QueryRow(`
		SELECT COUNT(*) FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.id = $1 AND n.kind = 'fact'`, taskID).Scan(&c.ExistingTaskFacts)
	return evaluatePreReportPersistenceGate(taskID, c)
}

// buildLinkedTaskPersistenceDirective injects a concise reminder on /chat turns linked
// to an existing Mission Task so the agent always persists confirmed findings & facts
// into the Task DB (even when background Deep Scan workers are Paused) before building reports.
func (s *Server) buildLinkedTaskPersistenceDirective(convID int64, userMsg string) string {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return ""
	}
	var tid int64
	var target string
	err := s.m.pg.QueryRow(`
		SELECT l.task_id, COALESCE(l.target, '')
		FROM conversation_links l
		JOIN tasks t ON t.id = l.task_id
		WHERE l.conversation_id = $1 AND l.task_id IS NOT NULL AND t.deleted_at IS NULL
		ORDER BY l.created_at DESC, l.id DESC
		LIMIT 1`, convID).Scan(&tid, &target)
	if err != nil || tid <= 0 {
		return ""
	}
	var findingCount, factCount int
	_ = s.m.pg.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id = $1`, tid).Scan(&findingCount)
	_ = s.m.pg.QueryRow(`
		SELECT COUNT(*) FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.id = $1 AND n.kind = 'fact'`, tid).Scan(&factCount)

	low := strings.ToLower(strings.TrimSpace(userMsg))
	isReportReq := strings.Contains(low, "รายงาน") || strings.Contains(low, "report") || strings.Contains(low, "docx") || strings.Contains(low, "สรุปผล")
	extra := ""
	if isReportReq {
		extra = " Because this turn requests a report, you MUST first check list_findings and persist EVERY newly confirmed vulnerability via report_finding and key technical observations via record_fact BEFORE calling generate_task_report or writing any .docx/.md file."
	}
	return fmt.Sprintf(
		"[Linked Task #%d (%s) Persistence Rule: DB currently has %d finding(s), %d fact(s). Even if Task #%d is Paused (background Deep Scan workers paused), its database is 100%% writable — ALWAYS persist every newly confirmed vulnerability via report_finding(task_id=%d, ...) and key technical discoveries via record_fact(task_id=%d, ...) so the Findings tab & Report Studio stay 100%% synchronized.%s]",
		tid, strings.TrimSpace(target), findingCount, factCount, tid, tid, tid, extra,
	)
}

func (s *Server) toolStartTargetAssessment() actool.CoreTool {
	return wrTool(
		"start_target_assessment",
		"Unified end-to-end target onboarding and assessment launcher. Automatically performs in one flow: "+
			"(1) Company & Scope creation/update (companies + company_scope), "+
			"(2) Initial Assets & HTTP Services registration (assets), "+
			"(3) ScopeSentry ASM project creation & node/template scan launch (create_project + create_scan_task), "+
			"(4) ARTEX Autonomous Task & Exploration Graph creation bound to the company scope (spawn_task), "+
			"(5) Conversation linkage so the Chat Pipeline Bar, Target Assets & Scope, Recon Inventory, Tasks & Graph, and Findings stay continuously connected.",
		objSchema(map[string]any{
			"target":             strParam("single target URL, domain, IP, or CIDR (may be combined with targets)"),
			"targets":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "list of target URLs, domains, IPs, or CIDRs"},
			"company":            strParam("optional: organization/project name (auto-derived from root domain/target when omitted)"),
			"company_id":         map[string]any{"type": "integer", "description": "optional: existing company id to attach scope/assets to"},
			"scope":              strParam("optional: extra scope rules (domains/IPs/CIDRs, newline or comma separated)"),
			"description":        strParam("optional: short title for the assessment task"),
			"goal":               strParam("optional: assessment objective for the autonomous exploration engine"),
			"launch_scopesentry": map[string]any{"type": "boolean", "description": "create ScopeSentry project and start ASM scan task (default true)"},
			"launch_artex_task":  map[string]any{"type": "boolean", "description": "create & start ARTEX autonomous task + exploration graph (default true)"},
			"seed_first_intent":  map[string]any{"type": "boolean", "description": "seed an immediate initial exploration intent on the ARTEX task (default true)"},
			"llm_profile_id":     map[string]any{"type": "integer", "description": "optional LLM profile id for the ARTEX task"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target            string          `json:"target"`
				Targets           []string        `json:"targets"`
				Company           string          `json:"company"`
				CompanyID         json.RawMessage `json:"company_id"`
				Scope             string          `json:"scope"`
				Description       string          `json:"description"`
				Goal              string          `json:"goal"`
				LaunchScopeSentry *bool           `json:"launch_scopesentry"`
				LaunchArtexTask   *bool           `json:"launch_artex_task"`
				SeedFirstIntent   *bool           `json:"seed_first_intent"`
				LLMProfileID      json.RawMessage `json:"llm_profile_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			res, err := s.runTargetAssessment(ctx, targetAssessmentParams{
				Target:            a.Target,
				Targets:           a.Targets,
				Company:           a.Company,
				CompanyID:         parseProfileID(a.CompanyID),
				Scope:             a.Scope,
				Description:       a.Description,
				Goal:              a.Goal,
				LaunchScopeSentry: a.LaunchScopeSentry == nil || *a.LaunchScopeSentry,
				LaunchArtexTask:   a.LaunchArtexTask == nil || *a.LaunchArtexTask,
				SeedFirstIntent:   a.SeedFirstIntent == nil || *a.SeedFirstIntent,
				LLMProfileID:      parseProfileID(a.LLMProfileID),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

func (s *Server) toolSyncScopeSentryAssets() actool.CoreTool {
	return wrTool(
		"sync_scopesentry_assets",
		"Pull discovered subdomains, HTTP/TCP services, apps, IPs, and vulnerabilities from ScopeSentry ASM back into ARTEX Assets & Findings, recompute company attribution, attach company assets to an ARTEX task, and wake the task engine.",
		objSchema(map[string]any{
			"project_id":          strParam("optional: ScopeSentry project ObjectID (auto-resolved from current chat links when omitted)"),
			"scopesentry_task_id": strParam("optional: ScopeSentry task name to filter by"),
			"task_id":             strParam("optional: ARTEX task id to attach synced assets & findings to (auto-resolved from chat links when omitted)"),
			"company_id":          map[string]any{"type": "integer", "description": "optional: company id (uses ScopeSentry project metadata / attribution when omitted)"},
			"asset_types":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional: subset of subdomain, service, app, vulnerability (defaults to all four)"},
			"page_size":           map[string]any{"type": "integer", "description": "optional page size (default 100)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ProjectID  string   `json:"project_id"`
				SSTask     string   `json:"scopesentry_task_id"`
				TaskID     string   `json:"task_id"`
				CompanyID  int64    `json:"company_id"`
				AssetTypes []string `json:"asset_types"`
				PageSize   int      `json:"page_size"`
			}
			_ = json.Unmarshal(in, &a)

			taskID, _ := strconv.ParseInt(strings.TrimSpace(a.TaskID), 10, 64)
			projectID := strings.TrimSpace(a.ProjectID)

			if convID := intercept.ConvIDFromContext(ctx); convID > 0 && s.m.pg != nil {
				if links, err := s.m.pg.ListConversationLinks(convID); err == nil {
					for _, l := range links {
						if projectID == "" && l.ScopeSentryProjectID != "" {
							projectID = l.ScopeSentryProjectID
						}
						if taskID == 0 && l.TaskID != nil && *l.TaskID > 0 {
							taskID = *l.TaskID
						}
					}
				}
			}

			opts := ssSyncOpts{
				AssetTypes:    a.AssetTypes,
				CreateCompany: true,
				TaskID:        taskID,
				PageSize:      a.PageSize,
			}
			switch {
			case projectID != "":
				opts.Dimension = "project"
				opts.Targets = []string{projectID}
			case strings.TrimSpace(a.SSTask) != "":
				opts.Dimension = "task"
				opts.Targets = []string{strings.TrimSpace(a.SSTask)}
			default:
				opts.AllProjects = true
			}

			_, _ = s.ensureScopeSentryMCP(ctx)
			res, err := s.syncScopeSentry(ctx, opts)
			if err != nil {
				return actool.Errorf("sync_scopesentry_assets failed: " + err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

// ---------- Conversation Live Pipeline Links HTTP API ----------

type enrichedConversationLink struct {
	db.ConversationLink
	CompanyName       string `json:"company_name,omitempty"`
	CompanyAssetCount int    `json:"company_asset_count"`
	TaskDescription   string `json:"task_description,omitempty"`
	TaskStatus        string `json:"task_status,omitempty"`
	TaskAssetCount    int    `json:"task_asset_count"`
	TaskFindingCount  int    `json:"task_finding_count"`
	TaskNodeCount     int    `json:"task_node_count"`
	SSProgress        *int   `json:"scopesentry_progress,omitempty"`
	SSStatus          *int   `json:"scopesentry_status,omitempty"`
	SSTaskName        string `json:"scopesentry_task_name,omitempty"`
}

func (s *Server) buildEnrichedConvLinks(ctx context.Context, convID int64, liveSS bool) ([]enrichedConversationLink, error) {
	pg := s.m.pg
	links, err := pg.ListConversationLinks(convID)
	if err != nil {
		return nil, err
	}
	as := s.assetStore()
	cs := s.companyStore()

	var ssClient *mcphttp.Client
	if liveSS {
		hasSS := false
		for _, l := range links {
			if l.ScopeSentryTaskID != "" {
				hasSS = true
				break
			}
		}
		if hasSS {
			lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if cl, cerr := s.scopeSentryClient(lctx); cerr == nil {
				ssClient = cl
				defer ssClient.Close()
			}
		}
	}

	out := make([]enrichedConversationLink, 0, len(links))
	for _, l := range links {
		item := enrichedConversationLink{ConversationLink: l}
		if l.CompanyID != nil && *l.CompanyID > 0 && cs != nil {
			if c, cerr := cs.GetCompany(*l.CompanyID); cerr == nil && c != nil {
				item.CompanyName = c.Name
			}
			if as != nil {
				if cnt, cerr := as.CountByCompany(*l.CompanyID, ""); cerr == nil {
					item.CompanyAssetCount = cnt
				}
			}
		}
		if l.TaskID != nil && *l.TaskID > 0 {
			tidStr := strconv.FormatInt(*l.TaskID, 10)
			if t, ok := s.m.Task(tidStr); ok && t != nil {
				item.TaskDescription = t.Description
				item.TaskStatus = s.deriveTaskStatus(t)
				if counts, cerr := t.Store.Stats(); cerr == nil {
					for _, c := range counts {
						item.TaskNodeCount += c
					}
					item.TaskFindingCount = counts[db.KindFinding]
				}
			} else {
				var desc, status string
				var expID int64
				if pg.QueryRow(`SELECT description, status, exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, *l.TaskID).Scan(&desc, &status, &expID) == nil {
					item.TaskDescription = desc
					item.TaskStatus = status
					_ = pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&item.TaskNodeCount)
				}
			}
			if item.TaskFindingCount == 0 {
				_ = pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, *l.TaskID).Scan(&item.TaskFindingCount)
			}
			if as != nil {
				if byType, cerr := as.CountsByTypeForTask(*l.TaskID); cerr == nil {
					for _, cnt := range byType {
						item.TaskAssetCount += cnt
					}
				}
			}
		}
		if ssClient != nil && l.ScopeSentryTaskID != "" {
			lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if text, cerr := ssClient.Call(lctx, "get_task", map[string]any{"id": l.ScopeSentryTaskID}); cerr == nil {
				var tinfo struct {
					Name     string `json:"name"`
					Status   int    `json:"status"`
					Progress int    `json:"progress"`
				}
				if json.Unmarshal([]byte(text), &tinfo) == nil && tinfo.Name != "" {
					item.SSTaskName = tinfo.Name
					st, pr := tinfo.Status, tinfo.Progress
					item.SSStatus = &st
					item.SSProgress = &pr
				}
			}
			cancel()
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Server) pgConversationLinks(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	liveSS := r.URL.Query().Get("live") == "1"
	links, err := s.buildEnrichedConvLinks(r.Context(), c.ID, liveSS)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"links": links})
}

func (s *Server) pgSyncConversationPipeline(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	links, err := pg.ListConversationLinks(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var projectIDs []string
	seenProj := map[string]bool{}
	var taskID int64
	for _, l := range links {
		if l.ScopeSentryProjectID != "" && !seenProj[l.ScopeSentryProjectID] {
			seenProj[l.ScopeSentryProjectID] = true
			projectIDs = append(projectIDs, l.ScopeSentryProjectID)
		}
		if taskID == 0 && l.TaskID != nil && *l.TaskID > 0 {
			taskID = *l.TaskID
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	var syncRes *ssSyncResult
	opts := ssSyncOpts{
		AssetTypes:    []string{"subdomain", "service", "app", "vulnerability"},
		CreateCompany: true,
		TaskID:        taskID,
		PageSize:      syncDefaultPage,
	}
	if len(projectIDs) > 0 {
		opts.Dimension = "project"
		opts.Targets = projectIDs
	} else {
		opts.AllProjects = true
	}
	_, _ = s.ensureScopeSentryMCP(ctx)
	if rres, serr := s.syncScopeSentry(ctx, opts); serr == nil {
		syncRes = rres
	} else {
		syncRes = &ssSyncResult{
			Synced:   map[string]int{"subdomain": 0, "app": 0, "service": 0, "ip": 0, "vulnerability": 0},
			Warnings: []string{"ScopeSentry sync skipped: " + serr.Error()},
		}
	}
	if taskID > 0 {
		if linked, lerr := pg.SyncTaskCompanyAssets(taskID); lerr == nil {
			syncRes.TaskAssetsLinked = linked
		}
	}
	syncRes.FindingsSynced += s.syncReportsDir()

	enriched, _ := s.buildEnrichedConvLinks(ctx, c.ID, true)
	writeJSON(w, 200, map[string]any{
		"ok":    true,
		"sync":  syncRes,
		"links": enriched,
	})
}
