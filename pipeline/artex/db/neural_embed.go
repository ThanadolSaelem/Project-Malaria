package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultNeuralEmbedURL   = "http://host.docker.internal:8095/v1/embeddings"
	defaultNeuralEmbedModel = "embedding"
	defaultNeuralEmbedDim   = 1024
	minNeuralEmbedDim       = 64
	maxNeuralEmbedDim       = 2048
	neuralQueryInstruction  = "Instruct: Given a cybersecurity or penetration testing query, retrieve relevant attack playbooks, vulnerabilities, or technical documentation\nQuery: "
	neuralMaxInputChars     = 12000
	neuralCooldownDuration  = 10 * time.Second
	neuralQueryCacheTTL     = 10 * time.Minute
	neuralQueryCacheMax     = 256
)

// NeuralEmbeddingConfig holds resolved runtime settings for the local/remote neural embedding endpoint.
type NeuralEmbeddingConfig struct {
	URL     string
	Model   string
	Dim     int
	Enabled bool
}

// NeuralEmbeddingStatus reports live dual-column RAG state to the UI and observability endpoints.
type NeuralEmbeddingStatus struct {
	Enabled         bool   `json:"enabled"`
	Online          bool   `json:"online"`
	Mode            string `json:"mode"` // "neural_hybrid" | "hash_fallback"
	URL             string `json:"url"`
	Model           string `json:"model"`
	Dim             int    `json:"dim"`
	PlaybooksTotal  int    `json:"playbooks_total"`
	PlaybooksNeural int    `json:"playbooks_neural"`
	DocChunksTotal  int    `json:"doc_chunks_total"`
	DocChunksNeural int    `json:"doc_chunks_neural"`
	LastError       string `json:"last_error,omitempty"`
}

// ReembedResult summarizes a batch re-indexing run across semantic_playbooks and project_doc_chunks.
type ReembedResult struct {
	PlaybooksUpdated int                   `json:"playbooks_updated"`
	DocChunksUpdated int                   `json:"doc_chunks_updated"`
	ElapsedMs        int64                 `json:"elapsed_ms"`
	Status           NeuralEmbeddingStatus `json:"embedding_status"`
}

// GetNeuralEmbeddingConfig resolves env settings:
//
//	ARTEX_EMBED_URL   = OpenAI-compatible /v1/embeddings URL (set to "off"/"disabled" to disable)
//	ARTEX_EMBED_MODEL = model alias sent in payload (default: "embedding")
//	ARTEX_EMBED_DIM   = target Matryoshka/column dimension (default: 1024)
func GetNeuralEmbeddingConfig() NeuralEmbeddingConfig {
	rawURL := strings.TrimSpace(os.Getenv("ARTEX_EMBED_URL"))
	lowURL := strings.ToLower(rawURL)
	if lowURL == "off" || lowURL == "none" || lowURL == "false" || lowURL == "disabled" {
		return NeuralEmbeddingConfig{Enabled: false, Dim: defaultNeuralEmbedDim}
	}
	if rawURL == "" {
		rawURL = defaultNeuralEmbedURL
	}
	model := strings.TrimSpace(os.Getenv("ARTEX_EMBED_MODEL"))
	if model == "" {
		model = defaultNeuralEmbedModel
	}
	dim := defaultNeuralEmbedDim
	if rawDim := strings.TrimSpace(os.Getenv("ARTEX_EMBED_DIM")); rawDim != "" {
		if parsed, err := strconv.Atoi(rawDim); err == nil {
			if parsed < minNeuralEmbedDim {
				parsed = minNeuralEmbedDim
			}
			if parsed > maxNeuralEmbedDim {
				parsed = maxNeuralEmbedDim
			}
			dim = parsed
		}
	}
	return NeuralEmbeddingConfig{
		URL:     rawURL,
		Model:   model,
		Dim:     dim,
		Enabled: true,
	}
}

type cachedQueryVec struct {
	vec       string
	model     string
	expiresAt time.Time
}

type neuralEmbedClient struct {
	mu          sync.Mutex
	httpClient  *http.Client
	batchClient *http.Client
	failUntil   time.Time
	lastErr     string
	lastOK      time.Time
	queryCache  map[string]cachedQueryVec
}

var defaultNeuralClient = &neuralEmbedClient{
	httpClient:  &http.Client{Timeout: 4 * time.Second},
	batchClient: &http.Client{Timeout: 30 * time.Second},
	queryCache:  make(map[string]cachedQueryVec),
}

// resetNeuralClientState clears cooldown/cache (used in tests and explicit re-embed triggers).
func resetNeuralClientState() {
	defaultNeuralClient.mu.Lock()
	defaultNeuralClient.failUntil = time.Time{}
	defaultNeuralClient.lastErr = ""
	defaultNeuralClient.queryCache = make(map[string]cachedQueryVec)
	defaultNeuralClient.mu.Unlock()
}

func truncateEmbedInput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= neuralMaxInputChars {
		return s
	}
	// Cut cleanly on UTF-8 rune boundary.
	r := []rune(s)
	if len(r) > neuralMaxInputChars/2 {
		r = r[:neuralMaxInputChars/2]
	}
	return string(r)
}

// projectAndNormalizeVector applies Matryoshka (MRL) truncation to targetDim + L2 normalization.
func projectAndNormalizeVector(raw []float64, targetDim int) ([]float64, error) {
	if len(raw) < targetDim {
		return nil, fmt.Errorf("embedding server returned %d dims, need at least %d", len(raw), targetDim)
	}
	out := make([]float64, targetDim)
	var normSq float64
	for i := 0; i < targetDim; i++ {
		v := raw[i]
		if math.IsNaN(v) || math.IsInf(v, 0) {
			v = 0
		}
		out[i] = v
		normSq += v * v
	}
	if normSq <= 0 {
		out[0] = 1.0
		return out, nil
	}
	inv := 1.0 / math.Sqrt(normSq)
	for i := range out {
		out[i] *= inv
	}
	return out, nil
}

func (c *neuralEmbedClient) requestEmbeddings(ctx context.Context, cfg NeuralEmbeddingConfig, inputs []string, bypassCooldown bool, useBatchTimeout bool) ([]string, error) {
	if !cfg.Enabled || len(inputs) == 0 {
		return nil, fmt.Errorf("neural embeddings disabled")
	}

	c.mu.Lock()
	if !bypassCooldown && time.Now().Before(c.failUntil) {
		errMsg := c.lastErr
		c.mu.Unlock()
		return nil, fmt.Errorf("embedding endpoint in cooldown: %s", errMsg)
	}
	c.mu.Unlock()

	cleaned := make([]string, len(inputs))
	for i, s := range inputs {
		t := truncateEmbedInput(s)
		if t == "" {
			t = "empty"
		}
		cleaned[i] = t
	}

	reqBody, err := json.Marshal(map[string]any{
		"model": cfg.Model,
		"input": cleaned,
	})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey := strings.TrimSpace(os.Getenv("ARTEX_EMBED_API_KEY")); apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	cli := c.httpClient
	if useBatchTimeout {
		cli = c.batchClient
	}
	resp, err := cli.Do(httpReq)
	if err != nil {
		c.recordFailure(err.Error())
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		c.recordFailure(err.Error())
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
		if len(msg) > 220 {
			msg = msg[:220]
		}
		c.recordFailure(msg)
		return nil, fmt.Errorf("embedding server %s", msg)
	}

	var parsed struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		c.recordFailure("invalid JSON: " + err.Error())
		return nil, err
	}
	if len(parsed.Data) != len(cleaned) {
		msg := fmt.Sprintf("expected %d embeddings, got %d", len(cleaned), len(parsed.Data))
		c.recordFailure(msg)
		return nil, fmt.Errorf("%s", msg)
	}

	out := make([]string, len(cleaned))
	for i, item := range parsed.Data {
		idx := item.Index
		if idx < 0 || idx >= len(out) {
			idx = i
		}
		vec, perr := projectAndNormalizeVector(item.Embedding, cfg.Dim)
		if perr != nil {
			c.recordFailure(perr.Error())
			return nil, perr
		}
		out[idx] = formatVectorLiteral(vec)
	}

	c.mu.Lock()
	c.failUntil = time.Time{}
	c.lastErr = ""
	c.lastOK = time.Now()
	c.mu.Unlock()
	return out, nil
}

func (c *neuralEmbedClient) recordFailure(msg string) {
	c.mu.Lock()
	c.failUntil = time.Now().Add(neuralCooldownDuration)
	c.lastErr = msg
	c.mu.Unlock()
}

// ComputeNeuralQueryEmbedding computes a query vector using Qwen3-Embedding instruction formatting
// with an in-memory TTL cache. Returns ("", "", false) immediately if the endpoint is unavailable.
func ComputeNeuralQueryEmbedding(query string) (vecLiteral string, modelName string, ok bool) {
	cfg := GetNeuralEmbeddingConfig()
	if !cfg.Enabled {
		return "", "", false
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return "", "", false
	}
	cacheKey := fmt.Sprintf("%s|%d|%s", cfg.Model, cfg.Dim, q)
	now := time.Now()

	defaultNeuralClient.mu.Lock()
	if hit, exists := defaultNeuralClient.queryCache[cacheKey]; exists && now.Before(hit.expiresAt) {
		defaultNeuralClient.mu.Unlock()
		return hit.vec, hit.model, true
	}
	defaultNeuralClient.mu.Unlock()

	formatted := neuralQueryInstruction + q
	vecs, err := defaultNeuralClient.requestEmbeddings(context.Background(), cfg, []string{formatted}, false, false)
	if err != nil || len(vecs) == 0 {
		return "", "", false
	}

	defaultNeuralClient.mu.Lock()
	if len(defaultNeuralClient.queryCache) >= neuralQueryCacheMax {
		defaultNeuralClient.queryCache = make(map[string]cachedQueryVec)
	}
	defaultNeuralClient.queryCache[cacheKey] = cachedQueryVec{
		vec:       vecs[0],
		model:     cfg.Model,
		expiresAt: now.Add(neuralQueryCacheTTL),
	}
	defaultNeuralClient.mu.Unlock()
	return vecs[0], cfg.Model, true
}

// ComputeNeuralDocumentEmbedding computes a single document vector (no query instruction prefix).
func ComputeNeuralDocumentEmbedding(text string) (vecLiteral string, modelName string, ok bool) {
	cfg := GetNeuralEmbeddingConfig()
	if !cfg.Enabled {
		return "", "", false
	}
	vecs, err := defaultNeuralClient.requestEmbeddings(context.Background(), cfg, []string{text}, false, false)
	if err != nil || len(vecs) == 0 {
		return "", "", false
	}
	return vecs[0], cfg.Model, true
}

// ComputeNeuralDocumentsBatch embeds a slice of documents in chunks of 16 for fast re-indexing.
func ComputeNeuralDocumentsBatch(texts []string) ([]string, string, error) {
	cfg := GetNeuralEmbeddingConfig()
	if !cfg.Enabled {
		return nil, "", fmt.Errorf("neural embeddings disabled")
	}
	if len(texts) == 0 {
		return []string{}, cfg.Model, nil
	}
	const batchSize = 16
	out := make([]string, 0, len(texts))
	for start := 0; start < len(texts); start += batchSize {
		end := start + batchSize
		if end > len(texts) {
			end = len(texts)
		}
		vecs, err := defaultNeuralClient.requestEmbeddings(context.Background(), cfg, texts[start:end], true, true)
		if err != nil {
			return nil, "", err
		}
		out = append(out, vecs...)
	}
	return out, cfg.Model, nil
}

// ensureNeuralVectorColumn ensures table.neural_embedding exists with vector(dim),
// plus neural_model TEXT and an HNSW cosine index. If ARTEX_EMBED_DIM changed since
// the column was created, it cleanly alters the column type (nulling old mismatched vectors
// so ReembedAllNeural can regenerate them).
func (d *DB) ensureNeuralVectorColumn(tableName, indexName string, dim int) error {
	if dim < minNeuralEmbedDim || dim > maxNeuralEmbedDim {
		dim = defaultNeuralEmbedDim
	}
	var currentType sql.NullString
	_ = d.QueryRow(`
SELECT format_type(a.atttypid, a.atttypmod)
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname = $1 AND a.attname = 'neural_embedding' AND a.attnum > 0 AND NOT a.attisdropped
LIMIT 1`, tableName).Scan(&currentType)

	wantType := fmt.Sprintf("vector(%d)", dim)
	if !currentType.Valid || currentType.String == "" {
		if _, err := d.Exec(fmt.Sprintf(`
ALTER TABLE %s ADD COLUMN IF NOT EXISTS neural_embedding %s;
ALTER TABLE %s ADD COLUMN IF NOT EXISTS neural_model TEXT NOT NULL DEFAULT '';
`, tableName, wantType, tableName)); err != nil {
			return err
		}
	} else if currentType.String != wantType {
		log.Printf("[rag] %s.neural_embedding dimension changed (%s -> %s); resetting column for re-index",
			tableName, currentType.String, wantType)
		if _, err := d.Exec(fmt.Sprintf(`
DROP INDEX IF EXISTS %s;
ALTER TABLE %s ALTER COLUMN neural_embedding TYPE %s USING NULL;
ALTER TABLE %s ADD COLUMN IF NOT EXISTS neural_model TEXT NOT NULL DEFAULT '';
UPDATE %s SET neural_model = '';
`, indexName, tableName, wantType, tableName, tableName)); err != nil {
			return err
		}
	} else {
		_, _ = d.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN IF NOT EXISTS neural_model TEXT NOT NULL DEFAULT '';`, tableName))
	}

	_, err := d.Exec(fmt.Sprintf(`
CREATE INDEX IF NOT EXISTS %s
    ON %s USING hnsw (neural_embedding vector_cosine_ops);
`, indexName, tableName))
	return err
}

// ProbeNeuralEmbedding performs a lightweight live check against the embedding server.
func ProbeNeuralEmbedding() (bool, string) {
	cfg := GetNeuralEmbeddingConfig()
	if !cfg.Enabled {
		return false, "disabled"
	}
	_, err := defaultNeuralClient.requestEmbeddings(context.Background(), cfg, []string{"ping"}, true, false)
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

// GetNeuralEmbeddingStatus returns live dual-column RAG coverage and endpoint status.
func (d *DB) GetNeuralEmbeddingStatus() NeuralEmbeddingStatus {
	cfg := GetNeuralEmbeddingConfig()
	st := NeuralEmbeddingStatus{
		Enabled: cfg.Enabled,
		URL:     cfg.URL,
		Model:   cfg.Model,
		Dim:     cfg.Dim,
		Mode:    "hash_fallback",
	}

	_ = d.QueryRow(`SELECT count(*), count(neural_embedding) FROM semantic_playbooks`).
		Scan(&st.PlaybooksTotal, &st.PlaybooksNeural)
	_ = d.QueryRow(`SELECT count(*), count(neural_embedding) FROM project_doc_chunks`).
		Scan(&st.DocChunksTotal, &st.DocChunksNeural)

	if cfg.Enabled {
		online, errMsg := ProbeNeuralEmbedding()
		st.Online = online
		st.LastError = errMsg
		if online {
			st.Mode = "neural_hybrid"
		}
	}
	return st
}

// ReembedAllNeural backfills (or force-rebuilds) neural_embedding vectors across
// both semantic_playbooks and project_doc_chunks.
func (d *DB) ReembedAllNeural(force bool) (*ReembedResult, error) {
	start := time.Now()
	cfg := GetNeuralEmbeddingConfig()
	if !cfg.Enabled {
		return nil, fmt.Errorf("neural embeddings are disabled (ARTEX_EMBED_URL=off)")
	}
	resetNeuralClientState()
	if err := d.ensureNeuralVectorColumn("semantic_playbooks", "idx_semantic_playbooks_neural_hnsw", cfg.Dim); err != nil {
		return nil, fmt.Errorf("ensure semantic_playbooks neural column: %w", err)
	}
	_ = d.ensureNeuralVectorColumn("project_doc_chunks", "idx_project_doc_chunks_neural_hnsw", cfg.Dim)

	res := &ReembedResult{}

	// 1. Re-embed semantic_playbooks
	type pbRow struct {
		id   int64
		text string
	}
	pbWhere := `WHERE neural_embedding IS NULL OR neural_model <> $1`
	if force {
		pbWhere = `WHERE $1 = $1`
	}
	rows, err := d.Query(`
SELECT id, title, vuln_class, array_to_string(tech_tags, ' '), playbook_text
FROM semantic_playbooks `+pbWhere+` ORDER BY id ASC`, cfg.Model)
	if err != nil {
		return nil, err
	}
	var pbItems []pbRow
	for rows.Next() {
		var id int64
		var title, vulnClass, tagsStr, body string
		if err := rows.Scan(&id, &title, &vulnClass, &tagsStr, &body); err == nil {
			pbItems = append(pbItems, pbRow{
				id:   id,
				text: title + "\n" + vulnClass + "\n" + tagsStr + "\n" + body,
			})
		}
	}
	rows.Close()

	if len(pbItems) > 0 {
		texts := make([]string, len(pbItems))
		for i, it := range pbItems {
			texts[i] = it.text
		}
		vecs, modelName, err := ComputeNeuralDocumentsBatch(texts)
		if err != nil {
			return nil, fmt.Errorf("embed playbooks failed: %w", err)
		}
		for i, it := range pbItems {
			if _, uerr := d.Exec(`
UPDATE semantic_playbooks SET neural_embedding = $1::vector, neural_model = $2 WHERE id = $3`,
				vecs[i], modelName, it.id); uerr == nil {
				res.PlaybooksUpdated++
			}
		}
	}

	// 2. Re-embed project_doc_chunks
	docWhere := `WHERE c.neural_embedding IS NULL OR c.neural_model <> $1`
	if force {
		docWhere = `WHERE $1 = $1`
	}
	cRows, cerr := d.Query(`
SELECT c.id, d.title, d.doc_kind, c.content
FROM project_doc_chunks c
JOIN project_docs d ON d.id = c.doc_id
`+docWhere+` ORDER BY c.id ASC`, cfg.Model)
	if cerr == nil {
		var docItems []pbRow
		for cRows.Next() {
			var id int64
			var title, docKind, content string
			if err := cRows.Scan(&id, &title, &docKind, &content); err == nil {
				docItems = append(docItems, pbRow{
					id:   id,
					text: title + " " + docKind + "\n" + content,
				})
			}
		}
		cRows.Close()

		if len(docItems) > 0 {
			texts := make([]string, len(docItems))
			for i, it := range docItems {
				texts[i] = it.text
			}
			vecs, modelName, err := ComputeNeuralDocumentsBatch(texts)
			if err != nil {
				return nil, fmt.Errorf("embed doc chunks failed: %w", err)
			}
			for i, it := range docItems {
				if _, uerr := d.Exec(`
UPDATE project_doc_chunks SET neural_embedding = $1::vector, neural_model = $2 WHERE id = $3`,
					vecs[i], modelName, it.id); uerr == nil {
					res.DocChunksUpdated++
				}
			}
		}
	}

	res.ElapsedMs = time.Since(start).Milliseconds()
	res.Status = d.GetNeuralEmbeddingStatus()
	return res, nil
}
