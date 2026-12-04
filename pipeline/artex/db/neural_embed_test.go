package db

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProjectAndNormalizeVectorMRL(t *testing.T) {
	raw := make([]float64, 1024)
	raw[0] = 3.0
	raw[1] = 4.0
	raw[512] = 99.0 // should be dropped when truncating to 256

	v256, err := projectAndNormalizeVector(raw, 256)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(v256) != 256 {
		t.Fatalf("expected 256 dims, got %d", len(v256))
	}
	if math.Abs(v256[0]-0.6) > 1e-6 || math.Abs(v256[1]-0.8) > 1e-6 {
		t.Fatalf("expected L2-normalized [0.6, 0.8], got [%f, %f]", v256[0], v256[1])
	}

	if _, err := projectAndNormalizeVector(raw[:128], 256); err == nil {
		t.Fatalf("expected error when returned dims < targetDim")
	}
}

func TestNeuralEmbedClientQueryAndBatch(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		type item struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		}
		data := make([]item, len(req.Input))
		for i := range req.Input {
			vec := make([]float64, 1024)
			vec[i%1024] = 1.0
			data[i] = item{Index: i, Embedding: vec}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()

	t.Setenv("ARTEX_EMBED_URL", srv.URL)
	t.Setenv("ARTEX_EMBED_MODEL", "qwen3-embedding-0.6b")
	t.Setenv("ARTEX_EMBED_DIM", "1024")
	resetNeuralClientState()

	// 1. First query hits server; second identical query hits in-memory cache.
	v1, model, ok := ComputeNeuralQueryEmbedding("ช่องโหว่ IDOR ใน API")
	if !ok || model != "qwen3-embedding-0.6b" {
		t.Fatalf("expected neural query success, ok=%v model=%s", ok, model)
	}
	if !strings.HasPrefix(v1, "[") || strings.Count(v1, ",") != 1023 {
		t.Fatalf("expected 1024-dim vector literal, got commas=%d", strings.Count(v1, ","))
	}
	v2, _, ok2 := ComputeNeuralQueryEmbedding("ช่องโหว่ IDOR ใน API")
	if !ok2 || v2 != v1 || calls != 1 {
		t.Fatalf("expected cache hit (calls=1), got calls=%d", calls)
	}

	// 2. Batch embedding works cleanly.
	batch, _, err := ComputeNeuralDocumentsBatch([]string{"doc A", "doc B", "doc C"})
	if err != nil || len(batch) != 3 {
		t.Fatalf("expected 3 batch embeddings, got len=%d err=%v", len(batch), err)
	}

	// 3. Offline server falls back immediately without panic.
	srv.Close()
	resetNeuralClientState()
	if _, _, ok := ComputeNeuralQueryEmbedding("new query when offline"); ok {
		t.Fatalf("expected ok=false when embedding server is offline")
	}
}
