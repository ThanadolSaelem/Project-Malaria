package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func writeTinyPNG(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return p
}

func TestMultimodalReadToolHandlesImagesAndText(t *testing.T) {
	dir := t.TempDir()
	imgPath := writeTinyPNG(t, dir, "shot.png")
	txtPath := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(txtPath, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tools := withMultimodalRead(actool.DefaultTools())
	var readTool actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "Read" {
			readTool = tool
			break
		}
	}
	if readTool == nil {
		t.Fatal("Read tool not found")
	}

	// Image file should return multimodal marker instead of "[binary file not shown]".
	inImg, _ := json.Marshal(map[string]any{"file_path": "shot.png"})
	res, err := readTool.Call(context.Background(), inImg, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("Read image failed: %v", err)
	}
	if res.IsError {
		t.Fatalf("Read image returned error: %s", res.Flatten())
	}
	got := res.Flatten()
	if !strings.Contains(got, FormatImageMarker(imgPath)) {
		t.Fatalf("expected marker %q in output, got: %s", FormatImageMarker(imgPath), got)
	}
	if !strings.Contains(got, "image/png") {
		t.Fatalf("expected image/png MIME in output, got: %s", got)
	}

	// Text file should still delegate cleanly to normal Read tool.
	inTxt, _ := json.Marshal(map[string]any{"file_path": "hello.txt"})
	resTxt, err := readTool.Call(context.Background(), inTxt, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("Read text failed: %v", err)
	}
	if !strings.Contains(resTxt.Flatten(), "hello world") {
		t.Fatalf("expected normal text read, got: %s", resTxt.Flatten())
	}
}

func TestTransformOpenAIMultimodalParallelToolReads(t *testing.T) {
	dir := t.TempDir()
	img1 := writeTinyPNG(t, dir, "one.png")
	img2 := writeTinyPNG(t, dir, "two.png")

	reqPayload := map[string]any{
		"model": "inkling-2-mini-cyber-iq4-nl",
		"messages": []any{
			map[string]any{"role": "system", "content": "You are a pentester."},
			map[string]any{
				"role": "assistant",
				"tool_calls": []any{
					map[string]any{"id": "call_1", "type": "function"},
					map[string]any{"id": "call_2", "type": "function"},
				},
			},
			map[string]any{"role": "tool", "tool_call_id": "call_1", "content": "Loaded\n" + FormatImageMarker(img1)},
			map[string]any{"role": "tool", "tool_call_id": "call_2", "content": "Loaded\n" + FormatImageMarker(img2)},
		},
	}
	raw, _ := json.Marshal(reqPayload)

	wire, fb, logBody, changed := transformMultimodalRequest("/v1/chat/completions", raw)
	if !changed {
		t.Fatal("expected changed=true")
	}
	if len(fb) == 0 || bytes.Contains(fb, []byte("image_url")) {
		t.Fatalf("expected plain text fallback body without image_url")
	}
	if bytes.Contains(logBody, []byte("iVBOR")) {
		t.Fatalf("expected logBody to redact raw base64 PNG payload")
	}

	var parsed struct {
		Messages []struct {
			Role       string `json:"role"`
			ToolCallID string `json:"tool_call_id"`
			Content    any    `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(wire, &parsed); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}
	// Expected order: system, assistant, tool(call_1), tool(call_2), synthetic user([text, img1, img2])
	if len(parsed.Messages) != 5 {
		t.Fatalf("expected 5 messages, got %d: %s", len(parsed.Messages), string(wire))
	}
	if parsed.Messages[2].Role != "tool" || parsed.Messages[3].Role != "tool" {
		t.Fatalf("both tool messages must stay contiguous right after assistant tool_calls")
	}
	if _, ok := parsed.Messages[2].Content.(string); !ok {
		t.Fatalf("tool message content must remain string")
	}
	if parsed.Messages[4].Role != "user" {
		t.Fatalf("expected synthetic user message at index 4, got %s", parsed.Messages[4].Role)
	}
	parts, ok := parsed.Messages[4].Content.([]any)
	if !ok || len(parts) != 3 {
		t.Fatalf("expected 3 multimodal content parts (text + 2 images), got %#v", parsed.Messages[4].Content)
	}
}

type mockRT func(*http.Request) (*http.Response, error)

func (f mockRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestQuotaAwareTransportMultimodalFallbackOn400(t *testing.T) {
	dir := t.TempDir()
	img := writeTinyPNG(t, dir, "evidence.png")

	calls := 0
	var seenBodies []string
	rt := quotaAwareTransport{
		base: mockRT(func(req *http.Request) (*http.Response, error) {
			calls++
			b, _ := io.ReadAll(req.Body)
			seenBodies = append(seenBodies, string(b))
			if calls == 1 {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"image input is not supported by this model"}}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"id":"ok"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	bodyBytes, _ := json.Marshal(map[string]any{
		"model": "text-only-model",
		"messages": []any{
			map[string]any{"role": "user", "content": "Inspect this:\n" + FormatImageMarker(img)},
		},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://litellm:4000/v1/chat/completions", bytes.NewReader(bodyBytes))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}
	defer resp.Body.Close()
	if calls != 2 {
		t.Fatalf("expected 2 attempts (multimodal -> text-only fallback), got %d", calls)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on fallback retry, got %d", resp.StatusCode)
	}
	if !strings.Contains(seenBodies[0], `"image_url"`) {
		t.Fatalf("expected first attempt to include image_url")
	}
	if strings.Contains(seenBodies[1], `"image_url"`) || !strings.Contains(seenBodies[1], "vision_read_image") {
		t.Fatalf("expected second attempt to be plain text fallback hinting vision_read_image, got: %s", seenBodies[1])
	}
}
