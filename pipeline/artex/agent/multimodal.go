package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// ImageMarkerPrefix / ImageMarkerSuffix delimit an internal image reference
	// emitted by chat attachments or the multimodal Read wrapper. The wire-level
	// HTTP transport resolves these markers into native OpenAI image_url or
	// Anthropic base64 image content blocks right before hitting the LLM endpoint.
	ImageMarkerPrefix = "[[ARTEX_IMAGE:"
	ImageMarkerSuffix = "]]"

	// Bounds keep multimodal requests fast and protect VRAM/KV-cache in long
	// multi-turn sessions (older image markers are stripped to lightweight notes).
	maxInlineImageMessages = 2
	maxInlineImagesTotal   = 6
	maxInlineImageBytes    = 12 << 20 // 12 MiB per image
)

var imageMarkerRe = regexp.MustCompile(`\[\[ARTEX_IMAGE:([^\]\r\n]+)\]\]`)

// FormatImageMarker returns the internal multimodal image marker for an absolute file path.
func FormatImageMarker(absPath string) string {
	return ImageMarkerPrefix + strings.TrimSpace(absPath) + ImageMarkerSuffix
}

// IsImagePath reports whether path has a supported multimodal image file extension.
func IsImagePath(path string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif":
		return true
	default:
		return false
	}
}

func detectImageMIME(path string, data []byte) string {
	if len(data) > 0 {
		sample := data
		if len(sample) > 512 {
			sample = sample[:512]
		}
		ct := strings.ToLower(http.DetectContentType(sample))
		switch {
		case strings.HasPrefix(ct, "image/png"):
			return "image/png"
		case strings.HasPrefix(ct, "image/jpeg"):
			return "image/jpeg"
		case strings.HasPrefix(ct, "image/webp"):
			return "image/webp"
		case strings.HasPrefix(ct, "image/gif"):
			return "image/gif"
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	default:
		return ""
	}
}

func formatImageBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// withMultimodalRead wraps the SDK Read tool so image files (.png/.jpg/.jpeg/.webp/.gif)
// are returned as native multimodal image markers instead of "[binary file not shown]".
// Non-image files delegate straight to the underlying Read tool unchanged.
func withMultimodalRead(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		if t != nil && t.Name() == "Read" {
			out[i] = &multimodalReadTool{inner: t}
		} else {
			out[i] = t
		}
	}
	return out
}

type multimodalReadTool struct {
	inner actool.CoreTool
}

func (m *multimodalReadTool) Name() string { return m.inner.Name() }
func (m *multimodalReadTool) Description() string {
	return m.inner.Description() + " Also supports reading image files (.png, .jpg, .jpeg, .webp, .gif) natively for direct multimodal visual inspection."
}
func (m *multimodalReadTool) Prompt() string                  { return m.inner.Prompt() }
func (m *multimodalReadTool) InputSchema() map[string]any     { return m.inner.InputSchema() }
func (m *multimodalReadTool) IsReadOnly(in json.RawMessage) bool { return m.inner.IsReadOnly(in) }
func (m *multimodalReadTool) IsConcurrencySafe(in json.RawMessage) bool {
	return m.inner.IsConcurrencySafe(in)
}
func (m *multimodalReadTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return m.inner.CheckPermissions(ctx, in, pc)
}

func (m *multimodalReadTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var args struct {
		FilePath string `json:"file_path"`
	}
	if err := json.Unmarshal(input, &args); err == nil && IsImagePath(args.FilePath) {
		p := strings.TrimSpace(args.FilePath)
		if !filepath.IsAbs(p) && tc != nil && tc.WorkingDir != "" {
			p = filepath.Join(tc.WorkingDir, p)
		}
		p = filepath.Clean(p)
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			if info.Size() <= 0 {
				return actool.Errorf(fmt.Sprintf("Error reading image %s: file is empty", args.FilePath)), nil
			}
			if info.Size() > maxInlineImageBytes {
				return actool.Errorf(fmt.Sprintf("Image %s is too large for native inspection (%s > %s). Resize it or run vFlat preprocessing first.",
					p, formatImageBytes(int(info.Size())), formatImageBytes(maxInlineImageBytes))), nil
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return actool.Errorf(fmt.Sprintf("Error reading image %s: %v", args.FilePath, rerr)), nil
			}
			mimeType := detectImageMIME(p, data)
			if mimeType == "" {
				return m.inner.Call(ctx, input, tc)
			}
			absPath := p
			if a, aerr := filepath.Abs(p); aerr == nil {
				absPath = a
			}
			return actool.Text(fmt.Sprintf(
				"Image loaded natively for visual inspection: %s (%s, %s)\n%s",
				absPath, mimeType, formatImageBytes(len(data)), FormatImageMarker(absPath),
			)), nil
		}
	}
	return m.inner.Call(ctx, input, tc)
}

type loadedImage struct {
	path     string
	mimeType string
	b64      string
	rawBytes int
}

func loadImageForWire(path string) (*loadedImage, string) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" {
		return nil, "[image path empty]"
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Sprintf("[image unavailable: %s]", filepath.Base(clean))
	}
	if info.IsDir() || info.Size() <= 0 {
		return nil, fmt.Sprintf("[image unreadable: %s]", filepath.Base(clean))
	}
	if info.Size() > maxInlineImageBytes {
		return nil, fmt.Sprintf("[image %s exceeds %s inline limit]", filepath.Base(clean), formatImageBytes(maxInlineImageBytes))
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Sprintf("[image read error: %s]", filepath.Base(clean))
	}
	mimeType := detectImageMIME(clean, data)
	if mimeType == "" {
		return nil, fmt.Sprintf("[unsupported image format: %s]", filepath.Base(clean))
	}
	return &loadedImage{
		path:     clean,
		mimeType: mimeType,
		b64:      base64.StdEncoding.EncodeToString(data),
		rawBytes: len(data),
	}, ""
}

func extractMarkers(text string) []string {
	matches := imageMarkerRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		p := strings.TrimSpace(m[1])
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func stripMarkersWithNote(text string, replacement func(path string) string) string {
	return imageMarkerRe.ReplaceAllStringFunc(text, func(raw string) string {
		sub := imageMarkerRe.FindStringSubmatch(raw)
		p := ""
		if len(sub) > 1 {
			p = strings.TrimSpace(sub[1])
		}
		return replacement(p)
	})
}

func cloneJSONMap(src map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var dst map[string]any
	if err := json.Unmarshal(raw, &dst); err != nil {
		return nil, err
	}
	return dst, nil
}

// transformMultimodalRequest inspects an outgoing LLM POST request body for
// [[ARTEX_IMAGE:/abs/path]] markers. When none exist it returns changed=false
// immediately with zero JSON parsing overhead.
//
// When markers are present it returns:
//   - wireBody:     multimodal JSON body (OpenAI image_url or Anthropic base64 image blocks)
//   - fallbackBody: text-only JSON body for automatic 1-shot retry if the endpoint rejects images
//   - logBody:      compact copy of wireBody with base64 payloads replaced by byte counts for LLM logs
func transformMultimodalRequest(urlPath string, body []byte) (wireBody, fallbackBody, logBody []byte, changed bool) {
	if !bytes.Contains(body, []byte(ImageMarkerPrefix)) {
		return body, nil, nil, false
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return body, nil, nil, false
	}
	rawMsgs, ok := payload["messages"].([]any)
	if !ok || len(rawMsgs) == 0 {
		return body, nil, nil, false
	}

	isAnthropic := strings.HasSuffix(strings.TrimRight(urlPath, "/"), "/messages")
	if isAnthropic {
		return transformAnthropicMultimodal(payload, rawMsgs, body)
	}
	return transformOpenAIMultimodal(payload, rawMsgs, body)
}

func openAIImagePart(img *loadedImage, redact bool) map[string]any {
	urlVal := fmt.Sprintf("data:%s;base64,%s", img.mimeType, img.b64)
	if redact {
		urlVal = fmt.Sprintf("data:%s;base64,<omitted %s (%s)>", img.mimeType, formatImageBytes(img.rawBytes), filepath.Base(img.path))
	}
	return map[string]any{
		"type": "image_url",
		"image_url": map[string]any{
			"url": urlVal,
		},
	}
}

func transformOpenAIMultimodal(payload map[string]any, rawMsgs []any, origBody []byte) ([]byte, []byte, []byte, bool) {
	// Identify which message indices contain image markers so only the most recent
	// turns embed full base64 pixels (older turns degrade to lightweight notes).
	markerMsgIndices := make([]int, 0, 4)
	for i, item := range rawMsgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, ok := msg["content"].(string); ok && strings.Contains(s, ImageMarkerPrefix) {
			markerMsgIndices = append(markerMsgIndices, i)
		}
	}
	if len(markerMsgIndices) == 0 {
		return origBody, nil, nil, false
	}

	activeSet := make(map[int]bool, maxInlineImageMessages)
	start := len(markerMsgIndices) - maxInlineImageMessages
	if start < 0 {
		start = 0
	}
	for _, idx := range markerMsgIndices[start:] {
		activeSet[idx] = true
	}

	// Build fallback payload (pure text, no image_url blocks) for non-vision models.
	fallbackPayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}
	if fbMsgs, ok := fallbackPayload["messages"].([]any); ok {
		for _, item := range fbMsgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := msg["content"].(string); ok && strings.Contains(s, ImageMarkerPrefix) {
				msg["content"] = stripMarkersWithNote(s, func(p string) string {
					return fmt.Sprintf("[Image file: %s — active model rejected native image input; call vision_read_image MCP tool to inspect it]", p)
				})
			}
		}
	}
	fallbackBytes, err := json.Marshal(fallbackPayload)
	if err != nil {
		return origBody, nil, nil, false
	}

	// Build wire + redacted-log message slices.
	wirePayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}
	logPayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}

	wireMsgs := make([]any, 0, len(rawMsgs)+2)
	logMsgs := make([]any, 0, len(rawMsgs)+2)

	var pendingToolImages []*loadedImage
	var pendingToolNotes []string
	totalEmbedded := 0
	anyImageEmbedded := false

	flushToolImagesInto := func(mergeWithUser map[string]any, mergeWithLogUser map[string]any) {
		if len(pendingToolImages) == 0 {
			return
		}
		wireParts := make([]any, 0, len(pendingToolImages)+1)
		logParts := make([]any, 0, len(pendingToolImages)+1)

		intro := fmt.Sprintf("[Native multimodal image(s) attached from tool output: %s — inspect visually now]", strings.Join(pendingToolNotes, ", "))
		if mergeWithUser != nil {
			existingText, _ := mergeWithUser["content"].(string)
			combined := intro
			if strings.TrimSpace(existingText) != "" {
				combined = existingText + "\n\n" + intro
			}
			wireParts = append(wireParts, map[string]any{"type": "text", "text": combined})
			logParts = append(logParts, map[string]any{"type": "text", "text": combined})
			for _, img := range pendingToolImages {
				wireParts = append(wireParts, openAIImagePart(img, false))
				logParts = append(logParts, openAIImagePart(img, true))
			}
			mergeWithUser["content"] = wireParts
			if mergeWithLogUser != nil {
				mergeWithLogUser["content"] = logParts
			}
		} else {
			wireParts = append(wireParts, map[string]any{"type": "text", "text": intro})
			logParts = append(logParts, map[string]any{"type": "text", "text": intro})
			for _, img := range pendingToolImages {
				wireParts = append(wireParts, openAIImagePart(img, false))
				logParts = append(logParts, openAIImagePart(img, true))
			}
			wireMsgs = append(wireMsgs, map[string]any{"role": "user", "content": wireParts})
			logMsgs = append(logMsgs, map[string]any{"role": "user", "content": logParts})
		}
		pendingToolImages = nil
		pendingToolNotes = nil
	}

	wireSrcMsgs, _ := wirePayload["messages"].([]any)
	logSrcMsgs, _ := logPayload["messages"].([]any)

	for i := range wireSrcMsgs {
		wMsg, ok := wireSrcMsgs[i].(map[string]any)
		if !ok {
			wireMsgs = append(wireMsgs, wireSrcMsgs[i])
			logMsgs = append(logMsgs, logSrcMsgs[i])
			continue
		}
		lMsg, _ := logSrcMsgs[i].(map[string]any)
		role, _ := wMsg["role"].(string)

		// Flush queued tool-read images once we exit a contiguous run of role:"tool"
		// messages (OpenAI requires every role:"tool" to immediately follow tool_calls).
		if role != "tool" && len(pendingToolImages) > 0 {
			if role == "user" {
				// Will merge with this user message below after processing its own markers.
			} else {
				flushToolImagesInto(nil, nil)
			}
		}

		contentStr, isStr := wMsg["content"].(string)
		hasMarker := isStr && strings.Contains(contentStr, ImageMarkerPrefix)

		if !hasMarker {
			if role == "user" && len(pendingToolImages) > 0 {
				flushToolImagesInto(wMsg, lMsg)
			}
			wireMsgs = append(wireMsgs, wMsg)
			logMsgs = append(logMsgs, lMsg)
			continue
		}

		if !activeSet[i] {
			cleaned := stripMarkersWithNote(contentStr, func(p string) string {
				return fmt.Sprintf("[previously inspected image: %s]", filepath.Base(p))
			})
			wMsg["content"] = cleaned
			if lMsg != nil {
				lMsg["content"] = cleaned
			}
			if role == "user" && len(pendingToolImages) > 0 {
				flushToolImagesInto(wMsg, lMsg)
			}
			wireMsgs = append(wireMsgs, wMsg)
			logMsgs = append(logMsgs, lMsg)
			continue
		}

		paths := extractMarkers(contentStr)
		loaded := make([]*loadedImage, 0, len(paths))
		loadNotes := make(map[string]string, len(paths))
		for _, p := range paths {
			if totalEmbedded >= maxInlineImagesTotal {
				loadNotes[p] = fmt.Sprintf("[image %s skipped: max %d images per turn]", filepath.Base(p), maxInlineImagesTotal)
				continue
			}
			img, failNote := loadImageForWire(p)
			if img != nil {
				loaded = append(loaded, img)
				totalEmbedded++
				anyImageEmbedded = true
			} else if failNote != "" {
				loadNotes[p] = failNote
			}
		}

		cleaned := stripMarkersWithNote(contentStr, func(p string) string {
			if note, ok := loadNotes[p]; ok {
				return note
			}
			return fmt.Sprintf("[native image attached: %s]", filepath.Base(p))
		})

		if role == "tool" {
			// Keep role:"tool" content as a strict string for Jinja/OpenAI compatibility,
			// and queue the loaded images to emit right after this tool batch.
			wMsg["content"] = cleaned
			if lMsg != nil {
				lMsg["content"] = cleaned
			}
			for _, img := range loaded {
				pendingToolImages = append(pendingToolImages, img)
				pendingToolNotes = append(pendingToolNotes, filepath.Base(img.path))
			}
			wireMsgs = append(wireMsgs, wMsg)
			logMsgs = append(logMsgs, lMsg)
			continue
		}

		if role == "user" {
			allImages := make([]*loadedImage, 0, len(pendingToolImages)+len(loaded))
			if len(pendingToolImages) > 0 {
				allImages = append(allImages, pendingToolImages...)
				if len(pendingToolNotes) > 0 {
					cleaned = fmt.Sprintf("[Native multimodal image(s) loaded via Read tool: %s]\n\n%s",
						strings.Join(pendingToolNotes, ", "), cleaned)
				}
				pendingToolImages = nil
				pendingToolNotes = nil
			}
			allImages = append(allImages, loaded...)
			if len(allImages) > 0 {
				wireParts := make([]any, 0, len(allImages)+1)
				logParts := make([]any, 0, len(allImages)+1)
				wireParts = append(wireParts, map[string]any{"type": "text", "text": cleaned})
				logParts = append(logParts, map[string]any{"type": "text", "text": cleaned})
				for _, img := range allImages {
					wireParts = append(wireParts, openAIImagePart(img, false))
					logParts = append(logParts, openAIImagePart(img, true))
				}
				wMsg["content"] = wireParts
				if lMsg != nil {
					lMsg["content"] = logParts
				}
			} else {
				wMsg["content"] = cleaned
				if lMsg != nil {
					lMsg["content"] = cleaned
				}
			}
			wireMsgs = append(wireMsgs, wMsg)
			logMsgs = append(logMsgs, lMsg)
			continue
		}

		// Any other role (e.g. assistant): strip marker text cleanly.
		wMsg["content"] = cleaned
		if lMsg != nil {
			lMsg["content"] = cleaned
		}
		wireMsgs = append(wireMsgs, wMsg)
		logMsgs = append(logMsgs, lMsg)
	}

	// Flush any trailing tool-read images at the end of the conversation.
	flushToolImagesInto(nil, nil)

	wirePayload["messages"] = wireMsgs
	logPayload["messages"] = logMsgs

	wireBytes, err := json.Marshal(wirePayload)
	if err != nil {
		return origBody, nil, nil, false
	}
	logBytes, err := json.Marshal(logPayload)
	if err != nil {
		logBytes = fallbackBytes
	}
	if !anyImageEmbedded {
		// Markers were present (e.g. older turns or missing files) and stripped cleanly,
		// so send the cleaned text body without needing a vision retry.
		return wireBytes, nil, logBytes, true
	}
	return wireBytes, fallbackBytes, logBytes, true
}

func anthropicImageBlock(img *loadedImage, redact bool) map[string]any {
	dataVal := img.b64
	if redact {
		dataVal = fmt.Sprintf("<omitted %s (%s)>", formatImageBytes(img.rawBytes), filepath.Base(img.path))
	}
	return map[string]any{
		"type": "image",
		"source": map[string]any{
			"type":       "base64",
			"media_type": img.mimeType,
			"data":       dataVal,
		},
	}
}

func transformAnthropicMultimodal(payload map[string]any, rawMsgs []any, origBody []byte) ([]byte, []byte, []byte, bool) {
	// Identify user message indices containing markers.
	markerMsgIndices := make([]int, 0, 4)
	for i, item := range rawMsgs {
		b, _ := json.Marshal(item)
		if bytes.Contains(b, []byte(ImageMarkerPrefix)) {
			markerMsgIndices = append(markerMsgIndices, i)
		}
	}
	if len(markerMsgIndices) == 0 {
		return origBody, nil, nil, false
	}

	activeSet := make(map[int]bool, maxInlineImageMessages)
	start := len(markerMsgIndices) - maxInlineImageMessages
	if start < 0 {
		start = 0
	}
	for _, idx := range markerMsgIndices[start:] {
		activeSet[idx] = true
	}

	fallbackPayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}
	wirePayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}
	logPayload, err := cloneJSONMap(payload)
	if err != nil {
		return origBody, nil, nil, false
	}

	totalEmbedded := 0
	anyImageEmbedded := false

	processBlocks := func(blocks []any, active bool, redact bool, fallback bool) []any {
		out := make([]any, 0, len(blocks)+2)
		for _, rawBlk := range blocks {
			blk, ok := rawBlk.(map[string]any)
			if !ok {
				out = append(out, rawBlk)
				continue
			}
			bType, _ := blk["type"].(string)
			switch bType {
			case "text":
				txt, _ := blk["text"].(string)
				if !strings.Contains(txt, ImageMarkerPrefix) {
					out = append(out, blk)
					continue
				}
				if fallback {
					blk["text"] = stripMarkersWithNote(txt, func(p string) string {
						return fmt.Sprintf("[Image file: %s — active model rejected native image input; call vision_read_image MCP tool to inspect it]", p)
					})
					out = append(out, blk)
					continue
				}
				if !active {
					blk["text"] = stripMarkersWithNote(txt, func(p string) string {
						return fmt.Sprintf("[previously inspected image: %s]", filepath.Base(p))
					})
					out = append(out, blk)
					continue
				}
				paths := extractMarkers(txt)
				var imgs []*loadedImage
				notes := map[string]string{}
				for _, p := range paths {
					if totalEmbedded >= maxInlineImagesTotal && !redact {
						notes[p] = fmt.Sprintf("[image %s skipped: max %d images per turn]", filepath.Base(p), maxInlineImagesTotal)
						continue
					}
					img, note := loadImageForWire(p)
					if img != nil {
						imgs = append(imgs, img)
						if !redact {
							totalEmbedded++
							anyImageEmbedded = true
						}
					} else if note != "" {
						notes[p] = note
					}
				}
				blk["text"] = stripMarkersWithNote(txt, func(p string) string {
					if n, ok := notes[p]; ok {
						return n
					}
					return fmt.Sprintf("[native image attached: %s]", filepath.Base(p))
				})
				out = append(out, blk)
				for _, img := range imgs {
					out = append(out, anthropicImageBlock(img, redact))
				}
			case "tool_result":
				if inner, ok := blk["content"].([]any); ok {
					// Recursively transform nested text blocks inside tool_result.content
					newInner := make([]any, 0, len(inner)+2)
					for _, rawSub := range inner {
						sub, ok := rawSub.(map[string]any)
						if !ok {
							newInner = append(newInner, rawSub)
							continue
						}
						txt, _ := sub["text"].(string)
						if sub["type"] != "text" || !strings.Contains(txt, ImageMarkerPrefix) {
							newInner = append(newInner, sub)
							continue
						}
						if fallback {
							sub["text"] = stripMarkersWithNote(txt, func(p string) string {
								return fmt.Sprintf("[Image file: %s — active model rejected native image input; call vision_read_image MCP tool to inspect it]", p)
							})
							newInner = append(newInner, sub)
							continue
						}
						if !active {
							sub["text"] = stripMarkersWithNote(txt, func(p string) string {
								return fmt.Sprintf("[previously inspected image: %s]", filepath.Base(p))
							})
							newInner = append(newInner, sub)
							continue
						}
						paths := extractMarkers(txt)
						var imgs []*loadedImage
						notes := map[string]string{}
						for _, p := range paths {
							if totalEmbedded >= maxInlineImagesTotal && !redact {
								notes[p] = fmt.Sprintf("[image %s skipped: max %d images per turn]", filepath.Base(p), maxInlineImagesTotal)
								continue
							}
							img, note := loadImageForWire(p)
							if img != nil {
								imgs = append(imgs, img)
								if !redact {
									totalEmbedded++
									anyImageEmbedded = true
								}
							} else if note != "" {
								notes[p] = note
							}
						}
						sub["text"] = stripMarkersWithNote(txt, func(p string) string {
							if n, ok := notes[p]; ok {
								return n
							}
							return fmt.Sprintf("[native image attached: %s]", filepath.Base(p))
						})
						newInner = append(newInner, sub)
						for _, img := range imgs {
							newInner = append(newInner, anthropicImageBlock(img, redact))
						}
					}
					blk["content"] = newInner
				}
				out = append(out, blk)
			default:
				out = append(out, blk)
			}
		}
		return out
	}

	applyToPayload := func(p map[string]any, redact bool, fallback bool) {
		msgs, _ := p["messages"].([]any)
		for i, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			active := activeSet[i]
			switch c := msg["content"].(type) {
			case string:
				if strings.Contains(c, ImageMarkerPrefix) {
					msg["content"] = processBlocks([]any{map[string]any{"type": "text", "text": c}}, active, redact, fallback)
				}
			case []any:
				msg["content"] = processBlocks(c, active, redact, fallback)
			}
		}
	}

	applyToPayload(wirePayload, false, false)
	applyToPayload(logPayload, true, false)
	applyToPayload(fallbackPayload, false, true)

	wireBytes, err := json.Marshal(wirePayload)
	if err != nil {
		return origBody, nil, nil, false
	}
	logBytes, err := json.Marshal(logPayload)
	if err != nil {
		logBytes = wireBytes
	}
	fallbackBytes, err := json.Marshal(fallbackPayload)
	if err != nil {
		return wireBytes, nil, logBytes, true
	}
	if !anyImageEmbedded {
		return wireBytes, nil, logBytes, true
	}
	return wireBytes, fallbackBytes, logBytes, true
}

// isUnsupportedImageError reports whether an HTTP 400/422 error body indicates the
// backing model/endpoint does not accept multimodal image_url/image content blocks.
func isUnsupportedImageError(body string) bool {
	s := strings.ToLower(body)
	hints := []string{
		"image input is not supported",
		"does not support image",
		"not support image",
		"image_url",
		"multimodal",
		"mmproj",
		"vision is not",
		"vision not supported",
		"unsupported content type",
		"content must be a string",
		"expected a string",
		"cannot read images",
		"no vision",
	}
	for _, h := range hints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}
