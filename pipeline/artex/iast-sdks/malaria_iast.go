// Package malariaiast provides a clean-room Go net/http IAST runtime sensor
// that streams runtime security telemetry to Malaria's Control-Plane API.
package malariaiast

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

type Sensor struct {
	EndpointURL string
	APIToken    string
	ServiceName string
	client      *http.Client
	mu          sync.Mutex
	seen        map[string]bool
}

func NewSensor(endpointURL, apiToken, serviceName string) *Sensor {
	return &Sensor{
		EndpointURL: strings.TrimSpace(endpointURL),
		APIToken:    strings.TrimSpace(apiToken),
		ServiceName: serviceName,
		client:      &http.Client{Timeout: 3 * time.Second},
		seen:        map[string]bool{},
	}
}

func (s *Sensor) Emit(route, method, vulnClass, severity, sink, param, evidence string, sanitized bool) {
	if s == nil || s.EndpointURL == "" {
		return
	}
	key := vulnClass + "|" + route + "|" + sink + "|" + param
	s.mu.Lock()
	if s.seen[key] {
		s.mu.Unlock()
		return
	}
	s.seen[key] = true
	s.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"runtime":     "go",
		"service":     s.ServiceName,
		"route":       route,
		"method":      method,
		"vulnclass":   vulnClass,
		"severity":    severity,
		"sink":        sink,
		"parameter":   param,
		"evidence":    evidence,
		"stack_trace": string(debug.Stack()),
		"sanitized":   sanitized,
	})
	go func() {
		req, err := http.NewRequest(http.MethodPost, s.EndpointURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if s.APIToken != "" {
			req.Header.Set("Authorization", "Bearer "+s.APIToken)
		}
		if resp, err := s.client.Do(req); err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

// Middleware wraps an http.Handler to observe runtime Set-Cookie and CORS security posture.
func (s *Sensor) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		for _, ck := range w.Header().Values("Set-Cookie") {
			low := strings.ToLower(ck)
			if !strings.Contains(low, "httponly") || !strings.Contains(low, "samesite") {
				s.Emit(r.URL.Path, r.Method, "insecure-cookie", "low", "Set-Cookie", strings.SplitN(ck, "=", 2)[0],
					fmt.Sprintf("Runtime Set-Cookie on %s %s lacks HttpOnly/SameSite", r.Method, r.URL.Path), false)
			}
		}
	})
}
