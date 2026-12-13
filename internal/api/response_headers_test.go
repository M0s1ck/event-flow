package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/M0s1ck/event-flow/internal/config"
)

// F-09: заголовок нужен не только в writeJSON, но и на Swagger/ошибках роутера.
// Эти маршруты не требуют БД: nil также выявит случайный обход раннего отказа.
func TestResponsesPreventMIMESniffing(t *testing.T) {
	s := NewServer(nil, config.Config{
		HTTP:    config.HTTP{MaxBodyBytes: 1 << 20},
		Swagger: config.Swagger{Enabled: true},
	})
	for _, tc := range []struct {
		method string
		path   string
		body   string
		status int
	}{
		{http.MethodGet, "/swagger/", "", http.StatusOK},
		{http.MethodGet, "/swagger/openapi.yaml", "", http.StatusOK},
		{http.MethodGet, "/me", "", http.StatusUnauthorized},
		{http.MethodPost, "/events", "{}", http.StatusUnauthorized},
		{http.MethodPost, "/auth/register", `{"unknown":true}`, http.StatusBadRequest},
		{http.MethodGet, "/events/not-an-id", "", http.StatusNotFound},
		{http.MethodGet, "/missing-route", "", http.StatusNotFound},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("HTTP %d, want %d", w.Code, tc.status)
			}
			if value := w.Header().Get("X-Content-Type-Options"); value != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", value)
			}
		})
	}
}
