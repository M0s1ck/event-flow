package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/M0s1ck/event-flow/internal/auth"
	"github.com/M0s1ck/event-flow/internal/config"
	"github.com/M0s1ck/event-flow/internal/storage"
)

// T-10 -> SR-02/SR-11 -> D-01 и ограниченные публичные DTO.
func TestDataSecurityIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	const password = "s06-training-password"
	organizerID, organizerToken := createDataTestUser(t, s, "private-organizer-login", password, RoleOrganizer)

	t.Run("password and token storage", func(t *testing.T) {
		var hash string
		if err := db.QueryRow(`SELECT password_hash FROM persons WHERE id = $1`, organizerID).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(hash, password) || !auth.CheckPassword(password, hash) {
			t.Fatal("stored password is plaintext or cannot be verified")
		}
		var tokenHash []byte
		if err := db.QueryRow(`SELECT token_hash FROM sessions WHERE person_id = $1`, organizerID).Scan(&tokenHash); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tokenHash, auth.HashToken(organizerToken)) || bytes.Equal(tokenHash, []byte(organizerToken)) {
			t.Fatal("session does not store the issued token's hash")
		}
	})

	t.Run("wrong password creates no session", func(t *testing.T) {
		w := dataRequest(t, s, http.MethodPost, "/auth/login", "", map[string]any{
			"login": "private-organizer-login", "password": "wrong-password",
		}, http.StatusUnauthorized)
		assertNoCredentialFields(t, w.Body.Bytes())
		var count int
		if err := db.QueryRow(`SELECT count(*) FROM sessions WHERE person_id = $1`, organizerID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("wrong password changed session count to %d, want 1", count)
		}
	})

	t.Run("public event responses", func(t *testing.T) {
		w := dataRequest(t, s, http.MethodPost, "/events", organizerToken, map[string]any{
			"title": "Training meetup", "description": "Public description",
			"starts_at": time.Now().Add(24 * time.Hour).UTC(), "capacity": 2,
		}, http.StatusCreated)
		var event struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &event); err != nil || event.ID <= 0 {
			t.Fatalf("event creation did not return an ID: %v", err)
		}
		for _, path := range []string{"/events", "/events/" + strconv.FormatInt(event.ID, 10)} {
			t.Run(path, func(t *testing.T) {
				w := dataRequest(t, s, http.MethodGet, path, "", nil, http.StatusOK)
				assertNoCredentialFields(t, w.Body.Bytes())
				var events []map[string]any
				if path == "/events" {
					if err := json.Unmarshal(w.Body.Bytes(), &events); err != nil {
						t.Fatal(err)
					}
				} else {
					var item map[string]any
					if err := json.Unmarshal(w.Body.Bytes(), &item); err != nil {
						t.Fatal(err)
					}
					events = append(events, item)
				}
				if len(events) != 1 {
					t.Fatalf("public response contains %d events, want 1", len(events))
				}
				allowed := map[string]bool{
					"id": true, "title": true, "description": true, "starts_at": true,
					"capacity": true, "free_seats": true, "status": true, "organizer_name": true,
				}
				for key := range events[0] {
					if !allowed[key] {
						t.Fatalf("unexpected public field %q", key)
					}
				}
				if len(events[0]) != len(allowed) || events[0]["organizer_name"] != "Training user" ||
					events[0]["title"] != "Training meetup" || events[0]["free_seats"] != float64(2) {
					t.Fatal("public response lost expected event data")
				}
				for _, private := range []string{"private-organizer-login", "private-contact@example.invalid", password, organizerToken} {
					if strings.Contains(w.Body.String(), private) {
						t.Fatal("public response contains a private value")
					}
				}
			})
		}
	})
}

// T-09 -> SR-08: нормальное обновление работает, запрос с ролью не меняет профиль.
func TestProfileFieldsIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	id, token := createDataTestUser(t, s, "participant", "s06-training-password", RoleParticipant)
	w := dataRequest(t, s, http.MethodPatch, "/me", token,
		map[string]any{"name": "Updated name", "contacts": "updated@example.invalid"}, http.StatusOK)
	assertNoCredentialFields(t, w.Body.Bytes())
	dataRequest(t, s, http.MethodPatch, "/me", token,
		map[string]any{"name": "Must not be applied", "role": RoleOrganizer}, http.StatusBadRequest)
	var name, contacts, role string
	if err := db.QueryRow(`SELECT name, contacts, role FROM persons WHERE id = $1`, id).Scan(&name, &contacts, &role); err != nil {
		t.Fatal(err)
	}
	if name != "Updated name" || contacts != "updated@example.invalid" || role != RoleParticipant {
		t.Fatal("forbidden role update changed the profile")
	}
	dataRequest(t, s, http.MethodPost, "/events", token, map[string]any{
		"title": "Forbidden meetup", "starts_at": time.Now().Add(24 * time.Hour).UTC(), "capacity": 2,
	}, http.StatusForbidden)
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("participant published an event after the rejected role update")
	}
}

// Каждый тест работает в отдельной случайной схеме; существующие таблицы не меняются.
func newDataTestServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("PostgreSQL checks not run: set TEST_DATABASE_URL to a disposable PostgreSQL database URL")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Path == "" || u.Path == "/" {
		t.Fatal("TEST_DATABASE_URL must be a PostgreSQL URL with a database name")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		t.Fatalf("test PostgreSQL unavailable: %v", err)
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	schema := "s06_" + hex.EncodeToString(suffix[:])
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanupCtx, "DROP SCHEMA "+pq.QuoteIdentifier(schema)+" CASCADE"); err != nil {
			t.Errorf("remove test schema: %v", err)
		}
	})
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		HTTP: config.HTTP{MaxBodyBytes: 1 << 20},
		Auth: config.Auth{SessionTTL: 24 * time.Hour, MaxFailedLogins: 5, LockoutDuration: 15 * time.Minute},
	}
	return NewServer(db, cfg), db
}

func createDataTestUser(t *testing.T, s *Server, login, password, role string) (int64, string) {
	t.Helper()
	w := dataRequest(t, s, http.MethodPost, "/auth/register", "", map[string]any{
		"login": login, "password": password, "role": role,
		"name": "Training user", "contacts": "private-contact@example.invalid",
	}, http.StatusCreated)
	assertNoCredentialFields(t, w.Body.Bytes())
	var person struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &person); err != nil || person.ID <= 0 {
		t.Fatalf("registration did not return an ID: %v", err)
	}
	w = dataRequest(t, s, http.MethodPost, "/auth/login", "",
		map[string]any{"login": login, "password": password}, http.StatusOK)
	assertNoCredentialFields(t, w.Body.Bytes())
	var session struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || session.Token == "" {
		t.Fatalf("login did not return a token: %v", err)
	}
	return person.ID, session.Token
}

func dataRequest(t *testing.T, s *Server, method, path, token string, body any, status int) *httptest.ResponseRecorder {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s: got status %d, want %d", method, path, w.Code, status)
	}
	return w
}

func assertNoCredentialFields(t *testing.T, data []byte) {
	t.Helper()
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				if key == "password" || key == "password_hash" || key == "token_hash" {
					t.Fatalf("response exposes credential field %q", key)
				}
				visit(item)
			}
		case []any:
			for _, item := range value {
				visit(item)
			}
		}
	}
	visit(value)
}
