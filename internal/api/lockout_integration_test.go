package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConcurrentLoginFailuresIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	id, _ := createDataTestUser(t, s, "parallel-lockout", "s13-training-password", RoleParticipant)
	server := httptest.NewServer(s)
	defer server.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()
	start := make(chan struct{})
	results := make(chan int, 5)
	errors := make(chan error, 5)
	var ready sync.WaitGroup
	ready.Add(5)
	for i := 0; i < 5; i++ {
		go func() {
			ready.Done()
			<-start
			response, err := client.Post(server.URL+"/auth/login", "application/json",
				strings.NewReader(`{"login":"parallel-lockout","password":"wrong-password"}`))
			if err != nil {
				errors <- err
				return
			}
			response.Body.Close()
			results <- response.StatusCode
		}()
	}
	ready.Wait()
	close(start)
	for i := 0; i < 5; i++ {
		select {
		case status := <-results:
			if status != 401 {
				t.Errorf("parallel incorrect password: HTTP %d, want 401", status)
			}
		case err := <-errors:
			t.Error(err)
		}
	}
	dataRequest(t, s, http.MethodPost, "/auth/login", "", map[string]string{
		"login": "parallel-lockout", "password": "s13-training-password",
	}, http.StatusTooManyRequests)
	var sessions int
	var locked bool
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM sessions WHERE person_id=$1),
		locked_until > now() FROM persons WHERE id=$1`, id).Scan(&sessions, &locked); err != nil {
		t.Fatal(err)
	}
	if sessions != 1 || !locked {
		t.Fatalf("parallel failures: sessions=%d locked=%v", sessions, locked)
	}
	t.Log("five concurrent incorrect passwords create a lockout; correct password returns 429 without a new session")
}

// T-08 -> SR-10 -> D-01: отказ проверяем вместе с отсутствием новой сессии.
func TestLoginLockoutIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	const password = "s13-training-password"
	id, _ := createDataTestUser(t, s, "lockout-person", password, RoleParticipant)
	login := func(password string, status int) {
		t.Helper()
		w := dataRequest(t, s, http.MethodPost, "/auth/login", "",
			map[string]string{"login": "lockout-person", "password": password}, status)
		if status != 200 && strings.Contains(w.Body.String(), `"token"`) {
			t.Fatal("denied login returned a token")
		}
	}
	// Успешный вход обнуляет неполную серию ошибок.
	for i := 0; i < 4; i++ {
		login("wrong-password", 401)
	}
	login(password, 200)
	for i := 0; i < 5; i++ {
		login("wrong-password", 401)
	}
	for _, value := range []string{password, "wrong-password"} {
		login(value, 429)
	}
	var sessions int
	var locked bool
	if err := db.QueryRow(`SELECT count(*) FROM sessions WHERE person_id=$1`, id).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT locked_until > now() FROM persons WHERE id=$1`, id).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	if sessions != 2 || !locked {
		t.Fatalf("sessions=%d locked=%v; want two prior sessions and a live lockout", sessions, locked)
	}
	// Моделируем истечение 15 минут на стороне БД, без ожидания и смены системных часов.
	if _, err := db.Exec(`UPDATE persons SET locked_until=now()-interval '1 second' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	login(password, 200)
	var failed int
	var unlocked bool
	if err := db.QueryRow(`SELECT failed_logins, locked_until IS NULL FROM persons WHERE id=$1`, id).Scan(&failed, &unlocked); err != nil {
		t.Fatal(err)
	}
	if failed != 0 || !unlocked {
		t.Fatalf("successful login did not clear expired lockout: failed=%d unlocked=%v", failed, unlocked)
	}
	t.Log("four failures reset by success; five failures block correct and incorrect passwords with no new session; simulated expiry restores login")
}

// Контрпример: правильный пароль уже проверяется, когда другой запрос блокирует
// аккаунт. Проверка только последовательной серии не выявляет эту гонку.
func TestLoginRechecksLockoutAfterConcurrentChangeIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	id, _ := createDataTestUser(t, s, "lockout-race-person", "s13-training-password", RoleParticipant)
	httpServer := httptest.NewServer(s)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT id FROM persons WHERE id=$1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	result := make(chan int, 1)
	errors := make(chan error, 1)
	go func() {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, httpServer.URL+"/auth/login",
			strings.NewReader(`{"login":"lockout-race-person","password":"s13-training-password"}`))
		if err != nil {
			errors <- err
			return
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			errors <- err
			return
		}
		defer response.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			errors <- err
			return
		}
		if response.StatusCode != 200 && body["token"] != nil {
			errors <- fmt.Errorf("denied login returned a token")
			return
		}
		result <- response.StatusCode
	}()
	// Ждём фактического ожидания SQL-блокировки, а не произвольной задержки.
	for {
		var waiting bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event_type='Lock'
			AND query LIKE '%persons%' AND pid <> pg_backend_pid()
			AND $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-errors:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal("login did not reach the SQL lock")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE persons SET failed_logins=0,
		locked_until=now()+interval '15 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-result:
		if status != 429 {
			t.Fatalf("concurrent lockout bypass: login returned %d, want 429", status)
		}
	case err := <-errors:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("login did not finish")
	}
	var sessions int
	if err := db.QueryRow(`SELECT count(*) FROM sessions WHERE person_id=$1`, id).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 1 {
		t.Fatalf("concurrent lockout created a session: %d sessions, want one pre-existing", sessions)
	}
	t.Log("row-lock barrier: lockout committed before login resumes; HTTP 429 and no new session")
}
