package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
)

// Принудительно задаём порядок: регистрация ждёт строку events, затем отмена.
// Разный порядок блокировок events/registrations создаёт SQL deadlock,
// который обычный параллельный прогон может случайно не воспроизвести.
func TestCancellationRegistrationLockOrderIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	_, owner := createDataTestUser(t, s, "lock-order-owner", "s13-training-password", RoleOrganizer)
	_, alice := createDataTestUser(t, s, "lock-order-alice", "s13-training-password", RoleParticipant)
	event := createConcurrencyTestEvent(t, s, owner, "Lock order", 2)
	reg := registerAccessTestParticipant(t, s, event, alice).ID
	httpServer := httptest.NewServer(s)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM events WHERE id=$1 FOR UPDATE`, event).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	statuses := make(chan int, 2)
	errors := make(chan error, 2)
	start := func(method, path string) {
		go func() {
			r, err := http.NewRequestWithContext(ctx, method, httpServer.URL+path, nil)
			if err != nil {
				errors <- err
				return
			}
			r.Header.Set("Authorization", "Bearer "+alice)
			response, err := http.DefaultClient.Do(r)
			if err != nil {
				errors <- err
				return
			}
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	start(http.MethodPost, fmt.Sprintf("/events/%d/registrations", event))
	waitForEventLock(t, ctx, db, pid, 1)
	start(http.MethodDelete, fmt.Sprintf("/registrations/%d", reg))
	waitForEventLock(t, ctx, db, pid, 2)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	counts := map[int]int{}
	for i := 0; i < 2; i++ {
		select {
		case status := <-statuses:
			counts[status]++
		case err := <-errors:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal("competing registration and cancellation did not finish")
		}
	}
	if counts[409] != 1 || counts[204] != 1 {
		t.Fatalf("lock-order barrier: statuses %v, want one 409 and one 204 without deadlock", counts)
	}
	assertSeatInvariant(t, db, event, 2, 0)
	t.Log("forced event-lock queue: registration 409, cancellation 204, free=2, active=0, no deadlock")
}

func waitForEventLock(t *testing.T, ctx context.Context, db *sql.DB, blocker, want int) {
	t.Helper()
	for {
		var count int
		err := db.QueryRowContext(ctx, `WITH RECURSIVE blocked(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
			UNION
			SELECT a.pid FROM pg_stat_activity a JOIN blocked b ON b.pid = ANY(pg_blocking_pids(a.pid))
		) SELECT count(DISTINCT a.pid) FROM pg_stat_activity a JOIN blocked b ON b.pid=a.pid
			WHERE a.datname=current_database() AND a.wait_event_type='Lock'
			AND a.query LIKE '%events%' AND a.pid <> pg_backend_pid()`, blocker).Scan(&count)
		if err != nil {
			t.Fatal(err)
		}
		if count >= want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("event SQL lock: waiting=%d, want at least %d", count, want)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// T-02/03/04 -> SR-05/06 -> D-03. Проверяем состояние БД после HTTP-запросов,
// стартующих с общего барьера; Go race detector не видит гонки транзакций SQL.
func TestConcurrentRegistrationsIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	_, owner := createDataTestUser(t, s, "concurrency-owner", "s13-training-password", RoleOrganizer)
	aliceID, alice := createDataTestUser(t, s, "concurrency-alice", "s13-training-password", RoleParticipant)
	_, bob := createDataTestUser(t, s, "concurrency-bob", "s13-training-password", RoleParticipant)
	httpServer := httptest.NewServer(s)
	defer httpServer.Close()
	const burst = 12

	t.Run("last seat has one winner", func(t *testing.T) {
		for round := 0; round < 10; round++ {
			event := createConcurrencyTestEvent(t, s, owner, fmt.Sprintf("Last seat %d", round), 1)
			requests := make([]concurrentRequest, burst)
			for i := range requests {
				token := alice
				if i%2 == 0 {
					token = bob
				}
				requests[i] = concurrentRequest{http.MethodPost, fmt.Sprintf("/events/%d/registrations", event), token}
			}
			counts := concurrentStatuses(t, httpServer, requests)
			if counts[201] != 1 || counts[409] != burst-1 {
				t.Fatalf("last seat: statuses %v", counts)
			}
			assertSeatInvariant(t, db, event, 0, 1)
		}
		t.Log("10 rounds x 12 requests: one 201 and eleven 409; free=0, active=1")
	})

	t.Run("duplicate registrations roll back seat decrement", func(t *testing.T) {
		for round := 0; round < 10; round++ {
			event := createConcurrencyTestEvent(t, s, owner, fmt.Sprintf("Duplicates %d", round), burst)
			requests := make([]concurrentRequest, burst)
			for i := range requests {
				requests[i] = concurrentRequest{http.MethodPost, fmt.Sprintf("/events/%d/registrations", event), alice}
			}
			counts := concurrentStatuses(t, httpServer, requests)
			if counts[201] != 1 || counts[409] != burst-1 {
				t.Fatalf("duplicate registration: statuses %v", counts)
			}
			assertSeatInvariant(t, db, event, burst-1, 1)
		}
		t.Log("10 rounds x 12 requests: one active registration, eleven rolled-back conflicts")
	})

	t.Run("concurrent cancellation returns one seat", func(t *testing.T) {
		for round := 0; round < 10; round++ {
			event := createConcurrencyTestEvent(t, s, owner, fmt.Sprintf("Cancellation %d", round), 1)
			reg := registerAccessTestParticipant(t, s, event, alice).ID
			requests := make([]concurrentRequest, burst)
			for i := range requests {
				requests[i] = concurrentRequest{http.MethodDelete, fmt.Sprintf("/registrations/%d", reg), alice}
			}
			counts := concurrentStatuses(t, httpServer, requests)
			if counts[204] != 1 || counts[404] != burst-1 {
				t.Fatalf("duplicate cancellation: statuses %v", counts)
			}
			assertSeatInvariant(t, db, event, 1, 0)
		}
		t.Log("10 rounds x 12 requests: one 204 and eleven 404; free=1, active=0")
	})

	t.Run("cancellation competes with re-registration", func(t *testing.T) {
		for round := 0; round < 20; round++ {
			event := createConcurrencyTestEvent(t, s, owner, fmt.Sprintf("Mixed %d", round), 2)
			reg := registerAccessTestParticipant(t, s, event, alice).ID
			requests := []concurrentRequest{{http.MethodDelete, fmt.Sprintf("/registrations/%d", reg), alice}}
			for i := 1; i < burst; i++ {
				requests = append(requests, concurrentRequest{http.MethodPost, fmt.Sprintf("/events/%d/registrations", event), alice})
			}
			counts := concurrentStatuses(t, httpServer, requests)
			if counts[204] != 1 || counts[201] > 1 || counts[409]+counts[201] != burst-1 {
				t.Fatalf("mixed cancellation/registration: statuses %v", counts)
			}
			assertSeatInvariant(t, db, event, 2-counts[201], counts[201])
		}
		t.Log("20 rounds x 12 requests: cancellation and re-registration preserve counters without 500/deadlock")
	})

	t.Run("database constraints reject invalid state", func(t *testing.T) {
		event := createConcurrencyTestEvent(t, s, owner, "Database constraints", 2)
		registerAccessTestParticipant(t, s, event, alice)
		for _, invalid := range []int{-1, 3} {
			_, err := db.Exec(`UPDATE events SET free_seats=$2 WHERE id=$1`, event, invalid)
			var problem *pq.Error
			if !errors.As(err, &problem) || problem.Code != "23514" || problem.Constraint != "free_seats_range" {
				t.Fatalf("free_seats=%d: want free_seats_range check violation, got %v", invalid, err)
			}
		}
		_, err := db.Exec(`INSERT INTO registrations(event_id,person_id,status) VALUES($1,$2,'active')`, event, aliceID)
		var problem *pq.Error
		if !errors.As(err, &problem) || problem.Code != "23505" || problem.Constraint != "registrations_one_active_idx" {
			t.Fatalf("duplicate active registration: want unique index violation, got %v", err)
		}
		assertSeatInvariant(t, db, event, 1, 1)
		t.Log("negative/over-capacity counters and duplicate active registration rejected by named PostgreSQL constraints; state unchanged")
	})
}

type concurrentRequest struct{ method, path, token string }

func concurrentStatuses(t *testing.T, server *httptest.Server, requests []concurrentRequest) map[int]int {
	t.Helper()
	start := make(chan struct{})
	results := make(chan int, len(requests))
	errors := make(chan error, len(requests))
	var ready sync.WaitGroup
	ready.Add(len(requests))
	client := &http.Client{Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()
	for _, item := range requests {
		go func(item concurrentRequest) {
			ready.Done()
			<-start
			r, err := http.NewRequest(item.method, server.URL+item.path, nil)
			if err != nil {
				errors <- err
				return
			}
			r.Header.Set("Authorization", "Bearer "+item.token)
			response, err := client.Do(r)
			if err != nil {
				errors <- err
				return
			}
			response.Body.Close()
			results <- response.StatusCode
		}(item)
	}
	ready.Wait()
	close(start)
	counts := map[int]int{}
	for range requests {
		select {
		case status := <-results:
			counts[status]++
		case err := <-errors:
			t.Errorf("concurrent HTTP request: %v", err)
		}
	}
	return counts
}

func assertSeatInvariant(t *testing.T, db *sql.DB, eventID int64, wantFree, wantActive int) {
	t.Helper()
	var capacity, free, active, duplicates int
	err := db.QueryRow(`SELECT capacity, free_seats,
		(SELECT count(*) FROM registrations WHERE event_id = e.id AND status = 'active'),
		(SELECT count(*) FROM (SELECT person_id FROM registrations
		 WHERE event_id = e.id AND status = 'active' GROUP BY person_id HAVING count(*) > 1) d)
		FROM events e WHERE id = $1`, eventID).Scan(&capacity, &free, &active, &duplicates)
	if err != nil {
		t.Fatal(err)
	}
	if free != wantFree || active != wantActive || free+active != capacity || duplicates != 0 {
		t.Fatalf("seat invariant: capacity=%d free=%d active=%d duplicate persons=%d; want free=%d active=%d",
			capacity, free, active, duplicates, wantFree, wantActive)
	}
}

func createConcurrencyTestEvent(t *testing.T, s *Server, owner, title string, capacity int) int64 {
	t.Helper()
	response := dataRequest(t, s, http.MethodPost, "/events", owner, map[string]any{
		"title": title, "starts_at": time.Now().Add(24 * time.Hour).UTC(), "capacity": capacity,
	}, http.StatusCreated)
	var event eventResponse
	decodeAccessResponse(t, response.Body.Bytes(), &event)
	if event.ID <= 0 || event.Capacity != capacity || event.FreeSeats != capacity {
		t.Fatalf("invalid event fixture: %+v", event)
	}
	return event.ID
}
