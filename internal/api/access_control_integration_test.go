package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/M0s1ck/event-flow/internal/auth"
)

// T-06 -> SR-01 -> D-01: закрытые маршруты требуют действующую сессию.
func TestAccessRequiresSessionIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	_, organizer := createAccessTestUser(t, s, "organizer", RoleOrganizer)
	participantID, participant := createAccessTestUser(t, s, "participant", RoleParticipant)
	event := createAccessTestEvent(t, s, organizer)
	reg := registerAccessTestParticipant(t, s, event.ID, participant)

	routes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/events", accessTestEventBody()},
		{http.MethodPost, fmt.Sprintf("/events/%d/registrations", event.ID), nil},
		{http.MethodDelete, fmt.Sprintf("/registrations/%d", reg.ID), nil},
		{http.MethodGet, "/registrations/my", nil},
		{http.MethodGet, fmt.Sprintf("/events/%d/participants", event.ID), nil},
		{http.MethodGet, "/me", nil},
		{http.MethodPatch, "/me", map[string]any{"name": "Unauthorized change"}},
		{http.MethodPost, "/auth/logout", nil},
	}
	for _, session := range []struct{ name, token string }{
		{"missing token", ""},
		{"unknown token", "s07-unknown-token"},
	} {
		t.Run(session.name, func(t *testing.T) {
			for _, route := range routes {
				t.Run(route.method+" "+route.path, func(t *testing.T) {
					w := dataRequest(t, s, route.method, route.path, session.token, route.body, http.StatusUnauthorized)
					assertAccessError(t, w.Body.Bytes(), "unauthorized")
					assertAccessRegistration(t, db, reg.ID, participantID, "active", event.Capacity-1)
					var events, registrations, sessions, changedProfiles int
					if err := db.QueryRow(`SELECT
						(SELECT count(*) FROM events),
						(SELECT count(*) FROM registrations),
						(SELECT count(*) FROM sessions),
						(SELECT count(*) FROM persons WHERE name <> login)`).
						Scan(&events, &registrations, &sessions, &changedProfiles); err != nil {
						t.Fatal(err)
					}
					if events != 1 || registrations != 1 || sessions != 2 || changedProfiles != 0 {
						t.Fatalf("unauthorized request changed state: events=%d registrations=%d sessions=%d changed_profiles=%d",
							events, registrations, sessions, changedProfiles)
					}
				})
			}
		})
	}

	w := dataRequest(t, s, http.MethodGet, "/events", "", nil, http.StatusOK)
	var events []eventResponse
	decodeAccessResponse(t, w.Body.Bytes(), &events)
	if len(events) != 1 || events[0].ID != event.ID || events[0].FreeSeats != event.Capacity-1 {
		t.Fatalf("public event list lost expected data: %+v", events)
	}
	t.Run("expired session", func(t *testing.T) {
		dataRequest(t, s, http.MethodGet, "/me", participant, nil, http.StatusOK)
		// Сессия остаётся в БД, меняется только срок действия того же токена.
		if _, err := db.Exec(`UPDATE sessions SET expires_at = now() - interval '1 second'
			WHERE token_hash = $1`, auth.HashToken(participant)); err != nil {
			t.Fatal(err)
		}
		w := dataRequest(t, s, http.MethodGet, "/me", participant, nil, http.StatusUnauthorized)
		assertAccessError(t, w.Body.Bytes(), "unauthorized")
	})
}

// T-06 -> SR-03 -> D-01: личность берётся из сессии, поля тела её не заменяют.
func TestAccessRegistrationUsesSessionIdentityIntegration(t *testing.T) {
	for _, field := range []string{"person_id", "personId"} {
		t.Run(field, func(t *testing.T) {
			s, db := newDataTestServer(t)
			_, organizer := createAccessTestUser(t, s, "organizer", RoleOrganizer)
			aID, a := createAccessTestUser(t, s, "participant-a", RoleParticipant)
			bID, b := createAccessTestUser(t, s, "participant-b", RoleParticipant)
			event := createAccessTestEvent(t, s, organizer)
			path := fmt.Sprintf("/events/%d/registrations", event.ID)
			w := dataRequest(t, s, http.MethodPost, path, a, map[string]any{field: bID}, http.StatusCreated)
			var reg registrationResponse
			decodeAccessResponse(t, w.Body.Bytes(), &reg)
			assertAccessRegistration(t, db, reg.ID, aID, "active", event.Capacity-1)
			var count int
			if err := db.QueryRow(`SELECT count(*) FROM registrations WHERE person_id = $1`, bID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("request from A created a registration for B")
			}
			// B по-прежнему может штатно записаться от своего имени.
			regB := registerAccessTestParticipant(t, s, event.ID, b)
			assertAccessRegistration(t, db, regB.ID, bID, "active", event.Capacity-2)
		})
	}
}

// T-01 -> SR-04 -> D-02: чужая отмена не меняет запись и число мест.
func TestAccessCancellationRequiresOwnerIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	_, organizer := createAccessTestUser(t, s, "organizer", RoleOrganizer)
	aID, a := createAccessTestUser(t, s, "participant-a", RoleParticipant)
	_, b := createAccessTestUser(t, s, "participant-b", RoleParticipant)
	event := createAccessTestEvent(t, s, organizer)
	reg := registerAccessTestParticipant(t, s, event.ID, a)
	path := fmt.Sprintf("/registrations/%d", reg.ID)
	for _, actor := range []struct{ name, token string }{
		{"other participant", b},
		{"event organizer", organizer},
	} {
		t.Run(actor.name, func(t *testing.T) {
			w := dataRequest(t, s, http.MethodDelete, path, actor.token, nil, http.StatusNotFound)
			assertAccessError(t, w.Body.Bytes(), "not found")
			assertAccessRegistration(t, db, reg.ID, aID, "active", event.Capacity-1)
		})
	}
	dataRequest(t, s, http.MethodDelete, path, a, nil, http.StatusNoContent)
	assertAccessRegistration(t, db, reg.ID, aID, "cancelled", event.Capacity)
	// Повторная отмена не возвращает место второй раз (T-03, SR-05, D-03).
	dataRequest(t, s, http.MethodDelete, path, a, nil, http.StatusNotFound)
	assertAccessRegistration(t, db, reg.ID, aID, "cancelled", event.Capacity)
}

// T-07 -> SR-07: роль проверяется сервером, успешная публикация сохраняется.
func TestAccessPublicationRequiresOrganizerIntegration(t *testing.T) {
	s, db := newDataTestServer(t)
	organizerID, organizer := createAccessTestUser(t, s, "organizer", RoleOrganizer)
	_, participant := createAccessTestUser(t, s, "participant", RoleParticipant)
	body := accessTestEventBody()
	w := dataRequest(t, s, http.MethodPost, "/events", participant, body, http.StatusForbidden)
	assertAccessError(t, w.Body.Bytes(), "forbidden")
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("participant created an event despite the rejection")
	}
	w = dataRequest(t, s, http.MethodPost, "/events", organizer, body, http.StatusCreated)
	var event eventResponse
	decodeAccessResponse(t, w.Body.Bytes(), &event)
	var ownerID int64
	if err := db.QueryRow(`SELECT organizer_id FROM events WHERE id = $1`, event.ID).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	if ownerID != organizerID || event.Title != body["title"] || event.FreeSeats != event.Capacity || event.Capacity != 3 {
		t.Fatalf("incorrect published event: owner=%d event=%+v", ownerID, event)
	}
}

// T-05 -> SR-09 -> D-02: список доступен владельцу мероприятия, а не любой роли организатора.
func TestAccessParticipantsRequireEventOwnerIntegration(t *testing.T) {
	s, _ := newDataTestServer(t)
	_, organizer := createAccessTestUser(t, s, "organizer-a", RoleOrganizer)
	_, otherOrganizer := createAccessTestUser(t, s, "organizer-b", RoleOrganizer)
	_, a := createAccessTestUser(t, s, "participant-a", RoleParticipant)
	_, b := createAccessTestUser(t, s, "participant-b", RoleParticipant)
	event := createAccessTestEvent(t, s, organizer)
	otherEvent := createAccessTestEvent(t, s, otherOrganizer)
	registerAccessTestParticipant(t, s, event.ID, a)
	registerAccessTestParticipant(t, s, otherEvent.ID, b)
	path := fmt.Sprintf("/events/%d/participants", event.ID)
	for _, actor := range []struct {
		name, token, message string
		status               int
	}{
		{"guest", "", "unauthorized", http.StatusUnauthorized},
		{"other organizer", otherOrganizer, "not found", http.StatusNotFound},
		{"registered participant", a, "forbidden", http.StatusForbidden},
		{"unregistered participant", b, "forbidden", http.StatusForbidden},
	} {
		t.Run(actor.name, func(t *testing.T) {
			w := dataRequest(t, s, http.MethodGet, path, actor.token, nil, actor.status)
			assertAccessError(t, w.Body.Bytes(), actor.message)
			if strings.Contains(w.Body.String(), "participant-a") || strings.Contains(w.Body.String(), "participant-b") {
				t.Fatal("denied response exposes participant data")
			}
		})
	}
	for _, owner := range []struct {
		eventID int64
		token   string
		name    string
	}{
		{event.ID, organizer, "participant-a"},
		{otherEvent.ID, otherOrganizer, "participant-b"},
	} {
		w := dataRequest(t, s, http.MethodGet, fmt.Sprintf("/events/%d/participants", owner.eventID), owner.token, nil, http.StatusOK)
		assertNoCredentialFields(t, w.Body.Bytes())
		var people []participantResponse
		decodeAccessResponse(t, w.Body.Bytes(), &people)
		if len(people) != 1 || people[0].Name != owner.name || people[0].Contacts != owner.name+"@example.invalid" || people[0].RegisteredAt.IsZero() {
			t.Fatalf("owner did not receive exactly their event's participants: %+v", people)
		}
	}
}

// T-06 -> SR-01 -> D-01: «мои регистрации» отбираются по серверной личности.
func TestAccessMyRegistrationsAreIsolatedIntegration(t *testing.T) {
	s, _ := newDataTestServer(t)
	_, organizer := createAccessTestUser(t, s, "organizer", RoleOrganizer)
	aID, a := createAccessTestUser(t, s, "participant-a", RoleParticipant)
	bID, b := createAccessTestUser(t, s, "participant-b", RoleParticipant)
	_, empty := createAccessTestUser(t, s, "participant-empty", RoleParticipant)
	event := createAccessTestEvent(t, s, organizer)
	regA := registerAccessTestParticipant(t, s, event.ID, a)
	regB := registerAccessTestParticipant(t, s, event.ID, b)
	for _, actor := range []struct {
		name, token string
		otherID     int64
		wantID      int64
	}{
		{"A", a, bID, regA.ID},
		{"B", b, aID, regB.ID},
		{"no registrations", empty, aID, 0},
	} {
		t.Run(actor.name, func(t *testing.T) {
			for _, path := range []string{"/registrations/my", fmt.Sprintf("/registrations/my?person_id=%d", actor.otherID)} {
				w := dataRequest(t, s, http.MethodGet, path, actor.token, nil, http.StatusOK)
				var registrations []registrationResponse
				decodeAccessResponse(t, w.Body.Bytes(), &registrations)
				if actor.wantID == 0 {
					if registrations == nil || len(registrations) != 0 {
						t.Fatalf("expected empty array, got %s", w.Body.String())
					}
				} else if len(registrations) != 1 || registrations[0].ID != actor.wantID || registrations[0].EventID != event.ID || registrations[0].Status != "active" {
					t.Fatalf("unexpected personal registrations: %+v", registrations)
				}
			}
		})
	}
}

func createAccessTestUser(t *testing.T, s *Server, login, role string) (int64, string) {
	t.Helper()
	id, token := createDataTestUser(t, s, login, "s07-training-password", role)
	dataRequest(t, s, http.MethodPatch, "/me", token,
		map[string]any{"name": login, "contacts": login + "@example.invalid"}, http.StatusOK)
	return id, token
}

func accessTestEventBody() map[string]any {
	return map[string]any{
		"title": "Access control meetup", "starts_at": time.Now().Add(24 * time.Hour).UTC(), "capacity": 3,
	}
}

func createAccessTestEvent(t *testing.T, s *Server, token string) eventResponse {
	t.Helper()
	w := dataRequest(t, s, http.MethodPost, "/events", token, accessTestEventBody(), http.StatusCreated)
	var event eventResponse
	decodeAccessResponse(t, w.Body.Bytes(), &event)
	if event.ID <= 0 || event.Capacity != 3 || event.FreeSeats != 3 {
		t.Fatalf("invalid test event: %+v", event)
	}
	return event
}

func registerAccessTestParticipant(t *testing.T, s *Server, eventID int64, token string) registrationResponse {
	t.Helper()
	w := dataRequest(t, s, http.MethodPost, fmt.Sprintf("/events/%d/registrations", eventID), token, nil, http.StatusCreated)
	var reg registrationResponse
	decodeAccessResponse(t, w.Body.Bytes(), &reg)
	if reg.ID <= 0 || reg.EventID != eventID || reg.Status != "active" {
		t.Fatalf("invalid test registration: %+v", reg)
	}
	return reg
}

func decodeAccessResponse(t *testing.T, data []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatal(err)
	}
}

func assertAccessError(t *testing.T, data []byte, message string) {
	t.Helper()
	var response map[string]any
	decodeAccessResponse(t, data, &response)
	if len(response) != 1 || response["error"] != message {
		t.Fatalf("unexpected access error response: %s", data)
	}
}

func assertAccessRegistration(t *testing.T, db *sql.DB, regID, personID int64, status string, freeSeats int) {
	t.Helper()
	var actualPersonID int64
	var actualStatus string
	var actualFreeSeats int
	var cancelledAt sql.NullTime
	if err := db.QueryRow(`SELECT r.person_id, r.status, r.cancelled_at, e.free_seats
		FROM registrations r JOIN events e ON e.id = r.event_id WHERE r.id = $1`, regID).
		Scan(&actualPersonID, &actualStatus, &cancelledAt, &actualFreeSeats); err != nil {
		t.Fatal(err)
	}
	if actualPersonID != personID || actualStatus != status || actualFreeSeats != freeSeats || cancelledAt.Valid != (status == "cancelled") {
		t.Fatalf("registration state: person=%d status=%s cancelled_at_valid=%t free_seats=%d; want person=%d status=%s free_seats=%d",
			actualPersonID, actualStatus, cancelledAt.Valid, actualFreeSeats, personID, status, freeSeats)
	}
}
