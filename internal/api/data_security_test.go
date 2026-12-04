package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/M0s1ck/event-flow/internal/config"
)

// T-09, SR-08: поле role должно отклоняться до изменения любых полей профиля.
// БД намеренно nil: попытка выполнить запись приведёт к падению этого теста.
func TestPatchMeRejectsRoleBeforeWriting(t *testing.T) {
	s := &Server{cfg: config.Config{HTTP: config.HTTP{MaxBodyBytes: 1 << 20}}}
	for _, body := range []string{
		`{"role":"organizer"}`,
		`{"name":"Changed","role":"organizer"}`,
	} {
		r := httptest.NewRequest(http.MethodPatch, "/me", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.handlePatchMe(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("role update returned %d, want 400", w.Code)
		}
	}
}
