package auth

import (
	"bytes"
	"strings"
	"testing"
)

// SR-02, D-01: хеш пароля не раскрывает пароль и остаётся пригодным для входа.
func TestPasswordHashing(t *testing.T) {
	const password = "s06-training-password"
	first, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(first, password) || strings.Contains(second, password) {
		t.Fatal("password appears in the stored representation")
	}
	if first == second {
		t.Fatal("hashing the same password twice did not produce different salted hashes")
	}
	for _, hash := range []string{first, second} {
		if !CheckPassword(password, hash) {
			t.Fatal("correct password rejected")
		}
		if CheckPassword("wrong-password", hash) {
			t.Fatal("incorrect password accepted")
		}
	}
}

// D-01, будущая проверка 4: для хранения выдаётся хеш, а не сам токен.
func TestSessionTokenHash(t *testing.T) {
	token, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || len(hash) == 0 || bytes.Equal([]byte(token), hash) {
		t.Fatal("missing token/hash or plaintext token returned for storage")
	}
	if !bytes.Equal(HashToken(token), hash) {
		t.Fatal("stored hash does not identify the issued token")
	}
}
