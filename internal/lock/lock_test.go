package lock

import (
	"testing"
	"time"
)

func TestSessionLifecycle(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	t.Cleanup(func() { ClearKey() })

	if HasSession() {
		t.Fatal("session must be locked initially")
	}
	if err := SetMasterPassword("", time.Minute); err == nil {
		t.Fatal("empty password must be rejected")
	}
	if err := SetMasterPassword("пароль", time.Minute); err != nil {
		t.Fatal(err)
	}
	if !HasSession() {
		t.Fatal("session must be unlocked")
	}
	if pw, ok := MasterPassword(); !ok || pw != "пароль" {
		t.Fatalf("password: %q, %v", pw, ok)
	}
	if Generation() == 0 {
		t.Fatal("generation must advance on unlock")
	}

	// TTL expiry
	if err := SetMasterPassword("пароль", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Millisecond)
	if HasSession() {
		t.Fatal("session must expire")
	}

	// Clear zeroes everything
	if err := SetMasterPassword("пароль", time.Minute); err != nil {
		t.Fatal(err)
	}
	ClearKey()
	if HasSession() {
		t.Fatal("session must be locked after ClearKey")
	}
}

// TestOnClearAndExpiryGC checks that clear hooks run on both explicit lock and
// lazy TTL teardown, and that generation advances in both cases.
func TestOnClearAndExpiryGC(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	t.Cleanup(func() { ClearKey() })

	calls := 0
	OnClear(func() { calls++ })

	if err := SetMasterPassword("пароль", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	gen := Generation()
	time.Sleep(3 * time.Millisecond)
	if _, ok := MasterPassword(); ok {
		t.Fatal("expired session must not yield a password")
	}
	if calls != 1 {
		t.Fatalf("expiry must run clear hooks, got %d", calls)
	}
	if Generation() != gen+1 {
		t.Fatal("expiry must bump the generation")
	}

	SetMasterPassword("пароль", time.Minute)
	ClearKey()
	if calls != 2 {
		t.Fatalf("explicit clear must run hooks, got %d", calls)
	}
}

// TestSessionLLM: per-note session LLM grants live in RAM only and are wiped
// on lock and TTL teardown.
func TestSessionLLM(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	t.Cleanup(func() { ClearKey() })

	if HasSessionLLM("n1") {
		t.Fatal("no grants initially")
	}
	// Grants are refused without a live session: a grant must never precede
	// or outlive the session it belongs to.
	GrantSessionLLM("n0")
	if HasSessionLLM("n0") {
		t.Fatal("grant without a live session must be refused")
	}
	if err := SetMasterPassword("пароль", time.Minute); err != nil {
		t.Fatal(err)
	}
	GrantSessionLLM("n1")
	GrantSessionLLM("n2")
	if !HasSessionLLM("n1") || !HasSessionLLM("n2") {
		t.Fatal("grants missing")
	}
	RevokeSessionLLM("n1")
	if HasSessionLLM("n1") || !HasSessionLLM("n2") {
		t.Fatal("revoke must drop only n1")
	}

	// Explicit lock wipes the rest.
	ClearKey()
	if HasSessionLLM("n2") {
		t.Fatal("ClearKey must wipe session LLM grants")
	}

	// TTL expiry wipes too.
	if err := SetMasterPassword("пароль", time.Minute); err != nil {
		t.Fatal(err)
	}
	GrantSessionLLM("n3")
	if err := SetMasterPassword("пароль", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Millisecond)
	MasterPassword() // trigger the lazy TTL teardown
	if HasSessionLLM("n3") {
		t.Fatal("TTL teardown must wipe session LLM grants")
	}
}
