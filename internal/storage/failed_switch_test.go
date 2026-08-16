package storage

import "testing"

func TestFailedProfileSwitchKeepsCurrentProfileActive(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := NewManager()
	if err := m.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateProfile("personal", "personal-pass"); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateProfile("work", "work-pass"); err != nil {
		t.Fatal(err)
	}
	if err := m.SwitchProfile("personal", "personal-pass"); err != nil {
		t.Fatal(err)
	}
	if err := m.SwitchProfile("work", "wrong-password"); err == nil {
		t.Fatal("SwitchProfile unexpectedly accepted a wrong password")
	}
	active := m.GetActiveProfile()
	if active == nil || active.Name != "personal" {
		t.Fatalf("failed switch changed active profile to %#v, want personal", active)
	}
	if got := m.GetProfile(); got != "personal" {
		t.Fatalf("failed switch changed in-memory profile to %q, want personal", got)
	}
}
