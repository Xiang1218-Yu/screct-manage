package cli

import "testing"

func TestUpdateCommandClearsExplicitEmptyFields(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	app := NewApp()
	if err := app.Init(); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	if err := app.store.CreateProfile("personal", "MasterPass!123"); err != nil {
		t.Fatalf("CreateProfile() error = %v", err)
	}
	if err := app.store.SwitchProfile("personal", "MasterPass!123"); err != nil {
		t.Fatalf("SwitchProfile() error = %v", err)
	}

	entry, err := app.vault.AddEntry("mail", "https://mail.example", "alice", "secret", "old note")
	if err != nil {
		t.Fatalf("AddEntry() error = %v", err)
	}

	cmd := app.newUpdateCmd()
	cmd.SetArgs([]string{entry.ID, "--username=", "--notes="})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("update command error = %v", err)
	}

	updated, err := app.vault.GetEntry(entry.ID)
	if err != nil {
		t.Fatalf("GetEntry() error = %v", err)
	}
	if updated.Username != "" || updated.Notes != "" {
		t.Fatalf("explicit empty update left username=%q notes=%q, want both cleared", updated.Username, updated.Notes)
	}
}
