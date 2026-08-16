package csvio

import (
	"path/filepath"
	"testing"

	"screct-manage/internal/storage"
	"screct-manage/internal/vault"
)

func TestImportEncryptedCSVSkipsEntriesAlreadyRestored(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	store := storage.NewManager()
	if err := store.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateProfile("source", "source-pass"); err != nil {
		t.Fatal(err)
	}
	if err := store.SwitchProfile("source", "source-pass"); err != nil {
		t.Fatal(err)
	}
	sourceVault := vault.NewManager(store)
	if _, err := sourceVault.AddEntry("Mail", "https://mail.example", "alice", "pw-1", "personal"); err != nil {
		t.Fatal(err)
	}
	if _, err := sourceVault.AddEntry("Bank", "https://bank.example", "alice", "pw-2", "finance"); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup.enc.json")
	if err := ExportEncryptedCSV(store, backup, "backup-pass"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateProfile("restore", "restore-pass"); err != nil {
		t.Fatal(err)
	}
	if err := store.SwitchProfile("restore", "restore-pass"); err != nil {
		t.Fatal(err)
	}
	imported, err := ImportEncryptedCSV(store, backup, "backup-pass")
	if err != nil || imported != 2 {
		t.Fatalf("first import = (%d, %v), want (2, nil)", imported, err)
	}
	imported, err = ImportEncryptedCSV(store, backup, "backup-pass")
	if err != nil {
		t.Fatalf("second import error: %v", err)
	}
	if imported != 0 {
		t.Fatalf("second import duplicated entries: imported %d, want 0", imported)
	}
	entries, err := vault.NewManager(store).ListEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("vault contains %d entries after restoring the same backup twice, want 2", len(entries))
	}
}
