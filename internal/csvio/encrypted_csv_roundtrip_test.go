package csvio

import (
	"path/filepath"
	"testing"

	"screct-manage/internal/storage"
)

func TestEncryptedCSVImportRetainsEveryExportedEntry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	source := storage.NewManager()
	if err := source.LoadConfig(); err != nil {
		t.Fatalf("source LoadConfig() error = %v", err)
	}
	if err := source.CreateProfile("source", "source-password"); err != nil {
		t.Fatalf("CreateProfile(source) error = %v", err)
	}
	if err := source.SwitchProfile("source", "source-password"); err != nil {
		t.Fatalf("SwitchProfile(source) error = %v", err)
	}
	sourceVault := source.GetVault()
	sourceVault.Entries = append(sourceVault.Entries,
		storage.Entry{Name: "first-entry", Username: "first-user"},
		storage.Entry{Name: "second-entry", Username: "second-user"},
	)
	if err := source.SaveVault(); err != nil {
		t.Fatalf("source SaveVault() error = %v", err)
	}

	exportPath := filepath.Join(t.TempDir(), "backup.enc.csv")
	if err := ExportEncryptedCSV(source, exportPath, "export-password"); err != nil {
		t.Fatalf("ExportEncryptedCSV() error = %v", err)
	}

	target := storage.NewManager()
	if err := target.LoadConfig(); err != nil {
		t.Fatalf("target LoadConfig() error = %v", err)
	}
	if err := target.CreateProfile("target", "target-password"); err != nil {
		t.Fatalf("CreateProfile(target) error = %v", err)
	}
	if err := target.SwitchProfile("target", "target-password"); err != nil {
		t.Fatalf("SwitchProfile(target) error = %v", err)
	}

	imported, err := ImportEncryptedCSV(target, exportPath, "export-password")
	if err != nil {
		t.Fatalf("ImportEncryptedCSV() error = %v", err)
	}
	if imported != 2 {
		t.Fatalf("ImportEncryptedCSV() imported %d entries, want 2", imported)
	}
	entries := target.GetVault().Entries
	if len(entries) != 2 || entries[0].Name != "first-entry" || entries[1].Name != "second-entry" {
		t.Fatalf("imported entries = %#v, want both exported entries in order", entries)
	}
}
