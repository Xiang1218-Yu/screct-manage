package csvio

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"screct-manage/internal/crypto"
	"screct-manage/internal/storage"
	"screct-manage/internal/vault"
)

func TestImportEncryptedCSVRejectsUnexpectedHeaderWithoutPartialImport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	store := storage.NewManager()
	if err := store.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if err := store.CreateProfile("personal", "MasterPass!123"); err != nil {
		t.Fatalf("CreateProfile() error = %v", err)
	}
	if err := store.SwitchProfile("personal", "MasterPass!123"); err != nil {
		t.Fatalf("SwitchProfile() error = %v", err)
	}

	vm := vault.NewManager(store)
	if _, err := vm.AddEntry("existing", "https://existing.example", "owner", "keep", ""); err != nil {
		t.Fatalf("AddEntry() error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "malformed.enc.csv")
	writeUnexpectedHeaderEncryptedCSV(t, path, "ExportPass!456")

	imported, err := ImportEncryptedCSV(store, path, "ExportPass!456")
	if err == nil {
		t.Fatalf("ImportEncryptedCSV() error = nil, want invalid header error (imported %d)", imported)
	}
	if imported != 0 {
		t.Fatalf("ImportEncryptedCSV() imported %d entries, want 0", imported)
	}

	entries, err := vm.ListEntries()
	if err != nil {
		t.Fatalf("ListEntries() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "existing" {
		t.Fatalf("invalid-header import changed vault entries = %#v, want only existing entry", entries)
	}
}

func writeUnexpectedHeaderEncryptedCSV(t *testing.T, path, password string) {
	t.Helper()

	var plaintext bytes.Buffer
	writer := csv.NewWriter(&plaintext)
	if err := writer.WriteAll([][]string{
		{"title", "url", "username", "password", "notes"},
		{"valid", "https://valid.example", "alice", "one", "should not be imported"},
	}); err != nil {
		t.Fatalf("WriteAll() error = %v", err)
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		t.Fatalf("writer error = %v", err)
	}

	salt, err := crypto.GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt() error = %v", err)
	}
	encrypted, err := crypto.Encrypt(plaintext.Bytes(), crypto.DeriveKey(password, salt))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	data, err := json.Marshal(map[string]string{
		"salt": base64.StdEncoding.EncodeToString(salt), "content": encrypted, "version": "1.0",
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}
