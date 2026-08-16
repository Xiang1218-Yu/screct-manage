package csvio

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/uuid"

	"screct-manage/internal/crypto"
	"screct-manage/internal/storage"
)

type csvEntry struct {
	Name     string
	URL      string
	Username string
	Password string
	Notes    string
}

func ExportEncryptedCSV(store *storage.Manager, outputPath string, exportPassword string) error {
	if store.IsLocked() {
		return errors.New("vault is locked")
	}

	vault := store.GetVault()
	if vault == nil {
		return errors.New("vault not initialized")
	}

	salt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}

	key := crypto.DeriveKey(exportPassword, salt)

	records := make([][]string, 0)
	records = append(records, []string{"name", "url", "username", "password", "notes"})

	for _, entry := range vault.Entries {
		records = append(records, []string{
			entry.Name,
			entry.URL,
			entry.Username,
			entry.Password,
			entry.Notes,
		})
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.WriteAll(records); err != nil {
		return err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}

	encrypted, err := crypto.Encrypt(buf.Bytes(), key)
	if err != nil {
		return err
	}

	wrapper := map[string]string{
		"salt":    base64.StdEncoding.EncodeToString(salt),
		"content": encrypted,
		"version": "1.0",
	}

	data, err := json.MarshalIndent(wrapper, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(outputPath, data, 0600)
}

func ImportEncryptedCSV(store *storage.Manager, inputPath string, importPassword string) (int, error) {
	if store.IsLocked() {
		return 0, errors.New("vault is locked")
	}

	vault := store.GetVault()
	if vault == nil {
		return 0, errors.New("vault not initialized")
	}

	data, err := os.ReadFile(inputPath)
	if err != nil {
		return 0, err
	}

	var wrapper map[string]string
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return 0, fmt.Errorf("invalid file format: %w", err)
	}

	saltB64, ok := wrapper["salt"]
	if !ok {
		return 0, errors.New("salt not found in file")
	}

	encryptedContent, ok := wrapper["content"]
	if !ok {
		return 0, errors.New("content not found in file")
	}

	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return 0, err
	}

	key := crypto.DeriveKey(importPassword, salt)

	csvBytes, err := crypto.Decrypt(encryptedContent, key)
	if err != nil {
		return 0, errors.New("invalid import password or corrupted file")
	}

	reader := csv.NewReader(bytes.NewReader(csvBytes))
	records, err := reader.ReadAll()
	if err != nil {
		return 0, err
	}

	if len(records) < 2 {
		return 0, errors.New("no data records found")
	}

	// Build a set of entries already present in the vault so that restoring
	// the same backup twice does not duplicate records. The backup only stores
	// the entry content (name/url/username/password/notes), so dedupe on that
	// content rather than on the ID, which is regenerated on every import.
	existing := make(map[string]struct{}, len(vault.Entries))
	for _, entry := range vault.Entries {
		existing[entryContentKey(entry.Name, entry.URL, entry.Username, entry.Password, entry.Notes)] = struct{}{}
	}

	imported := 0
	for i, record := range records {
		if i == 0 {
			continue
		}

		if len(record) < 5 {
			continue
		}

		name, url, username, password, notes := record[0], record[1], record[2], record[3], record[4]
		key := entryContentKey(name, url, username, password, notes)
		if _, ok := existing[key]; ok {
			// An entry with identical content is already restored; skip it.
			continue
		}

		entry := storage.Entry{
			ID:        uuid.New().String(),
			Name:      name,
			URL:       url,
			Username:  username,
			Password:  password,
			Notes:     notes,
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		}

		vault.Entries = append(vault.Entries, entry)
		existing[key] = struct{}{}
		imported++
	}

	if err := store.SaveVault(); err != nil {
		return 0, err
	}

	return imported, nil
}

// entryContentKey produces a stable identifier for an entry based on its
// content. A NUL byte separates the fields so that ambiguous concatenations
// (e.g. ("a","b") vs ("a\x00b","")) cannot collide; CSV fields are text and
// never contain NUL bytes.
func entryContentKey(name, url, username, password, notes string) string {
	return name + "\x00" + url + "\x00" + username + "\x00" + password + "\x00" + notes
}

func readAll(f *os.File) ([]byte, error) {
	defer f.Close()
	var result []byte
	buf := make([]byte, 4096)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			result = append(result, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return result, err
		}
	}
	return result, nil
}
