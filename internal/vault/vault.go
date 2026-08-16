package vault

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"screct-manage/internal/storage"
)

type Manager struct {
	store *storage.Manager
	mu    sync.Mutex
}

func NewManager(store *storage.Manager) *Manager {
	return &Manager{store: store}
}

func (vm *Manager) AddEntry(name, url, username, password, notes string) (*storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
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

	if err := vm.store.SaveVault(); err != nil {
		return nil, err
	}

	return &entry, nil
}

func (vm *Manager) GetEntry(id string) (*storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
	}

	for i := range vault.Entries {
		if vault.Entries[i].ID == id {
			return &vault.Entries[i], nil
		}
	}

	return nil, errors.New("entry not found")
}

func (vm *Manager) ListEntries() ([]storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
	}

	entries := make([]storage.Entry, len(vault.Entries))
	copy(entries, vault.Entries)

	return entries, nil
}

func (vm *Manager) UpdateEntry(id, name, url, username, password, notes string) (*storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
	}

	for i := range vault.Entries {
		if vault.Entries[i].ID == id {
			if name != "" {
				vault.Entries[i].Name = name
			}
			if url != "" {
				vault.Entries[i].URL = url
			}
			if username != "" {
				vault.Entries[i].Username = username
			}
			if password != "" {
				vault.Entries[i].Password = password
			}
			if notes != "" {
				vault.Entries[i].Notes = notes
			}
			vault.Entries[i].UpdatedAt = time.Now()

			if err := vm.store.SaveVault(); err != nil {
				return nil, err
			}

			return &vault.Entries[i], nil
		}
	}

	return nil, errors.New("entry not found")
}

func (vm *Manager) UpdateEntryFields(id string, fields map[string]*string) (*storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
	}

	for i := range vault.Entries {
		if vault.Entries[i].ID != id {
			continue
		}

		if value, ok := fields["name"]; ok {
			vault.Entries[i].Name = *value
		}
		if value, ok := fields["url"]; ok {
			vault.Entries[i].URL = *value
		}
		if value, ok := fields["username"]; ok {
			vault.Entries[i].Username = *value
		}
		if value, ok := fields["password"]; ok {
			vault.Entries[i].Password = *value
		}
		if value, ok := fields["notes"]; ok {
			vault.Entries[i].Notes = *value
		}
		vault.Entries[i].UpdatedAt = time.Now()

		if err := vm.store.SaveVault(); err != nil {
			return nil, err
		}
		return &vault.Entries[i], nil
	}

	return nil, errors.New("entry not found")
}

func (vm *Manager) DeleteEntry(id string) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return errors.New("vault not initialized")
	}

	for i := range vault.Entries {
		if vault.Entries[i].ID == id {
			vault.Entries = append(vault.Entries[:i], vault.Entries[i+1:]...)
			return vm.store.SaveVault()
		}
	}

	return errors.New("entry not found")
}

func (vm *Manager) SearchEntries(query string) ([]storage.Entry, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return nil, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return nil, errors.New("vault not initialized")
	}

	query = strings.ToLower(query)
	var results []storage.Entry

	for _, entry := range vault.Entries {
		if strings.Contains(strings.ToLower(entry.Name), query) ||
			strings.Contains(strings.ToLower(entry.URL), query) ||
			strings.Contains(strings.ToLower(entry.Username), query) {
			results = append(results, entry)
		}
	}

	return results, nil
}

func (vm *Manager) GetEntriesCount() (int, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if vm.store.IsLocked() {
		return 0, errors.New("vault is locked")
	}

	vault := vm.store.GetVault()
	if vault == nil {
		return 0, errors.New("vault not initialized")
	}

	return len(vault.Entries), nil
}

type PasswordConfig struct {
	Length      int
	UseLower    bool
	UseUpper    bool
	UseNumbers  bool
	UseSymbols  bool
	ExcludeAmbi bool
}

const (
	lowerChars  = "abcdefghijklmnopqrstuvwxyz"
	upperChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	numberChars = "0123456789"
	symbolChars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
	ambiguous   = "0O1lI"
)

func (vm *Manager) GeneratePassword(cfg PasswordConfig) (string, error) {
	if cfg.Length <= 0 {
		cfg.Length = 16
	}
	if cfg.Length < 4 {
		return "", fmt.Errorf("password length must be at least 4")
	}
	if !cfg.UseLower && !cfg.UseUpper && !cfg.UseNumbers && !cfg.UseSymbols {
		cfg.UseLower = true
		cfg.UseUpper = true
		cfg.UseNumbers = true
	}

	var charset strings.Builder
	var requiredChars []string

	if cfg.UseLower {
		chars := lowerChars
		if cfg.ExcludeAmbi {
			chars = filterChars(chars, ambiguous)
		}
		charset.WriteString(chars)
		c, _ := randomChar(chars)
		requiredChars = append(requiredChars, c)
	}
	if cfg.UseUpper {
		chars := upperChars
		if cfg.ExcludeAmbi {
			chars = filterChars(chars, ambiguous)
		}
		charset.WriteString(chars)
		c, _ := randomChar(chars)
		requiredChars = append(requiredChars, c)
	}
	if cfg.UseNumbers {
		chars := numberChars
		if cfg.ExcludeAmbi {
			chars = filterChars(chars, ambiguous)
		}
		charset.WriteString(chars)
		c, _ := randomChar(chars)
		requiredChars = append(requiredChars, c)
	}
	if cfg.UseSymbols {
		charset.WriteString(symbolChars)
		c, _ := randomChar(symbolChars)
		requiredChars = append(requiredChars, c)
	}

	charsetStr := charset.String()
	if len(charsetStr) == 0 {
		return "", fmt.Errorf("empty character set")
	}

	password := make([]string, cfg.Length)

	for i, c := range requiredChars {
		password[i] = c
	}

	for i := len(requiredChars); i < cfg.Length; i++ {
		c, err := randomChar(charsetStr)
		if err != nil {
			return "", err
		}
		password[i] = c
	}

	for i := range password {
		j, err := randomInt(i + 1)
		if err != nil {
			return "", err
		}
		password[i], password[j%cfg.Length] = password[j%cfg.Length], password[i]
	}

	return strings.Join(password, ""), nil
}

func filterChars(chars, exclude string) string {
	var result strings.Builder
	for _, c := range chars {
		if !strings.ContainsRune(exclude, c) {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func randomChar(charset string) (string, error) {
	if len(charset) == 0 {
		return "", fmt.Errorf("empty charset")
	}
	b := make([]byte, 1)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return string(charset[int(b[0])%len(charset)]), nil
}

func randomInt(max int) (int, error) {
	if max <= 0 {
		return 0, nil
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return 0, err
	}
	n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16 | int(b[3])<<24
	if n < 0 {
		n = -n
	}
	return n % max, nil
}
