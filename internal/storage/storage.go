package storage

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"screct-manage/internal/crypto"
)

type Entry struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ImportFingerprint returns a stable value for detecting a credential that was
// already restored from an encrypted CSV backup. It deliberately excludes the
// generated entry ID and timestamps, which differ on every import.
func (e Entry) ImportFingerprint() string {
	parts := []string{
		strings.TrimSpace(e.Name),
		strings.TrimSpace(e.URL),
		strings.TrimSpace(e.Username),
		e.Password,
		e.Notes,
	}
	for i := range parts {
		parts[i] = strings.ToLower(parts[i])
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

type Vault struct {
	Salt      string    `json:"salt"`
	Entries   []Entry   `json:"entries"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Profile struct {
	Name      string    `json:"name"`
	FilePath  string    `json:"file_path"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

type Config struct {
	Profiles       []Profile `json:"profiles"`
	SessionTimeout int       `json:"session_timeout"`
}

type Manager struct {
	mu         sync.RWMutex
	vault      *Vault
	key        []byte
	configPath string
	config     *Config
	profile    string
	dataDir    string
}

func NewManager() *Manager {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		homeDir = "."
	}
	dataDir := filepath.Join(homeDir, ".screct-manage")
	configPath := filepath.Join(dataDir, "config.json")

	return &Manager{
		dataDir:    dataDir,
		configPath: configPath,
		config: &Config{
			SessionTimeout: 300,
		},
	}
}

func (m *Manager) ensureDataDir() error {
	if _, err := os.Stat(m.dataDir); os.IsNotExist(err) {
		return os.MkdirAll(m.dataDir, 0700)
	}
	return nil
}

func (m *Manager) LoadConfig() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureDataDir(); err != nil {
		return err
	}

	data, err := os.ReadFile(m.configPath)
	if err != nil {
		if os.IsNotExist(err) {
			m.config = &Config{
				SessionTimeout: 300,
				Profiles:       []Profile{},
			}
			return m.saveConfigLocked()
		}
		return err
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}
	m.config = &config
	return nil
}

func (m *Manager) saveConfigLocked() error {
	data, err := json.MarshalIndent(m.config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.configPath, data, 0600)
}

func (m *Manager) SaveConfig() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveConfigLocked()
}

func (m *Manager) GetConfig() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

func (m *Manager) SetSessionTimeout(seconds int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config.SessionTimeout = seconds
}

func (m *Manager) GetProfile() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.profile
}

func (m *Manager) ListProfiles() []Profile {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.Profiles
}

func (m *Manager) CreateProfile(name string, masterPassword string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, p := range m.config.Profiles {
		if p.Name == name {
			return errors.New("profile already exists")
		}
	}

	profilePath := filepath.Join(m.dataDir, name+".vault")

	salt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}
	key := crypto.DeriveKey(masterPassword, salt)

	vault := &Vault{
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Entries:   []Entry{},
		Version:   1,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	if err := m.saveVaultToFile(profilePath, vault, key); err != nil {
		return err
	}

	profile := Profile{
		Name:      name,
		FilePath:  profilePath,
		Active:    false,
		CreatedAt: time.Now(),
	}
	m.config.Profiles = append(m.config.Profiles, profile)

	if err := m.saveConfigLocked(); err != nil {
		return err
	}

	return nil
}

func (m *Manager) SwitchProfile(name string, masterPassword string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var profile *Profile
	for i := range m.config.Profiles {
		if m.config.Profiles[i].Name == name {
			profile = &m.config.Profiles[i]
			break
		}
	}
	if profile == nil {
		return errors.New("profile not found")
	}

	vault, key, err := m.loadVaultFromFile(profile.FilePath, masterPassword)
	if err != nil {
		return err
	}

	for i := range m.config.Profiles {
		m.config.Profiles[i].Active = m.config.Profiles[i].Name == name
	}

	m.vault = vault
	m.key = key
	m.profile = name

	return m.saveConfigLocked()
}

func (m *Manager) DeleteProfile(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, p := range m.config.Profiles {
		if p.Name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		return errors.New("profile not found")
	}

	profile := m.config.Profiles[idx]
	if err := os.Remove(profile.FilePath); err != nil && !os.IsNotExist(err) {
		return err
	}

	m.config.Profiles = append(m.config.Profiles[:idx], m.config.Profiles[idx+1:]...)

	if m.profile == name {
		m.vault = nil
		m.key = nil
		m.profile = ""
	}

	return m.saveConfigLocked()
}

func (m *Manager) GetActiveProfile() *Profile {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.config.Profiles {
		if m.config.Profiles[i].Active {
			return &m.config.Profiles[i]
		}
	}
	return nil
}

func (m *Manager) SaveVault() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.vault == nil || m.key == nil {
		return errors.New("vault not unlocked")
	}

	profile := m.getActiveProfileLocked()
	if profile == nil {
		return errors.New("no active profile")
	}

	m.vault.UpdatedAt = time.Now()
	return m.saveVaultToFile(profile.FilePath, m.vault, m.key)
}

func (m *Manager) getActiveProfileLocked() *Profile {
	for i := range m.config.Profiles {
		if m.config.Profiles[i].Active {
			return &m.config.Profiles[i]
		}
	}
	return nil
}

func (m *Manager) LockVault() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vault = nil
	m.key = nil
}

func (m *Manager) UnlockVault(masterPassword string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	profile := m.getActiveProfileLocked()
	if profile == nil {
		return errors.New("no active profile")
	}

	vault, key, err := m.loadVaultFromFile(profile.FilePath, masterPassword)
	if err != nil {
		return err
	}

	m.vault = vault
	m.key = key
	return nil
}

func (m *Manager) IsLocked() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.vault == nil || m.key == nil
}

func (m *Manager) saveVaultToFile(path string, vault *Vault, key []byte) error {
	jsonData, err := json.Marshal(vault)
	if err != nil {
		return err
	}

	encrypted, err := crypto.Encrypt(jsonData, key)
	if err != nil {
		return err
	}

	wrapper := map[string]string{
		"vault": encrypted,
		"salt":  vault.Salt,
	}
	data, err := json.Marshal(wrapper)
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0600)
}

func (m *Manager) loadVaultFromFile(path string, masterPassword string) (*Vault, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}

	var wrapper map[string]interface{}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, nil, err
	}

	encrypted, ok := wrapper["vault"].(string)
	if !ok {
		return nil, nil, errors.New("invalid vault format")
	}

	saltB64, ok := wrapper["salt"].(string)
	if !ok {
		return nil, nil, errors.New("salt not found in vault")
	}

	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return nil, nil, err
	}

	key := crypto.DeriveKey(masterPassword, salt)

	jsonBytes, err := crypto.Decrypt(encrypted, key)
	if err != nil {
		return nil, nil, errors.New("invalid master password or corrupted vault")
	}

	var vault Vault
	if err := json.Unmarshal(jsonBytes, &vault); err != nil {
		return nil, nil, err
	}

	return &vault, key, nil
}

func (m *Manager) GetVault() *Vault {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.vault
}

func (m *Manager) GetKey() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.key
}
