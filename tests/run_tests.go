package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"screct-manage/internal/csvio"
	"screct-manage/internal/storage"
	"screct-manage/internal/vault"
)

func main() {
	fmt.Println("=== Running Integration Tests ===")

	tmpDir, err := os.MkdirTemp("", "screct-test-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	os.Setenv("HOME", tmpDir)

	fmt.Println("\n1. Test: Store initialization")
	store := storage.NewManager()
	if err := store.LoadConfig(); err != nil {
		panic(fmt.Sprintf("LoadConfig failed: %v", err))
	}
	fmt.Println("   PASS")

	fmt.Println("\n2. Test: Create profile")
	masterPwd := "MyStrongMasterPassword123!"
	if err := store.CreateProfile("testuser", masterPwd); err != nil {
		panic(fmt.Sprintf("CreateProfile failed: %v", err))
	}
	profiles := store.ListProfiles()
	if len(profiles) != 1 || profiles[0].Name != "testuser" {
		panic("Profile not created correctly")
	}
	fmt.Println("   PASS")

	fmt.Println("\n3. Test: Switch profile")
	if err := store.SwitchProfile("testuser", masterPwd); err != nil {
		panic(fmt.Sprintf("SwitchProfile failed: %v", err))
	}
	if store.IsLocked() {
		panic("Vault should be unlocked after switch")
	}
	active := store.GetActiveProfile()
	if active == nil || active.Name != "testuser" {
		panic("Active profile not set correctly")
	}
	fmt.Println("   PASS")

	fmt.Println("\n4. Test: Vault save and reload (persistence)")
	vaultMgr := vault.NewManager(store)
	entry1, err := vaultMgr.AddEntry(
		"GitHub",
		"https://github.com",
		"john_doe",
		"github_password_123",
		"Personal GitHub account",
	)
	if err != nil {
		panic(fmt.Sprintf("AddEntry failed: %v", err))
	}
	_, err = vaultMgr.AddEntry(
		"Google Account",
		"https://google.com",
		"john.doe@gmail.com",
		"google_pass_456",
		"Main email account",
	)
	if err != nil {
		panic(fmt.Sprintf("AddEntry2 failed: %v", err))
	}

	store.LockVault()
	if !store.IsLocked() {
		panic("Vault should be locked")
	}

	if err := store.UnlockVault(masterPwd); err != nil {
		panic(fmt.Sprintf("UnlockVault failed: %v", err))
	}

	count, err := vaultMgr.GetEntriesCount()
	if err != nil || count != 2 {
		panic(fmt.Sprintf("Expected 2 entries after reload, got %d (err: %v)", count, err))
	}
	fmt.Printf("   PASS (entries persisted: %d)\n", count)

	fmt.Println("\n5. Test: Get entry")
	got, err := vaultMgr.GetEntry(entry1.ID)
	if err != nil {
		panic(fmt.Sprintf("GetEntry failed: %v", err))
	}
	if got.Name != "GitHub" || got.Username != "john_doe" {
		panic(fmt.Sprintf("Entry data mismatch: %+v", got))
	}
	fmt.Println("   PASS")

	fmt.Println("\n6. Test: Update entry")
	updated, err := vaultMgr.UpdateEntry(entry1.ID, strPtr("GitHub (Updated)"), nil, strPtr("new_github_user"), nil, nil)
	if err != nil {
		panic(fmt.Sprintf("UpdateEntry failed: %v", err))
	}
	if updated.Name != "GitHub (Updated)" || updated.Username != "new_github_user" {
		panic(fmt.Sprintf("Update not applied: %+v", updated))
	}
	fmt.Println("   PASS")

	fmt.Println("\n7. Test: Search entries (fuzzy)")
	results, err := vaultMgr.SearchEntries("google")
	if err != nil {
		panic(fmt.Sprintf("SearchEntries failed: %v", err))
	}
	if len(results) != 1 {
		panic(fmt.Sprintf("Expected 1 result for 'google', got %d", len(results)))
	}
	if results[0].URL != "https://google.com" {
		panic("Search result mismatch")
	}

	results2, err := vaultMgr.SearchEntries("github")
	if err != nil || len(results2) != 1 {
		panic(fmt.Sprintf("Expected 1 result for 'github', got %d (err: %v)", len(results2), err))
	}
	fmt.Printf("   PASS (found %d, %d results)\n", len(results), len(results2))

	fmt.Println("\n8. Test: List entries")
	list, err := vaultMgr.ListEntries()
	if err != nil || len(list) != 2 {
		panic(fmt.Sprintf("ListEntries failed: %d entries (err: %v)", len(list), err))
	}
	fmt.Printf("   PASS (listed %d entries)\n", len(list))

	fmt.Println("\n9. Test: Password generator")
	cfg := vault.PasswordConfig{
		Length:      24,
		UseLower:    true,
		UseUpper:    true,
		UseNumbers:  true,
		UseSymbols:  true,
		ExcludeAmbi: true,
	}
	genPwd, err := vaultMgr.GeneratePassword(cfg)
	if err != nil || len(genPwd) != 24 {
		panic(fmt.Sprintf("GeneratePassword failed: len=%d, err=%v", len(genPwd), err))
	}
	fmt.Printf("   PASS (generated: %s...)\n", genPwd[:8])

	fmt.Println("\n10. Test: Delete entry")
	if err := vaultMgr.DeleteEntry(entry1.ID); err != nil {
		panic(fmt.Sprintf("DeleteEntry failed: %v", err))
	}
	count, _ = vaultMgr.GetEntriesCount()
	if count != 1 {
		panic(fmt.Sprintf("Expected 1 entry after delete, got %d", count))
	}
	fmt.Println("   PASS")

	fmt.Println("\n11. Test: Create second profile")
	if err := store.CreateProfile("workaccount", "WorkP@ss123"); err != nil {
		panic(fmt.Sprintf("Create second profile failed: %v", err))
	}
	profiles = store.ListProfiles()
	if len(profiles) != 2 {
		panic(fmt.Sprintf("Expected 2 profiles, got %d", len(profiles)))
	}
	fmt.Println("   PASS")

	fmt.Println("\n12. Test: Export encrypted CSV")
	if err := store.SwitchProfile("testuser", masterPwd); err != nil {
		panic(fmt.Sprintf("Switch back failed: %v", err))
	}

	_, err = vaultMgr.AddEntry("Twitter", "https://twitter.com", "@johndoe", "tw_pwd", "")
	if err != nil {
		panic(fmt.Sprintf("AddEntry3 failed: %v", err))
	}

	exportPath := filepath.Join(tmpDir, "export.enc.csv")
	if err := csvio.ExportEncryptedCSV(store, exportPath, "ExportPwd!987"); err != nil {
		panic(fmt.Sprintf("ExportEncryptedCSV failed: %v", err))
	}
	if _, err := os.Stat(exportPath); os.IsNotExist(err) {
		panic("Export file not created")
	}
	info, _ := os.Stat(exportPath)
	if info.Size() < 100 {
		panic("Export file too small")
	}
	fmt.Printf("   PASS (exported to %s, size=%d bytes)\n", exportPath, info.Size())

	fmt.Println("\n13. Test: Switch profile + delete, then import CSV into new profile")
	if err := store.CreateProfile("imported", "ImportPwd!111"); err != nil {
		panic(fmt.Sprintf("Create import profile failed: %v", err))
	}
	if err := store.SwitchProfile("imported", "ImportPwd!111"); err != nil {
		panic(fmt.Sprintf("Switch to imported failed: %v", err))
	}

	countBefore, _ := vaultMgr.GetEntriesCount()
	imported, err := csvio.ImportEncryptedCSV(store, exportPath, "ExportPwd!987")
	if err != nil {
		panic(fmt.Sprintf("ImportEncryptedCSV failed: %v", err))
	}
	countAfter, _ := vaultMgr.GetEntriesCount()
	if countAfter-countBefore != imported || imported == 0 {
		panic(fmt.Sprintf("Import mismatch: before=%d, after=%d, imported=%d", countBefore, countAfter, imported))
	}
	fmt.Printf("   PASS (imported %d entries)\n", imported)

	fmt.Println("\n14. Test: Wrong import password should fail")
	if err := store.SwitchProfile("testuser", masterPwd); err != nil {
		panic(fmt.Sprintf("Switch back failed: %v", err))
	}
	badImport, err := csvio.ImportEncryptedCSV(store, exportPath, "WrongPassword!")
	if err == nil {
		panic(fmt.Sprintf("Expected error for wrong password, imported %d", badImport))
	}
	fmt.Println("   PASS")

	fmt.Println("\n15. Test: Session timeout mechanism")
	store.SetSessionTimeout(2)
	if err := store.SaveConfig(); err != nil {
		panic(fmt.Sprintf("SaveConfig failed: %v", err))
	}
	stCfg := store.GetConfig()
	if stCfg.SessionTimeout != 2 {
		panic(fmt.Sprintf("Session timeout not saved: %d", stCfg.SessionTimeout))
	}
	fmt.Println("   PASS (timeout configurable)")

	fmt.Println("\n16. Test: Lock and Unlock flow")
	store.LockVault()
	if !store.IsLocked() {
		panic("Expected locked vault")
	}
	if err := store.UnlockVault("WrongPassword"); err == nil {
		panic("Expected error for wrong master password")
	}
	if err := store.UnlockVault(masterPwd); err != nil {
		panic(fmt.Sprintf("Unlock with correct pwd failed: %v", err))
	}
	if store.IsLocked() {
		panic("Vault should be unlocked")
	}
	fmt.Println("   PASS")

	fmt.Println("\n17. Test: Delete profile")
	if err := store.DeleteProfile("workaccount"); err != nil {
		panic(fmt.Sprintf("DeleteProfile failed: %v", err))
	}
	profiles = store.ListProfiles()
	if len(profiles) != 2 {
		panic(fmt.Sprintf("Expected 2 profiles after delete (testuser + imported), got %d", len(profiles)))
	}
	fmt.Println("   PASS")

	fmt.Println("\n18. Test: Encrypted data at rest (verify not plaintext)")
	active = store.GetActiveProfile()
	data, err := os.ReadFile(active.FilePath)
	if err != nil {
		panic(fmt.Sprintf("Read vault file failed: %v", err))
	}
	dataStr := string(data)
	if containsAny(dataStr, []string{"GitHub", "Google", "john_doe", "twitter", "google.com", "password"}) {
		panic("Plaintext data found in vault file! Encryption failed.")
	}
	fmt.Println("   PASS (vault file contains no plaintext secrets)")

	fmt.Println("\n19. Test: Config persistence")
	store2 := storage.NewManager()
	if err := store2.LoadConfig(); err != nil {
		panic(fmt.Sprintf("Reload config failed: %v", err))
	}
	stCfg2 := store2.GetConfig()
	if stCfg2.SessionTimeout != 2 {
		panic(fmt.Sprintf("Config not persisted, timeout=%d", stCfg2.SessionTimeout))
	}
	if len(store2.ListProfiles()) != 2 {
		panic("Profile list not persisted")
	}
	fmt.Println("   PASS")

	fmt.Println("\n20. Test: UpdatedAt timestamps advance")
	entries, _ := vaultMgr.ListEntries()
	if len(entries) > 0 {
		origUpdated := entries[0].UpdatedAt
		time.Sleep(10 * time.Millisecond)
		_, err = vaultMgr.UpdateEntry(entries[0].ID, strPtr(entries[0].Name+"-Updated"), nil, nil, nil, nil)
		if err != nil {
			panic(fmt.Sprintf("Update for timestamp test failed: %v", err))
		}
		e, _ := vaultMgr.GetEntry(entries[0].ID)
		if !e.UpdatedAt.After(origUpdated) {
			panic("UpdatedAt did not advance")
		}
	}
	fmt.Println("   PASS")

	fmt.Println("\n========================================")
	fmt.Println("All integration tests PASSED!")
	fmt.Println("========================================")
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		for i := 0; i <= len(s)-len(n); i++ {
			if s[i:i+len(n)] == n {
				return true
			}
		}
	}
	return false
}

// strPtr returns a pointer to s, so a non-nil (including "") value is passed to
// UpdateEntry to mean "overwrite", while nil (passed directly) means "keep".
func strPtr(s string) *string { return &s }
