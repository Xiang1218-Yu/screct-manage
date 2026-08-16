package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"screct-manage/internal/csvio"
	"screct-manage/internal/session"
	"screct-manage/internal/storage"
	"screct-manage/internal/vault"
)

type App struct {
	store     *storage.Manager
	vault     *vault.Manager
	session   *session.Manager
	shellIn   *bufio.Reader
	shellMode bool
}

func NewApp() *App {
	store := storage.NewManager()
	vm := vault.NewManager(store)
	sm := session.NewManager(store)
	sm.SetOnLockCallback(func() {
		fmt.Println("\n[Session expired. Vault locked. Please unlock to continue.]")
	})
	return &App{store: store, vault: vm, session: sm}
}

func (a *App) Init() error {
	if err := a.store.LoadConfig(); err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	activeProfile := a.store.GetActiveProfile()
	if activeProfile != nil {
		state := "LOCKED (run 'unlock')"
		if !a.store.IsLocked() {
			state = "UNLOCKED"
		}
		fmt.Printf("Profile: %s [%s]\n", activeProfile.Name, state)
	}
	return nil
}

func (a *App) touch() {
	a.session.ResetTimeout()
}

func (a *App) ensureUnlocked() error {
	if a.store.IsLocked() {
		return fmt.Errorf("vault is locked, run 'unlock' first")
	}
	a.touch()
	return nil
}

func (a *App) buildRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "screct",
		Short: "A secure command-line password manager",
		Long: `screct-manage is a secure password manager that stores passwords locally
using AES-256-GCM encryption with PBKDF2 key derivation.

Supports:
- Add, query, update, delete password entries
- Fuzzy search by name or URL
- Strong password generator
- Encrypted CSV import/export
- Session timeout auto-lock (default 5 minutes)
- Multiple profiles/accounts

Run without arguments (or 'screct shell') to enter interactive session mode,
where the vault stays unlocked in memory after a single unlock.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(a.newShellCmd())
	rootCmd.AddCommand(a.newInitCmd())
	rootCmd.AddCommand(a.newProfileCmd())
	rootCmd.AddCommand(a.newUnlockCmd())
	rootCmd.AddCommand(a.newLockCmd())
	rootCmd.AddCommand(a.newAddCmd())
	rootCmd.AddCommand(a.newGetCmd())
	rootCmd.AddCommand(a.newListCmd())
	rootCmd.AddCommand(a.newUpdateCmd())
	rootCmd.AddCommand(a.newDeleteCmd())
	rootCmd.AddCommand(a.newSearchCmd())
	rootCmd.AddCommand(a.newGenerateCmd())
	rootCmd.AddCommand(a.newExportCmd())
	rootCmd.AddCommand(a.newImportCmd())
	rootCmd.AddCommand(a.newTimeoutCmd())
	rootCmd.AddCommand(a.newStatusCmd())

	return rootCmd
}

func (a *App) Execute() error {
	rootCmd := a.buildRootCmd()

	// No subcommand provided -> enter interactive shell mode.
	if len(os.Args) <= 1 {
		return a.runShell()
	}

	return rootCmd.Execute()
}

func (a *App) newShellCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "shell",
		Short: "Enter interactive session mode (vault stays unlocked)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runShell()
		},
	}
}

func (a *App) runShell() error {
	// Reuse a single root command instance across the whole session so that
	// the App's in-memory vault/key stay alive between commands.
	rootCmd := a.buildRootCmd()

	fmt.Println("screct-manage interactive shell. Type 'help' for commands, 'exit' to quit.")
	active := a.store.GetActiveProfile()
	if active == nil {
		fmt.Println("No active profile. Run: init  (to create) or  profile switch <name>")
	} else if a.store.IsLocked() {
		fmt.Printf("Profile '%s' is LOCKED. Run: unlock\n", active.Name)
	} else {
		fmt.Printf("Profile '%s' unlocked. %d entries loaded.\n", active.Name, entryCountSafe(a))
	}
	a.session.Start()

	// Shared buffered reader for the whole shell so that both command
	// dispatch and password prompts read from the same buffer (otherwise
	// two bufio.Readers on os.Stdin would desync and lose input).
	a.shellIn = bufio.NewReader(os.Stdin)
	a.shellMode = true
	defer func() { a.shellMode = false }()

	for {
		// Show a short prompt reflecting lock state.
		prompt := "screct> "
		if a.store.IsLocked() {
			prompt = "screct[locked]> "
		}
		fmt.Print(prompt)

		line, err := a.shellIn.ReadString('\n')
		if err != nil {
			// EOF (Ctrl-D) -> gracefully exit.
			fmt.Println()
			a.store.LockVault()
			return nil
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch strings.ToLower(line) {
		case "exit", "quit", "q":
			fmt.Println("Locking vault and exiting...")
			a.store.LockVault()
			return nil
		case "help", "?":
			printShellHelp(rootCmd)
			continue
		}

		args := shellArgs(line)
		cmd, _, flagsErr := rootCmd.Find(args)
		if cmd == nil || flagsErr != nil {
			fmt.Fprintf(os.Stderr, "Unknown command: %s (type 'help')\n", args[0])
			continue
		}

		// Re-run the subcommand in-place. We keep the same rootCmd so the App's
		// in-memory vault/key remain alive between commands.
		oldArgs := os.Args
		os.Args = append([]string{"screct"}, args...)
		err = cmd.Execute()
		os.Args = oldArgs
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			// Continue the loop; don't abort the shell on command errors.
		}
	}
}

func entryCountSafe(a *App) int {
	if a.store.IsLocked() {
		return 0
	}
	n, err := a.vault.GetEntriesCount()
	if err != nil {
		return 0
	}
	return n
}

// shellArgs splits an input line into args, honoring simple double-quoted strings.
func shellArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func printShellHelp(root *cobra.Command) {
	fmt.Println("Available commands:")
	for _, c := range root.Commands() {
		if c.Name() == "shell" {
			continue
		}
		fmt.Printf("  %-10s %s\n", c.Name(), c.Short)
	}
	fmt.Println("  exit       Exit the shell (locks vault)")
	fmt.Println("  help       Show this help")
}

func (a *App) readPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	// In shell mode we always read from the shared shell buffer so that
	// password input stays in sync with the command loop.
	if a.shellMode && a.shellIn != nil {
		line, err := a.shellIn.ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	// Standalone (non-shell) mode: use secure no-echo read when stdin is a
	// real terminal; otherwise fall back to a buffered line read so the tool
	// also works in pipes/scripts.
	if term.IsTerminal(int(syscall.Stdin)) {
		bytePassword, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Println()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(bytePassword)), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *App) readPasswordConfirm(prompt string) (string, error) {
	for {
		p1, err := a.readPassword(prompt)
		if err != nil {
			return "", err
		}
		if len(p1) == 0 {
			fmt.Println("Password cannot be empty")
			continue
		}
		p2, err := a.readPassword("Confirm password: ")
		if err != nil {
			return "", err
		}
		if p1 != p2 {
			fmt.Println("Passwords do not match, try again")
			continue
		}
		return p1, nil
	}
}

func (a *App) readInput(prompt string) string {
	fmt.Print(prompt)
	var reader *bufio.Reader
	if a.shellMode && a.shellIn != nil {
		reader = a.shellIn
	} else {
		reader = bufio.NewReader(os.Stdin)
	}
	text, err := reader.ReadString('\n')
	if err != nil && text == "" {
		return ""
	}
	return strings.TrimSpace(text)
}

func (a *App) newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize a new profile (account)",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			name := a.readInput("Profile name: ")
			if name == "" {
				return fmt.Errorf("profile name required")
			}

			pwd, err := a.readPasswordConfirm("Create master password: ")
			if err != nil {
				return err
			}

			if err := a.store.CreateProfile(name, pwd); err != nil {
				return err
			}

			if err := a.store.SwitchProfile(name, pwd); err != nil {
				return err
			}

			a.session.Start()

			fmt.Printf("Profile '%s' created and activated successfully.\n", name)
			return nil
		},
	}
}

func (a *App) newProfileCmd() *cobra.Command {
	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage profiles (accounts)",
	}

	profileCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			profiles := a.store.ListProfiles()
			if len(profiles) == 0 {
				fmt.Println("No profiles found. Run 'init' to create one.")
				return nil
			}
			fmt.Println("Profiles:")
			for _, p := range profiles {
				mark := " "
				if p.Active {
					mark = "*"
				}
				fmt.Printf("  %s %s\n", mark, p.Name)
			}
			return nil
		},
	})

	profileCmd.AddCommand(&cobra.Command{
		Use:   "switch [profile]",
		Short: "Switch to another profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			name := args[0]
			pwd, err := a.readPassword(fmt.Sprintf("Master password for '%s': ", name))
			if err != nil {
				return err
			}
			if err := a.store.SwitchProfile(name, pwd); err != nil {
				return err
			}
			a.session.Start()
			fmt.Printf("Switched to profile '%s'.\n", name)
			return nil
		},
	})

	profileCmd.AddCommand(&cobra.Command{
		Use:   "delete [profile]",
		Short: "Delete a profile (permanently!)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			name := args[0]
			confirm := a.readInput(fmt.Sprintf("Are you sure you want to delete profile '%s'? This cannot be undone. (yes/no): ", name))
			if strings.ToLower(confirm) != "yes" {
				fmt.Println("Aborted.")
				return nil
			}
			if err := a.store.DeleteProfile(name); err != nil {
				return err
			}
			a.session.Stop()
			fmt.Printf("Profile '%s' deleted.\n", name)
			return nil
		},
	})

	return profileCmd
}

func (a *App) newUnlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault with master password",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			active := a.store.GetActiveProfile()
			if active == nil {
				return fmt.Errorf("no active profile, run 'profile switch' or 'init' first")
			}

			pwd, err := a.readPassword(fmt.Sprintf("Master password for '%s': ", active.Name))
			if err != nil {
				return err
			}

			if err := a.store.UnlockVault(pwd); err != nil {
				return err
			}

			a.session.Start()
			fmt.Println("Vault unlocked.")
			return nil
		},
	}
}

func (a *App) newLockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock the vault immediately",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.store.LockVault()
			a.session.Stop()
			fmt.Println("Vault locked.")
			return nil
		},
	}
}

func (a *App) newAddCmd() *cobra.Command {
	var (
		name     string
		url      string
		username string
		password string
		notes    string
		genPass  bool
		genLen   int
	)

	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a new password entry",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			if name == "" {
				name = a.readInput("Name: ")
			}
			if name == "" {
				return fmt.Errorf("name is required")
			}
			if url == "" {
				url = a.readInput("URL: ")
			}
			if username == "" {
				username = a.readInput("Username: ")
			}

			if genPass {
				cfg := vault.PasswordConfig{
					Length:     genLen,
					UseLower:   true,
					UseUpper:   true,
					UseNumbers: true,
					UseSymbols: true,
				}
				generated, err := a.vault.GeneratePassword(cfg)
				if err != nil {
					return err
				}
				password = generated
				fmt.Printf("Generated password: %s\n", generated)
			} else if password == "" {
				p, err := a.readPassword("Password: ")
				if err != nil {
					return err
				}
				password = p
			}

			if notes == "" {
				notes = a.readInput("Notes: ")
			}

			entry, err := a.vault.AddEntry(name, url, username, password, notes)
			if err != nil {
				return err
			}

			fmt.Printf("Entry added successfully (ID: %s)\n", entry.ID)
			return nil
		},
	}

	cmd.Flags().StringVarP(&name, "name", "n", "", "Entry name")
	cmd.Flags().StringVarP(&url, "url", "u", "", "URL")
	cmd.Flags().StringVarP(&username, "username", "U", "", "Username")
	cmd.Flags().StringVarP(&password, "password", "p", "", "Password")
	cmd.Flags().StringVarP(&notes, "notes", "N", "", "Notes")
	cmd.Flags().BoolVarP(&genPass, "generate", "g", false, "Generate a strong password")
	cmd.Flags().IntVarP(&genLen, "length", "l", 16, "Generated password length")

	return cmd
}

func (a *App) newGetCmd() *cobra.Command {
	var showPassword bool

	cmd := &cobra.Command{
		Use:   "get [id]",
		Short: "Get a password entry by ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			entry, err := a.vault.GetEntry(args[0])
			if err != nil {
				return err
			}

			printEntry(entry, showPassword)
			return nil
		},
	}

	cmd.Flags().BoolVarP(&showPassword, "show-password", "s", false, "Display the password in plain text")
	return cmd
}

func (a *App) newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all password entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			entries, err := a.vault.ListEntries()
			if err != nil {
				return err
			}

			if len(entries) == 0 {
				fmt.Println("No entries found.")
				return nil
			}

			fmt.Printf("Total: %d entries\n\n", len(entries))
			for _, entry := range entries {
				printEntrySummary(entry)
			}
			return nil
		},
	}
}

func (a *App) newUpdateCmd() *cobra.Command {
	var (
		name     string
		url      string
		username string
		password string
		notes    string
		genPass  bool
		genLen   int
	)

	cmd := &cobra.Command{
		Use:   "update [id]",
		Short: "Update a password entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			if genPass {
				cfg := vault.PasswordConfig{
					Length:     genLen,
					UseLower:   true,
					UseUpper:   true,
					UseNumbers: true,
					UseSymbols: true,
				}
				generated, err := a.vault.GeneratePassword(cfg)
				if err != nil {
					return err
				}
				password = generated
				fmt.Printf("Generated password: %s\n", generated)
			}

			// Only overwrite fields the user explicitly provided on this
			// invocation. A flag set to "" (--username=) clears the field; a
			// flag left unspecified (nil pointer) keeps the existing value.
			flags := cmd.Flags()
			var namePtr, urlPtr, usernamePtr, passwordPtr, notesPtr *string
			if flags.Changed("name") {
				namePtr = &name
			}
			if flags.Changed("url") {
				urlPtr = &url
			}
			if flags.Changed("username") {
				usernamePtr = &username
			}
			if flags.Changed("password") {
				passwordPtr = &password
			}
			if flags.Changed("notes") {
				notesPtr = &notes
			}

			entry, err := a.vault.UpdateEntry(args[0], namePtr, urlPtr, usernamePtr, passwordPtr, notesPtr)
			if err != nil {
				return err
			}

			fmt.Printf("Entry '%s' updated successfully.\n", entry.ID)
			return nil
		},
	}

	cmd.Flags().StringVarP(&name, "name", "n", "", "New name")
	cmd.Flags().StringVarP(&url, "url", "u", "", "New URL")
	cmd.Flags().StringVarP(&username, "username", "U", "", "New username")
	cmd.Flags().StringVarP(&password, "password", "p", "", "New password")
	cmd.Flags().StringVarP(&notes, "notes", "N", "", "New notes")
	cmd.Flags().BoolVarP(&genPass, "generate", "g", false, "Generate a new strong password")
	cmd.Flags().IntVarP(&genLen, "length", "l", 16, "Generated password length")

	return cmd
}

func (a *App) newDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "delete [id]",
		Short: "Delete a password entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			id := args[0]
			confirm := a.readInput(fmt.Sprintf("Are you sure you want to delete entry '%s'? (yes/no): ", id))
			if strings.ToLower(confirm) != "yes" {
				fmt.Println("Aborted.")
				return nil
			}

			if err := a.vault.DeleteEntry(id); err != nil {
				return err
			}

			fmt.Printf("Entry '%s' deleted.\n", id)
			return nil
		},
	}
}

func (a *App) newSearchCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "search [query]",
		Short: "Fuzzy search entries by name or URL",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			results, err := a.vault.SearchEntries(args[0])
			if err != nil {
				return err
			}

			if len(results) == 0 {
				fmt.Println("No matching entries found.")
				return nil
			}

			fmt.Printf("Found %d match(es):\n\n", len(results))
			for _, entry := range results {
				printEntrySummary(entry)
			}
			return nil
		},
	}
}

func (a *App) newGenerateCmd() *cobra.Command {
	var (
		length    int
		noUpper   bool
		noLower   bool
		noNumbers bool
		noSymbols bool
		noAmbi    bool
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a strong password",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			cfg := vault.PasswordConfig{
				Length:      length,
				UseLower:    !noLower,
				UseUpper:    !noUpper,
				UseNumbers:  !noNumbers,
				UseSymbols:  !noSymbols,
				ExcludeAmbi: noAmbi,
			}
			pwd, err := a.vault.GeneratePassword(cfg)
			if err != nil {
				return err
			}
			fmt.Println(pwd)
			return nil
		},
	}

	cmd.Flags().IntVarP(&length, "length", "l", 16, "Password length (min 4)")
	cmd.Flags().BoolVar(&noUpper, "no-upper", false, "Exclude uppercase letters")
	cmd.Flags().BoolVar(&noLower, "no-lower", false, "Exclude lowercase letters")
	cmd.Flags().BoolVar(&noNumbers, "no-numbers", false, "Exclude numbers")
	cmd.Flags().BoolVar(&noSymbols, "no-symbols", false, "Exclude symbols")
	cmd.Flags().BoolVar(&noAmbi, "no-ambiguous", false, "Exclude ambiguous characters (0, O, 1, l, I)")

	return cmd
}

func (a *App) newExportCmd() *cobra.Command {
	var outputPath string

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export entries to encrypted CSV",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			if outputPath == "" {
				outputPath = a.readInput("Output file path: ")
			}
			if outputPath == "" {
				return fmt.Errorf("output path required")
			}

			exportPwd, err := a.readPasswordConfirm("Create export password: ")
			if err != nil {
				return err
			}

			if err := csvio.ExportEncryptedCSV(a.store, outputPath, exportPwd); err != nil {
				return err
			}

			fmt.Printf("Exported to %s\n", outputPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output file path")
	return cmd
}

func (a *App) newImportCmd() *cobra.Command {
	var inputPath string

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import entries from encrypted CSV",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.ensureUnlocked(); err != nil {
				return err
			}

			if inputPath == "" {
				inputPath = a.readInput("Input file path: ")
			}
			if inputPath == "" {
				return fmt.Errorf("input path required")
			}

			importPwd, err := a.readPassword("Import password: ")
			if err != nil {
				return err
			}

			count, err := csvio.ImportEncryptedCSV(a.store, inputPath, importPwd)
			if err != nil {
				return err
			}

			fmt.Printf("Imported %d entries.\n", count)
			return nil
		},
	}

	cmd.Flags().StringVarP(&inputPath, "input", "i", "", "Input file path")
	return cmd
}

func (a *App) newTimeoutCmd() *cobra.Command {
	var seconds int

	cmd := &cobra.Command{
		Use:   "timeout",
		Short: "View or set session timeout (seconds)",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			if cmd.Flags().Changed("seconds") {
				if seconds < 60 {
					return fmt.Errorf("timeout must be at least 60 seconds")
				}
				a.session.SetTimeout(seconds)
				if err := a.store.SaveConfig(); err != nil {
					return err
				}
				fmt.Printf("Session timeout set to %d seconds.\n", seconds)
			} else {
				fmt.Printf("Current timeout: %d seconds\n", a.session.GetTimeout())
				if !a.store.IsLocked() {
					fmt.Printf("Remaining: %d seconds\n", a.session.GetRemainingSeconds())
				}
			}
			return nil
		},
	}

	cmd.Flags().IntVarP(&seconds, "seconds", "s", 300, "Set timeout in seconds")
	return cmd
}

func (a *App) newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show vault status",
		RunE: func(cmd *cobra.Command, args []string) error {
			a.touch()
			active := a.store.GetActiveProfile()
			if active == nil {
				fmt.Println("Status: No active profile")
				fmt.Println("Run 'init' to create a profile, or 'profile switch' to activate one.")
				return nil
			}

			fmt.Printf("Active profile: %s\n", active.Name)
			locked := a.store.IsLocked()
			fmt.Printf("Vault state: %s\n", map[bool]string{true: "LOCKED", false: "UNLOCKED"}[locked])

			if !locked {
				count, err := a.vault.GetEntriesCount()
				if err == nil {
					fmt.Printf("Entries: %d\n", count)
				}
				fmt.Printf("Timeout: %ds remaining of %ds\n",
					a.session.GetRemainingSeconds(), a.session.GetTimeout())
			}
			return nil
		},
	}
}

func printEntry(e *storage.Entry, showPwd bool) {
	fmt.Printf("ID:       %s\n", e.ID)
	fmt.Printf("Name:     %s\n", e.Name)
	fmt.Printf("URL:      %s\n", e.URL)
	fmt.Printf("Username: %s\n", e.Username)
	if showPwd {
		fmt.Printf("Password: %s\n", e.Password)
	} else {
		fmt.Printf("Password: ******** (use -s to show)\n")
	}
	fmt.Printf("Notes:    %s\n", e.Notes)
	fmt.Printf("Created:  %s\n", e.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Printf("Updated:  %s\n", e.UpdatedAt.Format("2006-01-02 15:04:05"))
}

func printEntrySummary(e storage.Entry) {
	fmt.Printf("ID: %s\n", e.ID)
	fmt.Printf("  Name:     %s\n", e.Name)
	fmt.Printf("  URL:      %s\n", e.URL)
	fmt.Printf("  Username: %s\n", e.Username)
	fmt.Printf("  Updated:  %s\n", e.UpdatedAt.Format("2006-01-02 15:04:05"))
	fmt.Println()
}
