# Bug reproduction

## What happens

An encrypted CSV backup containing multiple entries imports successfully into another profile, but the first exported entry is silently missing afterwards.

## How to trigger it

```bash
cd /workplace/screct-manage__002
go test ./internal/csvio -run TestEncryptedCSVImportRetainsEveryExportedEntry -count=1
```

The test exports two password entries from one profile and imports the backup into another profile.

## Error output

```text
ImportEncryptedCSV() imported 1 entries, want 2
```
