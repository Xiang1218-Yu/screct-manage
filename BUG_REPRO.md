# Bug reproduction

## What happens

Importing an encrypted CSV that contains an unexpected CSV header succeeds and imports data rows. The vault is therefore changed even though the backup format is invalid.

## How to trigger it

```bash
cd /workplace/screct-manage__004
go test ./internal/csvio -run TestImportEncryptedCSVRejectsUnexpectedHeaderWithoutPartialImport -count=1
```

The test imports a backup containing an unexpected first header column followed by an otherwise valid data row.

## Error output

```text
ImportEncryptedCSV() error = nil, want invalid header error (imported 1)
```
