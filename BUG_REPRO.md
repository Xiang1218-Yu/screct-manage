# Bug reproduction

## What happens

The `update` command reports success but does not clear an existing username or note when the corresponding flag is supplied with an explicit empty value.

## How to trigger it

```bash
cd /workplace/screct-manage__003
go test ./internal/cli -run TestUpdateCommandClearsExplicitEmptyFields -count=1
```

The test creates an entry, calls `update <id> --username= --notes=`, and reads the entry again.

## Error output

```text
explicit empty update left username="alice" notes="old note", want both cleared
```
