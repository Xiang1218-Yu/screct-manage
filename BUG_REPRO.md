# BUG_REPRO

## Bug
重复导入同一份加密 CSV 备份时，导入器会为备份中的每一条凭据新建记录，即使目标资料库中已经有内容完全相同的条目。

## 如何触发
在项目根目录执行：

```text
go test ./internal/csvio -run TestImportEncryptedCSVSkipsEntriesAlreadyRestored -count=20
```

测试先导入含两条凭据的备份，再导入同一文件。第二次导入本应不增加记录。

## 错误信息
测试稳定报出：`second import duplicated entries: imported 2, want 0`。
