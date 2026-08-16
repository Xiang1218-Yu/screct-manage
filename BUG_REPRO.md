# BUG_REPRO

## Bug
切换 profile 时输入错误的主密码，切换命令返回错误，但内存中的活动 profile 标记和 profile 名称已提前更新；状态页显示新账号，仍解锁的 vault 却是旧账号的数据。

## 如何触发
在项目根目录执行：

```text
go test ./internal/storage -run TestFailedProfileSwitchKeepsCurrentProfileActive -count=20
```

测试先解锁 `personal`，再以错误密码切换到 `work`。

## 错误信息
测试稳定报出：`failed switch changed active profile to ... work ... want personal`。
