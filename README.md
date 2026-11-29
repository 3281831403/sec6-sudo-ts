sec6-sudo-ts
============

审计 sudo 免密时间戳，发现 1）票据应为 user、type、tty、ppid、created、last_used 六字段、type 只取 tty 或 ppid，但查找没按 user 与 type 精确匹配、user 也不区分大小写；2）策略 mode、timeout、now、refresh 里 mode 缺省为 tty，此时须要求请求带终端且字符串相等，mode 为 ppid 时须带进程号并与票据一致，找不到返回空值；3）有效性：当前时刻早于最后使用算时钟异常，当前减最后使用大于等于 timeout 即过期（恰好等于已过期、严格小于才有效），timeout 须为正整数否则 ValueError；4）刷新应生成新列表：最后使用晚于当前与已过期者丢弃，只有票据匹配、判定有效且 refresh 为真才把最后使用改成当前、created 保持原值，传入的列表与字典不得被改。口径：结果只有 ok 与 reason，reason 取 no-ticket、clock、expired 或空串，没有票据不得判成功，同一输入与同一显式时钟重复调用结论相同。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |