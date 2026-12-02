---
name: security_and_validation
description: 输入校验、命令/协议注入、路径穿越与金融数值精度审查规范
extensions: [".py", ".js", ".ts"]
keywords: ["path", "resolve", "subprocess", "shell", "sql", "eval", "exec", "float", "amount", "price", "money", "key", "token", "secret", "input", "request"]
priority: 10
---

# 安全与数据边界审查 Skill

重点检查可能导致资金损失、权限绕过或代码执行的缺陷：

## Checklist
1. **输入边界与负数漏洞**：金融/配额/数量参数未校验 `<= 0`、`NaN`、`Inf`，可能触发“负负得正”反向加钱或绕过限额。
2. **金融精度丢失**：金额、费率计算使用二进制 `float` 导致累积误差，应使用 `Decimal` 或最小货币单位整数。
3. **路径穿越（Path Traversal）**：拼接用户提供的文件名后未通过 `resolve()` 校验是否仍位于受信任根目录内。
4. **命令注入与协议走私**：
   - `subprocess` 开启 `shell=True` 拼接不可信输入；
   - 文本协议（如 Redis/Memcached/HTTP 头）直接拼接未过滤 `\r\n` 的外部输入，导致命令注入。
5. **敏感信息泄露**：将 API Key、Token、密码写入日志或错误堆栈。
