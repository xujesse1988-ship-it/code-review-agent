---
name: security_and_validation
description: 输入校验、污点可达性、注入漏洞、反序列化、鉴权绕过、CI 供应链与数值/内存边界安全规范
extensions: [".py", ".js", ".ts", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".yml", ".yaml"]
keywords: ["path", "resolve", "subprocess", "shell", "sql", "eval", "exec", "yaml", "pickle", "jwt", "auth", "permission", "ssrf", "url", "float", "amount", "price", "money", "key", "token", "secret", "input", "request", "workflow", "memcpy", "length"]
priority: 10
---

# 安全与数据边界专审 Skill

按「污点源（Source）→ 传播路径 → 危险汇聚点（Sink）」检查可真实触发的安全与资金/权限边界缺陷：

## Checklist
1. **输入边界与负数/无符号下溢**：
   - 金融/配额/数量参数未校验 `<= 0`、`NaN`、`Inf`，触发“负负得正”反向加钱或绕过限额；
   - C/C++ 无符号长度计算（如 `size_t payload = total_len - HEADER_LEN`）未先校验 `total_len >= HEADER_LEN`，导致整数下溢后引发 `memcpy`/缓冲区巨量越界。
2. **金融精度丢失**：金额、费率计算使用二进制 `float` 导致累积误差，应使用 `Decimal` 或最小货币单位整数。
3. **路径穿越与临时文件竞态（Path Traversal / TOCTOU）**：
   - 拼接外部可控路径后未通过 `resolve()` + `is_relative_to()` 校验根目录边界；
   - 使用非原子 `mktemp` 或在共享临时目录未防范符号链接竞态。
4. **命令注入、SQL 注入与协议走私**：
   - `subprocess` 开启 `shell=True` 或 `os.system` 拼接未转义的外部输入；
   - SQL 语句直接拼接未经白名单校验的表名/列名（如 `ORDER BY`）或条件值；
   - 文本协议（Redis/Memcached/HTTP 头）直接拼接未过滤 `\r\n` 的外部输入。
5. **不安全反序列化与 SSRF**：
   - 对不可信数据调用 `pickle.loads`、`yaml.load`（未指定 `SafeLoader`）或动态 `eval`/`exec`；
   - 服务端 HTTP 客户端直接请求用户可控 URL 且未限制内网/元数据地址段（SSRF）。
6. **鉴权边界、敏感凭据与 CI 供应链安全**：
   - JWT/Token 校验跳过签名验证（如允许 `alg=none`、`verify_signature=False`）或漏检租户/角色归属（IDOR）；
   - GitHub Actions Workflow 在 `run:` 脚本中直接插值不可信上下文（如 `${{ github.event.pull_request.title }}` / `head.ref`）导致命令注入，或过度授予 `write-all` 权限；
   - 将密钥、Token、密码硬编码在源码或直接打印至日志。
