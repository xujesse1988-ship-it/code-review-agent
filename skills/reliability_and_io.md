---
name: reliability_and_io
description: 网络 I/O 超时、异常处理、资源泄漏与流式协议边界审查规范
extensions: [".py", ".cpp", ".h", ".hpp"]
keywords: ["socket", "http", "client", "timeout", "recv", "connect", "except", "try", "finally", "close", "open", "subprocess", "stream", "retry"]
priority: 9
---

# 可靠性与 I/O 边界审查 Skill

重点检查会导致线上雪崩、线程耗尽或静默故障的缺陷：

## Checklist
1. **缺少超时控制（Missing Timeout）**：`socket.connect/recv`、HTTP 请求、子进程调用未设置明确超时，对端黑洞会导致工作线程永久挂起。
2. **吞掉异常（Silent Exception Swallowing）**：宽泛 `except Exception:` 直接 `return None` / `pass` 且无日志或错误区分，使调用方无法区分“正常空值”与“基础设施故障”。
3. **TCP 流式读写误区**：单次 `sock.recv(N)` 不能保证读到完整报文（可能半包或截断），也需区分 `recv() == b""`（对端关闭）与正常空内容。
4. **资源泄漏与 `finally` 覆盖异常**：文件句柄、Socket、数据库连接未用上下文管理器（`with`），或在 `finally` 中再次抛出未捕获异常覆盖原始根因。

## 典型反例（Badcase）
```python
# BAD: 无 timeout + 单次 recv 半包风险 + 宽泛 except 吞异常
sock.connect((host, port))
data = sock.recv(4096).decode()
```
