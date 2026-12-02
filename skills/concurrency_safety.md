---
name: concurrency_safety
description: 并发安全、竞态条件、锁粒度、原子操作与异步任务泄漏审查规范
extensions: [".py", ".cpp", ".h", ".hpp", ".go", ".java"]
keywords: ["lock", "mutex", "thread", "async", "await", "semaphore", "balance", "deduct", "shared", "global", "cache", "dict", "queue", "atomic"]
priority: 10
---

# 并发与状态一致性审查 Skill

重点检查以下高危并发缺陷（忽略纯代码风格建议）：

## Checklist
1. **Check-Then-Act 竞态**：先读取共享状态（余额、库存、缓存字典、全局计数器）做条件判断，再写回更新，中间缺少互斥锁或原子 CAS 操作。
2. **锁粒度与死锁风险**：
   - 多把锁获取顺序不一致导致 AB-BA 死锁；
   - 持有锁期间执行网络 I/O、磁盘 I/O 或慢 RPC，阻塞整个线程池/事件循环。
3. **异步事件循环阻塞（Python asyncio）**：在 `async def` 协程中直接调用同步阻塞 I/O（如 `time.sleep`、同步 `requests`/`socket`、`subprocess.run`）导致事件循环卡死。
4. **可变共享状态泄漏**：外部传入的可变容器（`dict`/`list`）被直接持有并在多线程间原地修改。

## 典型反例（Badcase）
```python
# BAD: Check-Then-Act 无锁保护，高并发下可能超扣
current = self.balances.get(user_id, 0.0)
if current < amount:
    return False
self.balances[user_id] = current - amount
```
