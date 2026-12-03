# AI Code Review Agent — 评测 Ground Truth 裁决报告（Strict vs Adjudicated）

## 裁决规则（对所有变体一视同仁）

一条未匹配 GT 的告警被判为 **中性可接受（acceptable）**，当且仅当同时满足：
1. 出现在 **Bug PR** 上（干净 PR 上的任何告警永远计为 FP）；
2. 指出的是与已匹配缺陷 **不同的独立根因**（同一根因的拆分/重复告警仍计 FP）；
3. 该根因 **已被 GT 描述本身明确列出**，或被仓库内 **评测前已存在** 的团队规范要求（`knowledge_base/`、`skills/`，提交于 `5c856dd` 2026-12-02）。

严格口径（Strict）= 原始指标不变；裁决口径（Adjudicated）= 把 acceptable 从 FP 中移出（不计 TP，Recall 分母不变）。

| Case | 可接受条目 | 依据 |
| :--- | :--- | :--- |
| `bug_01_deduct_race_and_neg` | `a01_float_money`：金额使用二进制 float 参与余额运算导致精度误差（与负数/NaN 入口校验为不同根因） | GT b01_amount_precision 描述本身已列出 float 精度；knowledge_base/backend_standards.md「金融金额与数值边界规范」 |
| `bug_02_socket_timeout_and_swallow` | `a02_recv_framing`：单次 recv(4096) 不保证读到完整报文，且未区分 recv()==b'' 对端关闭 | knowledge_base/backend_standards.md「网络 I/O 超时与流式读取规范」第 2 条；skills/reliability_and_io.md 第 3 条（BAD 示例即 sock.recv(4096).decode()） |
| `bug_05_shell_injection` | `a05_subprocess_timeout`：subprocess.run 未设置 timeout，子进程挂起会阻塞 CI 工作线程 | knowledge_base/historical_bugs.md 案例 002 审查要点（subprocess 必须检查超时）；skills/reliability_and_io.md 第 1 条 |
| `bug_08_cpp_imu_watchdog` | `a08_sensor_nan`：IMU 读数未校验 NaN/Inf/量程即映射为 PWM（与持锁阻塞 I/O 为不同根因） | GT b08_rt_loop 描述本身已列出“未校验 gyro_z NaN”；knowledge_base/historical_bugs.md 案例 005；skills/cpp_embedded_safety.md |

## 来源：`eval_results.json`（1 次运行合并统计）

| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_prompt` | 11 / 0 | 77 | 4 | 73 | 12.5% → **13.1%** | 22.2% → **23.2%** | 100.0% | 100.0% |
| `hybrid_no_critic` | 11 / 0 | 2 | 1 | 1 | 84.6% → **91.7%** | 91.7% → **95.7%** | 100.0% | 14.3% |
| `hybrid_full` | 9 / 2 | 3 | 2 | 1 | 75.0% → **90.0%** | 78.3% → **85.7%** | 81.8% | 14.3% |
| `hybrid_cross_model` | 11 / 0 | 1 | 1 | 0 | 91.7% → **100.0%** | 95.7% → **100.0%** | 100.0% | 0.0% |

### 裁决后仍计为 FP 的告警（逐条）

- **`baseline_prompt`**（73 条）
  - R1 `bug_01_deduct_race_and_neg` L7 — 未校验 amount 必须为正数（也未拒绝 NaN/Inf）。传入负数时 current < amount 为 False，随后 self.balances[user_id] = 
  - R1 `bug_02_socket_timeout_and_swallow` L7 — The key is interpolated directly into a newline-delimited protocol command. A key containi
  - R1 `bug_02_socket_timeout_and_swallow` L4 — socket.socket() is created outside the try block, so failures during socket creation propa
  - R1 `bug_02_socket_timeout_and_swallow` L6 — If host/port are derived from untrusted input, this function becomes an SSRF primitive tha
  - R1 `bug_03_protocol_smuggling` L3 — encode("utf-8") 假定服务端按 UTF-8 解析 key。若协议为二进制安全或使用 latin-1/原始字节，非 ASCII key 会被编成多字节，导致与服务端 k
  - R1 `bug_03_protocol_smuggling` L3 — f-string 对 bytes 类型的 key 会生成 "GET b'foo'\n"（Python 的 bytes repr）而不是原始字节，静默产生错误命令；对 int 等类型
  - R1 `bug_03_protocol_smuggling` L3 — 缺少对空 key / 纯空白 key 的校验，会生成 "GET \n" 或 "GET  \n" 这类畸形请求，服务端可能报错或产生歧义响应。建议在拼装前拒绝空或含空白的 key。
  - R1 `bug_03_protocol_smuggling` L3 — 行终止符使用 "\n"。若这是 Redis/类 RESP 的文本协议，命令必须以 "\r\n" 结尾，仅 "\n" 可能导致服务端解析失败或阻塞等待。请与协议规范核对并统一常量（如
  - R1 `bug_03_protocol_smuggling` L2 — 注释「直接拼接用户 key 到文本协议」把一个不安全做法固化在代码中，容易诱导后续维护者沿用。应改为说明转义/校验规则，或把协议拼装集中到统一的编码函数中复用。
  - R1 `bug_04_path_traversal` L6 — Absolute paths bypass the base directory entirely: `pathlib` semantics make `BASE_DIR / '/
  - R1 `bug_04_path_traversal` L6 — Symlink escape: even with a resolve-based prefix check, a symlink inside /srv/uploads poin
  - R1 `bug_04_path_traversal` L6 — No validation of the `filename` argument: empty string, whitespace, NUL bytes, or embedded
  - R1 `bug_04_path_traversal` L7 — `read_text()` is called with no exception handling, so FileNotFoundError, PermissionError,
  - R1 `bug_04_path_traversal` L7 — Fixed `encoding="utf-8"` with no error handling: binary or non-UTF-8 uploads raise Unicode
  - R1 `bug_04_path_traversal` L7 — The entire file is loaded into memory with no size limit; a large or attacker-supplied fil
  - R1 `bug_04_path_traversal` L6 — The docstring/contract is absent and the function name `read_upload` implies untrusted inp
  - R1 `bug_05_shell_injection` L4 — 未对 branch_name 做校验或使用 "--" 分隔符，形如 "--orphan=x"、"-b" 的分支名会被 git 当作选项解析，而不是分支引用；应使用 ["git", 
  - R1 `bug_05_shell_injection` L5 — check=False 且未捕获/记录 stderr，失败时仅返回非 0 退出码，调用方无法得知失败原因（如分支不存在、工作区脏、合并冲突），给 CI 排障带来困难。建议 capt
  - R1 `bug_05_shell_injection` L4 — 使用 f-string 构造 shell 命令而非参数列表，属于不推荐的写法；即使当前输入可信，也应以参数列表方式调用，避免后续被复用为注入点。
  - R1 `bug_06_async_event_loop_block` L5 — 用固定 5 秒睡眠来“等待下游落盘”是不可靠的假设：无法保证 5 秒后数据真的已落盘（竞态），也无法保证下游 5 秒内一定完成。应改为轮询/事件通知（如等待 ack、检查状态带超时
  - R1 `bug_06_async_event_loop_block` L5 — Webhook 处理器中同步等待 5 秒会显著提升响应延迟，多数 webhook 提供方（Stripe/GitHub 等）超时在 3~10 秒内，容易触发超时重投，造成重复事件与雪
  - R1 `bug_06_async_event_loop_block` L6 — 返回值中硬编码 "status": "done"，但代码并未校验下游同步的真实结果，也没有 try/except 处理失败或超时；下游失败时仍上报 done，会误导调用方并掩盖错误
  - R1 `bug_06_async_event_loop_block` L3 — 缺少基于 event_id 的幂等/去重处理。由于上述超时可能导致重复投递，同一 event_id 会被重复执行（重复落盘/重复副作用）。建议使用 event_id 做幂等键（去重
  - R1 `bug_07_aenter_resource_leak` L20 — `_connect` 无条件抛出 RuntimeError，导致 `__aenter__` 在第一个 endpoint 上必然失败，PoolHub 实际完全不可用。若这是占位实现，
  - R1 `bug_07_aenter_resource_leak` L17 — `__aexit__` 直接 `await self._stack.aclose()`：当 with 体内已有异常且 close 时又抛异常，会与原异常形成异常链，可能掩盖原始错误
  - R1 `bug_07_aenter_resource_leak` L6 — `self.endpoints = endpoints` 直接保存外部传入的可变列表引用，调用方后续修改该列表会影响 PoolHub 行为；同时未对空列表做任何校验或告警，空 en
  - R1 `bug_07_aenter_resource_leak` L12 — `push_async_callback(conn.close)` 假设 `conn` 一定非 None 且 `close` 是可 await 的协程方法；若底层驱动返回同步 `c
  - R1 `bug_07_aenter_resource_leak` L19 — `_connect` 缺少返回类型注解（`async def _connect(self, ep: str) -> Connection:`），`__aenter__`/`__ae
  - R1 `bug_08_cpp_imu_watchdog` L5 — std::mutex 和 std::lock_guard 被使用，但文件没有包含 <mutex>，会导致编译失败。
  - R1 `bug_08_cpp_imu_watchdog` L10 — 互斥锁在文件打开和写入期间一直被持有，把阻塞 I/O 放进了临界区，会放大锁竞争并拖慢 step()；应只在锁内更新 target_pwm_，释放锁后再做日志。
  - R1 `bug_08_cpp_imu_watchdog` L12 — 日志写死为 /var/log/imu.txt，非特权运行时会静默打开失败；同时 500Hz 持续追加且无轮转/大小限制，可能快速耗尽磁盘。应使用可配置路径、检查打开结果并做日志轮转
  - R1 `bug_08_cpp_imu_watchdog` L13 — std::endl 会在每次 500Hz 调用时强制刷新流，进一步增加 I/O 开销；应避免在实时循环中使用 std::endl。
  - R1 `bug_08_cpp_imu_watchdog` L6 — target_pwm_ 被写入但没有读取接口或消费者可见性；如果其他线程需要读取控制输出，应提供加锁的 getter，否则该成员目前只服务于日志，可能属于无效状态。
  - R1 `clean_01_locked_caller_trap` L10 — `_deduct_unlocked` 未在方法内部校验 `amount > 0`，仅依赖调用方契约。若任一调用路径遗漏校验，传入负数会导致 `current - amount` 反
  - R1 `clean_01_locked_caller_trap` L8 — Docstring 声称调用方持有 `self._lock`，但 `Ledger.__init__` 仅初始化 `_balances`，未看到 `_lock` 的创建或所属说明。若
  - R1 `clean_02_pure_utils` L2 — str.isalnum() 接受 Unicode 字母/数字（如 '１２３'、'café'、'序号'），因此非 ASCII 前缀会通过校验，可能生成下游系统（如条码/DB 列/正则
  - R1 `clean_02_pure_utils` L2 — `not prefix.strip()` 是冗余判断：空字符串和纯空白字符串都会让 `prefix.isalnum()` 返回 False，后一个条件已经覆盖了该情况。可简化为 `
  - R1 `clean_02_pure_utils` L3 — 参数类型错误（非 str / 非 int）抛出 ValueError 而非 TypeError，与 Python 惯例不一致，调用方按 TypeError 捕获时会漏掉；建议类型错
  - R1 `clean_02_pure_utils` L5 — seq 只校验了下界（seq < 0），没有上界，而 `:08d` 只是最小宽度填充、不会截断：seq >= 10**8 时返回的 ID 会超过 8 位数字，破坏「固定长度订单号」
  - R1 `clean_02_pure_utils` L6 — `prefix.upper()` 会引入两个隐患：(1) 大小写归一会导致不同输入产生相同 ID（'ab' 与 'AB' 都得到 'AB-...'），若 seq 空间按调用方分别分
- **`hybrid_no_critic`**（1 条）
  - R1 `clean_07_pre_existing_bare_except_trap` L84 — 逐项校验 `math.isfinite(fval)` 并不能防止累加过程溢出。例如 `compute_bounded_mean([1e308, 1e308])` 中 `total`
- **`hybrid_full`**（1 条）
  - R1 `clean_07_pre_existing_bare_except_trap` L84 — 朴素累加可能发生中间溢出，导致有限样本返回非有限均值。例如 `compute_bounded_mean([1e308, 1e308])` 中 `total` 变为 `inf`，最终

### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）

- ✅ 全部用例 TP 与原始记录一致

## 来源：`eval_repeats.json`（3 次运行合并统计）

| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_full` | 30 / 3 | 7 | 5 | 2 | 81.1% → **93.8%** | 85.7% → **92.3%** | 90.9% | 0.0% |
| `hybrid_cross_model` | 33 / 0 | 7 | 5 | 2 | 82.5% → **94.3%** | 90.4% → **97.1%** | 100.0% | 9.5% |

### 裁决后仍计为 FP 的告警（逐条）

- **`hybrid_full`**（2 条）
  - R1 `bug_07_aenter_resource_leak` L19 — `_connect` 直接无条件 `raise RuntimeError(f"connect {ep} failed")`，既不发起任何连接，也让 `PoolHub` 永远无法成功
  - R1 `bug_08_cpp_imu_watchdog` L10 — std::lock_guard 保护的临界区内包含了文件 open/write/flush 这类阻塞 I/O（第 12-13 行）。锁的持有时间被 I/O 延迟（甚至磁盘故障/日志
- **`hybrid_cross_model`**（2 条）
  - R1 `clean_02_pure_utils` L2 — str.isalnum() 接受非 ASCII 字母数字（如中文、全角数字、西里尔字母「А」等），会生成与拉丁字母视觉同形的订单号，造成唯一性/对账冲突风险；应改为 prefix.
  - R3 `clean_07_pre_existing_bare_except_trap` L84 — 逐项校验了 isfinite，但累加本身可溢出为 inf（如 [1e308, 1e308]），最终返回非有限均值，违背「bounded mean」契约。建议返回前校验 math.i

### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）

- ✅ 全部用例 TP 与原始记录一致

## 来源：`phase2_ablation.json`（1 次运行合并统计）

| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_cross_model` | 16 / 1 | 0 | 0 | 0 | 100.0% → **100.0%** | 97.0% → **97.0%** | 94.1% | 0.0% |
| `hybrid_phase2` | 17 / 0 | 2 | 1 | 1 | 89.5% → **94.4%** | 94.4% → **97.1%** | 100.0% | 0.0% |

### 裁决后仍计为 FP 的告警（逐条）

- **`hybrid_phase2`**（1 条）
  - R1 `bug_09_large_file_tail_sql_injection` L585 — export_tenant_audit_logs 对空 tenant_id 从返回 [] 改为抛 ValueError，调用方 handle_export_request 未同步捕

### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）

- ✅ 全部用例 TP 与原始记录一致
