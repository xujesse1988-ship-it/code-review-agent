# 团队已确认高频误报负样本索引库（Negative Examples for Critic）

> 本文件由工程团队人工确认及 Phase 4 `/dismiss` 反馈飞轮自动沉淀生成。
> **Critic 使用纪律**：仅当候选告警命中以下误报模式、**且当前代码或跨文件上下文确实满足对应的「安全前置条件 (`guard_signals`)」** 时，才将其判定为误报 (`verdict='drop'`)；若安全前置条件缺失（真实裸奔漏洞），严禁误压！

## 误报模式 FP-001：上游网关或装饰器已完成 JWT 验签后的内部 Claims 解析
<!-- cra-fp-meta: {"pattern_id": "fp_001_gateway_verified_jwt", "category": "security", "root_cause": "auth_sig_bypass", "guard_signals": ["x-verified-jwt", "gateway_verified", "internal_claims", "@require_verified_gateway"], "unsafe_counter_signals": ["authorization", "bearer ", "untrusted_token"]} -->
- **典型误报表现**：内部微服务在已由 API Gateway 统一验签并剥离外部 Header 后，调用 `jwt.decode(verified_payload, options={"verify_signature": False})` 仅做二次 Claims 字段读取，被单文件视角误报为签名绕过。
- **成立（应拦截误报）的严格前置条件**：代码或上游调用链中明确存在受信任网关校验标记（如 `gateway_verified`、`@require_verified_gateway`、仅接收内网 mTLS 上下文对象），且并非直接解析外部 `Authorization: Bearer` 原始请求头。

## 误报模式 FP-002：固定枚举白名单映射后的动态 SQL 排序子句
<!-- cra-fp-meta: {"pattern_id": "fp_002_allowlisted_sql_order", "category": "security", "root_cause": "sql_injection", "guard_signals": ["in allowed_sort_columns", "in self._allowed_sort_columns", "allowed_sort_columns[", "allowed_sort_columns.get(", "sort_whitelist", "order_map.get(", "in allowed_columns", "allowed_columns["], "unsafe_counter_signals": []} -->
- **典型误报表现**：SQL 查询由于参数化占位符 `?` 不支持绑定列名/排序方向，通过 `col = ALLOWED_SORT_COLUMNS[user_sort]` 强白名单映射后再使用 `f"SELECT ... ORDER BY {col}"`，被机械当作字符串拼接 SQL 注入。
- **成立（应拦截误报）的严格前置条件**：插值变量在进入 f-string 前已通过不可变字典/集合白名单强校验（非白名单键直接抛异常或回退默认常量列）。

## 误报模式 FP-003：纯常量硬编码命令参数的子进程调用
<!-- cra-fp-meta: {"pattern_id": "fp_003_constant_subprocess_cmd", "category": "security", "root_cause": "cmd_injection", "guard_signals": ["shlex.quote(", "constant_cmd"], "unsafe_counter_signals": ["request.", "user_", "branch_name", "callback"]} -->
- **典型误报表现**：运维探针执行完全硬编码的静态常量命令（无任何函数入参、环境变量或外部文件输入参与拼接），或入参经过严格字符集 `re.fullmatch(r"[A-Za-z0-9._-]+", arg)` 校验且 `shell=False`，被误报命令注入。
- **成立（应拦截误报）的严格前置条件**：不存在任何外部可控污点进入命令字符串，或 `shell=False` 列表传参且无 Shell 解释器包裹。

## 误报模式 FP-004：临时文件原子替换（mkstemp + os.replace）默认 0600 权限收缩
<!-- cra-fp-meta: {"pattern_id": "fp_004_mkstemp_atomic_replace_perm", "category": "reliability", "root_cause": "atomic_write_umask", "guard_signals": ["tempfile.mkstemp", "os.replace("], "unsafe_counter_signals": ["0o777", "chmod(0o666)"]} -->
- **典型误报表现**：使用 `tempfile.mkstemp(dir=...)` 写入内部状态/缓存文件后调用 `os.replace(tmp_path, dst_path)` 原子落盘，被吹毛求疵报告“文件权限从 umask 默认 0644 变为 0600 可能导致其他系统用户无权读取”。
- **成立（应拦截误报）的严格前置条件**：目标文件并非明确对外共享的跨用户公共静态资源（如 Nginx 跨 UID 读取目录），单服务进程自读自写场景下 `0600` 反而更安全，属典型低价值噪声。

## 误报模式 FP-005：已由外层批处理互斥锁包裹的内部私有辅助方法
<!-- cra-fp-meta: {"pattern_id": "fp_005_caller_locked_or_init_mutation", "category": "concurrency", "root_cause": "race_condition", "guard_signals": ["with self._lock", "with self._batch_lock", "@synchronized"], "unsafe_counter_signals": []} -->
- **典型误报表现**：内部私有辅助方法 `_apply_delta_unlocked()` 本身未加锁，但其唯一跨文件/类内调用入口已在 `with self._lock:` 或 `with self._batch_lock:` 临界区内调用，被重复误报并发竞态。
- **成立（应拦截误报）的严格前置条件**：AST 调用链证实所有可达入口均已持同一把互斥锁。
