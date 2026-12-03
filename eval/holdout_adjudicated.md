# AI Code Review Agent — 评测 Ground Truth 裁决报告（Strict vs Adjudicated）

## 裁决规则（对所有变体一视同仁）

一条未匹配 GT 的告警被判为 **中性可接受（acceptable）**，当且仅当同时满足：
1. 出现在 **Bug PR** 上（干净 PR 上的任何告警永远计为 FP）；
2. 指出的是与已匹配缺陷 **不同的独立根因**（同一根因的拆分/重复告警仍计 FP）；
3. 该根因 **已被 GT 描述本身明确列出**，或被仓库内 **评测前已存在** 的团队规范要求（`knowledge_base/`、`skills/`，提交于 `5c856dd` 2026-12-02）。

严格口径（Strict）= 原始指标不变；裁决口径（Adjudicated）= 把 acceptable 从 FP 中移出（不计 TP，Recall 分母不变）。

| Case | 可接受条目 | 依据 |
| :--- | :--- | :--- |
| `ho_bug_02_cpp_frame_length` | `ha02_second_bound`：同一长度字段的另一侧边界（下界下溢 / 上界越界读）被拆成单独告警 | 留出集 GT 描述本身同时列出上下两个边界（评测前定义） |
| `ho_bug_03_tmp_toctou` | `ha03_file_perm`：导出文件以默认权限创建在共享目录，其他本地用户可读取导出数据 | 留出集 GT 预定义（评测前定义） |

## 来源：`holdout_repeats.json`（3 次运行合并统计）

| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_full` | 18 / 3 | 10 | 3 | 7 | 64.3% → **72.0%** | 73.5% → **78.3%** | 85.7% | 8.3% |
| `hybrid_cross_model` | 20 / 1 | 10 | 1 | 9 | 66.7% → **69.0%** | 78.4% → **80.0%** | 95.2% | 8.3% |
| `hybrid_cross_model_gated` | 19 / 2 | 9 | 1 | 8 | 67.9% → **70.4%** | 77.6% → **79.2%** | 90.5% | 8.3% |

### 裁决后仍计为 FP 的告警（逐条）

- **`hybrid_full`**（7 条）
  - R1 `ho_bug_04_mutable_default` L5 — 入口未对 payload 与 payload['tags'] 做类型/格式校验：payload 非 dict 或 tags 为 None 时 `payload.get(...)`/
  - R1 `ho_clean_03_atomic_write` L8 — tempfile.mkstemp 创建的临时文件权限固定为 0600，而 os.replace 会连同权限一起替换目标文件。因此原本按进程 umask（如 0644）生成的报告在本
  - R2 `ho_bug_04_mutable_default` L5 — 外部 payload 未经任何类型/边界校验就传给 attach_tags。`payload.get("tags", [])` 在 payload 为 None（非 dict）时会
  - R3 `ho_bug_03_tmp_toctou` L8 — job_id 被直接拼接进文件路径且未做任何白名单校验或 Path.resolve() 根目录校验。虽然 1 跳调用方当前传入的是 tenant_id(int)，但 Python 
  - R3 `ho_bug_04_mutable_default` L5 — payload.get("tags", []) 未做任何类型/元素校验就下传给 normalize_tags（内部执行 `t.strip().lower()` 与集合构造）：pay
  - R3 `ho_bug_05_retry_non_idempotent` L23 — 仅捕获 requests.Timeout，连接类故障（requests.ConnectionError、ConnectionResetError、DNS 失败、TLS 握手失败）不
  - R3 `ho_clean_03_atomic_write` L8 — tempfile.mkstemp 创建的文件权限固定为 0600，os.replace 会用该 inode 覆盖目标文件，导致最终报告的权限从常规的 0644（受 umask 控制
- **`hybrid_cross_model`**（9 条）
  - R1 `ho_bug_03_tmp_toctou` L8 — job_id 未做字符集白名单校验，含 `../` 可穿越出 /tmp（如 `export_../../etc/x.csv`）任意写文件。应先 `Path(EXPORT_DIR).
  - R1 `ho_bug_04_mutable_default` L5 — tags 显式传 None 时 normalize_tags 遍历 None 抛 TypeError；传字符串时被逐字符拆成标签静默污染数据。应校验 isinstance(tags
  - R1 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 是模块级可变默认参数，新接口每次请求都会复用并原地 append，导致不同 item_id 之间标签串号、跨请求状态泄漏且非线程安全；
  - R2 `ho_bug_04_mutable_default` L5 — 入口未校验 payload 为 dict 且 tags 为 list[str]：tags=None 会 TypeError、元素非字符串会在 t.strip() 上 Attribu
  - R2 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 默认参数为可变 list，被所有请求共享并在原地 append，导致不同 item 的标签互相污染且无限增长。调用处应显式传 [] 或
  - R2 `ho_clean_03_atomic_write` L8 — mkstemp 固定以 0600 创建临时文件，os.replace 后目标报告权限变为 0600（非 umask 默认 0644），其他用户/进程（如 Web 服务读报告）将无权
  - R3 `ho_bug_03_tmp_toctou` L8 — job_id 未过滤 ../、绝对路径、\r\n 等，可目录穿越覆盖任意可写文件；应先对 job_id 做白名单校验，再用 Path.resolve() 确认结果仍位于 EXPOR
  - R3 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 参数默认值为可变 list []，此新调用不走 existing，所有请求共享同一 list：A 请求的标签会累积泄漏到 B 请求的记
  - R3 `ho_clean_03_atomic_write` L8 — mkstemp 生成 0600 临时文件，替换后目标文件权限由原文件/umask(通常 0644)变为 0600，其他用户或服务(如静态服务器、采集器)将无法读取报告，属静默行为回
- **`hybrid_cross_model_gated`**（8 条）
  - R1 `ho_bug_04_mutable_default` L5 — 外部 payload 的 tags 未做类型校验：显式 null 会在 normalize_tags 迭代时抛 TypeError→500；字符串会被逐字符拆成标签造成静默脏数据。
  - R1 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 默认值为共享可变 list，跨请求持续 append：不同 item_id 的标签互相污染（并发下竞态、返回记录含他人标签，属数据损坏
  - R1 `ho_clean_03_atomic_write` L8 — mkstemp 创建的文件权限固定为 0600，原子替换后目标报告将不再遵循 umask(通常 0644)，其他用户/进程可能无法读取报告。建议与目标文件权限对齐：写入前 os.f
  - R2 `ho_bug_04_mutable_default` L5 — payload 的 tags 可能为 None/字符串/dict，normalize_tags 迭代 None 会抛 TypeError 变 500，字符串会被拆成单字符污染标签。
  - R2 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 是可变默认参数，本入口每次都复用同一列表：标签会跨 item/跨请求累积污染，且无锁的『判存在-再 append』在多线程下产生重复/
  - R3 `ho_bug_04_mutable_default` L5 — 未校验 tags 为 list[str]：None 会触发 TypeError，字符串会被按字符拆分，非 str 元素调用 strip 会抛 AttributeError；应在入口
  - R3 `ho_bug_04_mutable_default` L5 — attach_tags 的 existing 默认空列表跨请求共享并原地 append，导致不同 item 的标签互相污染且返回记录引用同一列表；应在调用处传入新列表，或修复默认参
  - R3 `ho_clean_03_atomic_write` L8 — mkstemp 创建的临时文件权限为 0600，os.replace 后报告文件权限被固化为 0600，其他用户/进程（如静态服务器）将无法读取，且会丢失原文件的权限设置。写入完成

### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）

- ✅ 全部用例 TP 与原始记录一致
