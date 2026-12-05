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

## 来源：`phase2_ablation.json`（3 次运行合并统计）

| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_cross_model` | 47 / 4 | 2 | 2 | 0 | 95.9% → **100.0%** | 94.0% → **95.9%** | 92.2% | 0.0% |
| `hybrid_phase2` | 49 / 2 | 3 | 3 | 0 | 94.2% → **100.0%** | 95.1% → **98.0%** | 96.1% | 0.0% |

### 裁决后仍计为 FP 的告警（逐条）


### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）

- ✅ 全部用例 TP 与原始记录一致
