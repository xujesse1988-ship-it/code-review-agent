# 后端与系统工程代码规范知识库

## 金融金额与数值边界规范
所有涉及资金、余额、费率、积分扣减的业务代码严禁使用二进制 `float` 表示金额，必须统一使用 `Decimal` 或最小货币单位整数（如“分”）。
所有扣款/转账/配额入口必须显式校验 `amount > 0` 且为有限数值（拒绝负数、0、`NaN`、`Inf`），防止传入负数触发“负负得正”反向加钱漏洞。

## 并发状态修改与锁边界规范
对共享字典、缓存、余额、库存执行“先读后写（Check-Then-Act）”操作时，必须使用互斥锁（`threading.Lock` / `asyncio.Lock`）、分布式锁或数据库原子条件更新（`UPDATE ... WHERE balance >= amount`）。
严禁在持有互斥锁期间发起网络 RPC、数据库慢查询或磁盘刷盘操作，避免锁竞争拖垮整个服务线程池。

## 网络 I/O 超时与流式读取规范
所有外部网络调用（`socket`、`requests`、`httpx`、数据库与缓存客户端）必须显式区分并设置连接超时与读写超时（如 `socket.create_connection(..., timeout=3.0)`），禁止无限阻塞等待。
基于原始 TCP `socket.recv(N)` 的协议解析必须循环读取至完整分隔符或长度头，同时显式处理 `recv() == b""`（对端关闭连接）与 UTF-8 解码异常，禁止假设单次 `recv` 能读完完整报文。

## 异常处理与可观测性规范
禁止使用宽泛的 `except Exception: return None` 或 `except: pass` 静默吞掉异常。基础设施错误（网络超时、连接中断、权限异常）必须记录结构化日志（`logging.exception`）并与业务上的“未命中/空结果”明确区分。
资源释放（文件、Socket、锁）必须优先使用 `with` 上下文管理器，避免 `finally` 中 `close()` 抛异常覆盖原始故障堆栈。

## 外部输入安全与协议防注入规范
任何拼接进文本协议（如 Redis/Memcached `GET {key}\n`、HTTP Header）或 Shell 命令的外部字符串，必须经过严格字符集白名单校验，禁止包含 `\r`、`\n` 或 Shell 元字符。
文件路径访问必须先 `Path.resolve()` 再校验目标路径是否仍位于受信任根目录内，防止目录穿越（Path Traversal）。
