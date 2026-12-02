---
name: cpp_embedded_safety
description: C++/嵌入式与机器人控制系统审查规范（内存安全、实时环路、状态机与硬件容错）
extensions: [".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"]
keywords: ["malloc", "free", "new", "delete", "ptr", "mutex", "isr", "dma", "gpio", "pwm", "uart", "can", "imu", "motor", "control", "watchdog", "buffer", "memcpy"]
priority: 10
---

# C++ / 嵌入式与机器人控制审查 Skill

面向智能硬件与机器人软件，重点检查高危底层缺陷：

## Checklist
1. **内存与生命周期安全**：
   - 裸指针 `new`/`delete` 未用 RAII（`std::unique_ptr`/`std::shared_ptr`），异常或提前 `return` 路径发生内存泄漏；
   - `memcpy`/`strcpy`/数组下标访问缺少边界长度检查，存在缓冲区溢出风险；
   - 悬空引用或异步回调捕获已销毁局部变量的引用。
2. **实时控制环路禁忌**：
   - 高频控制循环（如 500Hz/1kHz 姿态/电机控制）中执行动态内存分配（`new`/`std::vector` 扩容）、日志刷盘或阻塞式锁等待，导致控制周期抖动或触发 Watchdog 复位。
3. **硬件通信与状态机安全**：
   - 传感器（IMU/CAN/UART）读数未校验超时、CRC 或 NaN/异常跳变，直接喂入 PID 控制器导致执行器失控；
   - 状态机缺少超时回退（Failsafe）或默认分支处理。
4. **中断/多线程共享数据**：ISR 与主循环共享标志位未保证原子性（`std::atomic`）或缺少临界区保护。
