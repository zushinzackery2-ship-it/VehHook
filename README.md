<div align="center">

# VehHook

**Windows x64 VEH Hook DLL，提供 PageGuard 与 Debug Register 双后端**

*Vectored Exception Handling | PageGuard | Hardware Breakpoint | C API*

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-lightgrey?style=flat-square)
![Toolchain](https://img.shields.io/badge/Toolchain-MSVC%20VS2022-blue?style=flat-square)
![ABI](https://img.shields.io/badge/API-C%20ABI-green?style=flat-square)
![Backend](https://img.shields.io/badge/Backends-PageGuard%20%2B%20DR-orange?style=flat-square)

</div>

---

> [!CAUTION]
> **免责声明**  
> 本项目仅用于合法授权前提下的调试、研究、兼容性验证与运行时行为分析。  
> `PageGuard` 与硬件断点都会直接影响目标进程的执行流；错误使用可能导致目标进程异常、崩溃或与外部调试器冲突。  
> 请仅在你拥有控制权或明确授权的进程中使用。

> [!NOTE]
> **当前定位**  
> `VehHook` 是一个面向 Windows x64 的 VEH Hook DLL，导出稳定的 C API，当前支持两种触发模式：
> - `VEHHOOK_TRIGGER_MODE_PAGE_GUARD`
> - `VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER`

> [!IMPORTANT]
> **使用前必须知道的行为语义**  
> - `PageGuard` 是**页粒度**机制，不支持单线程定向绑定。  
> - `Debug Register` 是**线程相关**机制；未显式指定线程时，默认绑定**当前线程**。  
> - 每个线程可用的执行型硬件断点槽位通常最多 **4 个**；槽位耗尽时，启用或刷新 `DR` hook 会返回 `VEHHOOK_STATUS_CONFLICT`。  
> - `VehHook_ClearAllHooks()` 只清空 hook；`VehHook_Shutdown()` 还会移除 VEH 处理器并重置库状态。  
> - 对“作用于所有线程”的 `DR` hook，如果之后又创建了新线程，建议调用 `VehHook_RefreshDebugRegisterHooks()` 做一次同步。

---

## 特性

| 能力 | 说明 |
|:-----|:-----|
| **双后端** | 同时支持 `PageGuard` 与 `Debug Register` 两种 VEH hook 触发方式 |
| **单帧快照** | HW 执行断点命中时保存完整 x64 `CONTEXT`，并安全采样固定地址或寄存器相对内存 |
| **C ABI 导出** | `include/VehHook/VehHook.h` 提供纯 C ABI，便于 C/C++/其他语言绑定 |
| **清晰生命周期** | 提供 `Create / Enable / Disable / Remove / Clear / Shutdown` 完整管理链路 |
| **批量管理** | 支持查询当前 `PG / DR` hook 数量，并支持按模式或全量一键清理 |
| **参数归一化与校验** | 自动处理默认选项，并拒绝非法选项组合和重复冲突 hook |
| **线程安全内部状态** | `HookManager` 使用 `shared_mutex` 管理全局 hook 表；异常路径与后端状态已做收敛 |
| **工程拆分清晰** | `HookManager` 生命周期、配置校验、批量操作、异常分发已分文件拆分，便于维护 |

---

## 导出 API 列表

| 分类 | API | 说明 |
|:-----|:----|:-----|
| **初始化 / 版本** | `VehHook_Initialize()` | 初始化库并安装 VEH 处理器 |
|  | `VehHook_Shutdown()` | 清空状态并卸载 VEH 处理器 |
|  | `VehHook_GetVersion()` | 返回版本号（当前为 `0x00020000u`） |
|  | `VehHook_GetLastErrorMessage()` | 返回最近一次错误消息 |
| **配置** | `VehHook_GetDefaultOptions()` | 获取默认 `VEHHOOK_OPTIONS` |
| **单点生命周期** | `VehHook_CreateHook()` | 创建 hook 记录 |
|  | `VehHook_EnableHook()` | 启用指定 hook |
|  | `VehHook_DisableHook()` | 禁用指定 hook |
|  | `VehHook_RemoveHook()` | 移除指定 hook |
| **查询** | `VehHook_GetHookInfo()` | 查询单个 hook 的目标、detour、模式、线程范围、启用状态 |
|  | `VehHook_GetHookCounts()` | 查询当前总 hook 数、已启用数、`PG/DR` 各自数量 |
| **批量管理** | `VehHook_ClearAllHooks()` | 一键清理全部 hook，但保持库已初始化 |
|  | `VehHook_ClearHooksByMode()` | 一键清理指定模式的 hook（`PG` 或 `DR`） |
| **DR 同步** | `VehHook_RefreshDebugRegisterHooks()` | 主动刷新 `DR` hook 到线程上下文 |
| **单帧快照** | `VehHook_CreateSnapshotHook()` | 为一个明确线程安装一次性 HW 执行断点快照 |
|  | `VehHook_GetSnapshot()` | 轮询并读取命中后发布的不可变快照 |

---

## 公共数据结构

### `VEHHOOK_OPTIONS`

| 字段 | 说明 |
|:-----|:-----|
| `Size` | 结构体大小；推荐始终通过 `VehHook_GetDefaultOptions()` 初始化 |
| `TriggerMode` | `PageGuard` 或 `Debug Register` |
| `Flags` | 当前支持 `VEHHOOK_OPTION_FLAG_AUTO_ENABLE`、`VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS` |
| `TargetThreadId` | 目标线程 ID；`PageGuard` 必须为 `0` |
| `UserData` | 透传的用户自定义指针 |

### `VEHHOOK_HOOK_INFO`

调用 `VehHook_GetHookInfo()` 前，先设置：

```c
VEHHOOK_HOOK_INFO info = {};
info.Size = sizeof(info);
```

### `VEHHOOK_HOOK_COUNTS`

调用 `VehHook_GetHookCounts()` 前，先设置：

```c
VEHHOOK_HOOK_COUNTS counts = {};
counts.Size = sizeof(counts);
```

该结构会返回：

- `TotalHookCount`
- `EnabledHookCount`
- `PageGuardHookCount`
- `EnabledPageGuardHookCount`
- `DebugRegisterHookCount`
- `EnabledDebugRegisterHookCount`

### `VEHHOOK_SNAPSHOT_OPTIONS`

快照支持最多 8 个内存区、单区最多 4096 字节、总计最多 16384 字节。每个内存区可使用：

- `VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE`：采样固定地址。
- `VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE`：按命中现场寄存器加有符号偏移采样，例如 `RSP + 0` 或 `RCX + 0x30`。

不可读、Guard、NoAccess、地址溢出和复制异常都会记录到对应 `VEHHOOK_MEMORY_CAPTURE.Status`，不会让整次快照失败。

### 单帧快照示例

```cpp
VEHHOOK_OPTIONS hookOptions = {};
VehHook_GetDefaultOptions(&hookOptions);
hookOptions.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
hookOptions.TargetThreadId = targetThreadId;

VEHHOOK_SNAPSHOT_OPTIONS snapshotOptions = {};
snapshotOptions.Size = sizeof(snapshotOptions);
snapshotOptions.MemoryRangeCount = 1;
snapshotOptions.MemoryRanges[0].AddressMode = VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE;
snapshotOptions.MemoryRanges[0].Register = VEHHOOK_REGISTER_RCX;
snapshotOptions.MemoryRanges[0].Offset = 0;
snapshotOptions.MemoryRanges[0].Size = 256;

VEHHOOK_HANDLE handle = nullptr;
VehHook_CreateSnapshotHook(targetAddress, &hookOptions, &snapshotOptions, &handle);

VEHHOOK_SNAPSHOT snapshot = {};
snapshot.Size = sizeof(snapshot);
if (VehHook_GetSnapshot(handle, &snapshot) == VEHHOOK_STATUS_SUCCESS)
{
    /* snapshot.Context / snapshot.Memory */
}

VehHook_RemoveHook(handle);
```

快照命中后立即清除命中线程的对应 DR 槽，目标指令照常执行，不跳 detour。结果可重复读取，直到 `VehHook_RemoveHook()`、批量清理或 `VehHook_Shutdown()`。

---

## 快速开始

### 构建环境

- **平台**：Windows x64
- **编译器**：Visual Studio 2022
- **构建入口**：仓库根目录 `build.bat`
- **解决方案**：`VehHook.sln`

### 编译

```powershell
.\build.bat
```

默认构建：

- `Release`
- `x64`

主要输出位于：

- `bin\Release\x64\VehHook.dll`
- `bin\Release\x64\VehHook.lib`

---

## 最小使用示例

### 1. 创建并启用一个 `PageGuard` hook

```cpp
#include <VehHook/VehHook.h>

void* targetAddress = /* 目标函数入口 */;
void* detourAddress = /* detour 函数入口 */;

int main()
{
    VEHHOOK_STATUS status = VehHook_Initialize();
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        return 1;
    }

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;

    VEHHOOK_HANDLE hookHandle = nullptr;
    status = VehHook_CreateHook(targetAddress, detourAddress, &options, &hookHandle);
    if (status == VEHHOOK_STATUS_SUCCESS)
    {
        status = VehHook_EnableHook(hookHandle);
    }

    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        VehHook_Shutdown();
        return 2;
    }

    /* 调用目标函数，触发跳转 */

    VehHook_RemoveHook(hookHandle);
    VehHook_Shutdown();
    return 0;
}
```

### 2. 创建一个 `Debug Register` hook

```cpp
#include <Windows.h>
#include <VehHook/VehHook.h>

void* targetAddress = /* 目标函数入口 */;
void* detourAddress = /* detour 函数入口 */;

int main()
{
    VEHHOOK_STATUS status = VehHook_Initialize();
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        return 1;
    }

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
    options.TargetThreadId = GetCurrentThreadId();

    VEHHOOK_HANDLE hookHandle = nullptr;
    status = VehHook_CreateHook(targetAddress, detourAddress, &options, &hookHandle);
    if (status == VEHHOOK_STATUS_SUCCESS)
    {
        status = VehHook_EnableHook(hookHandle);
    }

    if (status == VEHHOOK_STATUS_SUCCESS)
    {
        status = VehHook_RefreshDebugRegisterHooks();
    }

    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        VehHook_Shutdown();
        return 2;
    }

    /* 在目标线程内执行目标函数 */

    VehHook_RemoveHook(hookHandle);
    VehHook_Shutdown();
    return 0;
}
```

### 3. 查询现有 hook 并执行批量清理

```cpp
#include <VehHook/VehHook.h>

void QueryAndClear()
{
    VEHHOOK_HOOK_COUNTS counts = {};
    counts.Size = sizeof(counts);

    if (VehHook_GetHookCounts(&counts) == VEHHOOK_STATUS_SUCCESS)
    {
        /* 读取 counts.TotalHookCount / counts.PageGuardHookCount / counts.DebugRegisterHookCount */
    }

    VehHook_ClearHooksByMode(VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER);
    VehHook_ClearAllHooks();
}
```

---

## 选项与行为语义

### `PageGuard`

- 作用在**页保护**层面，而不是线程级别
- 命中后会通过单步异常恢复保护位
- 当前实现中，`PageGuard` hook **不能指定单线程**
- 如果你在同一页上布置多个目标，需自行理解页粒度带来的影响

### `Debug Register`

- 基于 CPU 硬件断点寄存器
- 默认是**线程相关** hook
- 当：
  - `TargetThreadId == 0`
  - 且未设置 `VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS`
  
  则默认绑定**当前线程**
- 若设置 `VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS`，则会尝试对现有线程同步 `DR` 状态
- 新线程创建后，如需补同步，请调用 `VehHook_RefreshDebugRegisterHooks()`

### 常见失败语义

| 状态码 | 含义 |
|:------|:-----|
| `VEHHOOK_STATUS_INVALID_ARGUMENT` | 参数为空、结构体 `Size` 非法、或选项组合无效 |
| `VEHHOOK_STATUS_NOT_INITIALIZED` | 尚未调用 `VehHook_Initialize()` |
| `VEHHOOK_STATUS_NOT_FOUND` | 指定 hook 不存在，或已被清理 |
| `VEHHOOK_STATUS_CONFLICT` | hook 冲突，或 `DR` 槽位不足 / 已被占用 |
| `VEHHOOK_STATUS_PLATFORM_ERROR` | Win32 API 调用失败，如线程上下文、页保护、句柄等问题 |

---

## 架构概览

```text
导出层 (Exports.cpp)
    │
    ▼
HookManager
    ├─ HookManager.cpp                  # 异常分发 / 核心入口
    ├─ HookManagerLifecycle.cpp         # 初始化、创建、启停、移除、查询、刷新
    ├─ HookManagerConfiguration.cpp     # 选项归一化、冲突检测、HookRecord 构建
    └─ HookManagerBulkOperations.cpp    # 计数查询、批量清理
    │
    ├─ PageGuardBackend.cpp             # PageGuard 后端
    └─ DebugRegisterBackend*.cpp        # DR 后端、上下文刷新、线程状态管理
```

---

## 目录结构

```text
VehHook/
├── include/
│   └── VehHook/
│       └── VehHook.h
├── src/
│   └── VehHook/
│       ├── Exports.cpp
│       ├── VehHook.vcxproj
│       └── Internal/
│           ├── DebugRegisterBackend.cpp
│           ├── DebugRegisterBackendRefresh.cpp
│           ├── DebugRegisterBackendState.cpp
│           ├── HookManager.cpp
│           ├── HookManagerLifecycle.cpp
│           ├── HookManagerConfiguration.cpp
│           ├── HookManagerBulkOperations.cpp
│           └── PageGuardBackend.cpp
├── build.bat
└── VehHook.sln
```

---

## 常见问题

### 为什么 `PageGuard` 不能指定单线程？

因为当前实现是基于页面保护位与单步恢复机制，它天然是内存页级别行为，而不是线程局部状态。

### 为什么 `Debug Register` hook 会返回 `VEHHOOK_STATUS_CONFLICT`？

常见原因有：

- 当前线程可用硬件断点槽位不足
- 线程上的槽位已被其他 `DR` hook 占用
- 外部调试器或其他调试逻辑已经占用了对应寄存器
- 目标地址与现有 hook 线程作用域发生冲突

### `VehHook_ClearAllHooks()` 和 `VehHook_Shutdown()` 的区别是什么？

- `VehHook_ClearAllHooks()`：清空 hook，但保留库初始化状态
- `VehHook_Shutdown()`：清空 hook，并移除 VEH 处理器，整个库回到未初始化状态

### 什么时候需要手动调用 `VehHook_RefreshDebugRegisterHooks()`？

推荐在以下场景调用：

- 启用“作用于所有线程”的 `DR` hook 后，又创建了新线程
- 线程上下文可能被外部代码改写
- 你希望显式重新同步当前 `DR` 状态到线程上下文

---

<div align="center">

**Target:** Windows x64 | **Toolchain:** Visual Studio 2022 | **API:** C ABI

</div>
