# DSH-DB

**DeepSeek Harness 文件保护与恢复原型**

> English version: [README.md](README.md)

**作者：** Lei Meng  
**联系方式：** evangel2022@163.com

---

![DSH-DB —— AI 文件事务保护与恢复](assets/readme/hero.svg)

*DSH-DB —— AI 文件事务保护与恢复*

## 这是什么

DSH-DB 是 DeepSeek Harness 的一个 **Filesystem Provider 插件**，为 Agent 驱动的文件修改提供写前快照（pre-image）与可恢复性。

它拦截经过 Harness 文件工具的文件修改，在修改发生前保存原始内容到一个内容寻址存储（BLAKE3 CAS），并记录一条可审计的事务。修改之后可以按快照恢复到之前的版本。

**核心原则：先保护原始数据，再执行修改。先证明能够恢复，再宣称具备保护能力。**

---

## 安全边界与保护范围

> ### ⚠ 请先读这一节
>
> DSH-DB Protect **仅保护**经过已集成文件工具及其 Provider 路径执行的文件修改。
>
> 通过 Shell、PTY、PowerShell、Bash 或其他外部进程直接发起的文件修改，**不受 DSH-DB Protect 保护**。
>
> **即使 Vault 状态显示正常，也不能据此判断文件未被外部修改。**

### 保护什么

| 操作 | 是否受保护 |
|---|---|
| `write` 工具写入文件 | **是** |
| `edit` 工具修改文件 | **是** |
| `apply_patch` 多段补丁 | **是**（每个文件，见下文限制） |
| `str_replace_editor` | **是** |
| `delete` 删除文件 | **是** |
| `move` 移动文件 | **是**（源与目标两侧；目标已存在时拒绝，见下文） |
| `present` / `office` 文档工具 | **见下方说明**（不经过 `ctx.fs` 写路径） |

<details>
<summary>关于 <code>present</code> 与 <code>office</code>（点击展开）</summary>

`status.protection.protected_tools` 中包含 `present` 与 `office`，但这两项**不代表它们的文件写入受 DSH-DB Protect 保护**。准确情况是：

| 工具 | 实际情况 |
|---|---|
| `present` | 用于**声明已有文件为交付物**，会执行文件存在性与路径相关的检查（`stat` / `lstat` / `resolve`），**不通过 `ctx.fs` 修改文件**。它不是文件修改工具，因此也不存在"受 Protect 保护的写入"。 |
| `office` | 当前经由 `ctx.fs` 的调用是**只读**的（`readBytes` / `readByteRange` / `stat` / `resolve`）。其图片保存路径走的是 `attachments.saveImages`，**不经过 DSH-DB 的 `ctx.fs` Protect**。这不代表 `office` 的所有行为都只读，也不代表所有 attachment 写入都受保护。 |

**`protected_tools` 是接口声明，不是运行时对全部工具文件写入行为的自动检测。** DSH-DB 的实际保护范围，应以经过验证的 `ctx.fs` 文件操作路径（`writeText` / `editText` / `patchText` / `deleteFile` / `moveFile`）为准。

</details>


上表中的 `write` / `edit` / `apply_patch` / `str_replace_editor` / `delete` / `move` 都经由 Harness 的 `ctx.fs` 写接口，因此会触发 DSH-DB 的写前保护。`present` 与 `office` 的情况见上方折叠说明。

### 不保护什么

| 操作 | 是否受保护 | 说明 |
|---|---|---|
| **PowerShell**（`tool-pwsh`） | **否** | 经 `ctx.shell` 执行，不经过 `ctx.fs` |
| **Bash**（`tool-bash`） | **否** | 同上 |
| **PTY / terminal**（`terminal-bash`） | **否** | 同上 |
| **Shell 执行器** | **否** | 外部进程完全绕开 Provider |
| 任何其他子进程 | **否** | 同上 |
| 用户在自己终端/编辑器中修改 | **否** | 完全在 Harness 之外 |
| 外部程序直接写文件 | **否** | 同上 |

**已实测验证：** 用 PowerShell 改写一个受 DSH-DB 保护的文件后，文件内容确实改变，而 Vault 的 `status` 仍报告 `ok: true`、`unfinished_transactions: 0`，且没有产生任何新快照。

**因此：**

- `dsh-db status` 显示正常，**不代表**文件没有被外部修改。
- 快照只能恢复"DSH-DB 见过的那些修改"之前的状态。
- 绕过工具路径的修改，DSH-DB 既无法阻止，也无法检测，更没有 pre-image。

### DSH-DB 不是什么

| 常见误解 | 实际情况 |
|---|---|
| 操作系统级文件系统保护 | **不是**。它是一个 Provider 插件 |
| 内核级文件访问拦截 | **不是**。没有文件系统过滤驱动 |
| 防篡改（tamper-proof） | **不是**。同用户进程可直接改写 Vault 与文件 |
| 完整文件系统监控 | **不是**。只覆盖 `ctx.fs` 路径 |
| 可以抵抗恶意进程 | **不能**。同一用户权限的进程可绕过一切 |

---

## `status` 与保护范围

`dsh-db status` 现在会输出机器可读的保护范围。**这是判断"什么受保护"的唯一权威来源**，比任何文档都可靠。

```json
{
  "ok": true,
  "snapshots": 0,
  "blobs": 0,
  "unfinished_transactions": 0,
  "protection": {
    "scope": "ctx.fs_only",
    "shell": "NOT_IMPLEMENTED",
    "pty": "NOT_IMPLEMENTED",
    "toctou": "NOT_IMPLEMENTED",
    "multi_file_atomic": "NOT_IMPLEMENTED",
    "hardlink": "IMPLEMENTED",
    "symlink": "UNVERIFIED",
    "cross_volume": "UNVERIFIED",
    "power_loss_durability": "UNVERIFIED",
    "protected_tools": ["write", "edit", "patch", "delete", "move", "str_replace_editor", "present", "office"],
    "unprotected_paths": ["shell", "pty", "powershell", "bash", "subprocess"]
  },
  "status_semantics": {
    "ok_means": "command_succeeded",
    "healthy_does_not_imply_intact": true,
    "warning": "A healthy Vault status does not prove that protected files have not been modified externally. Shell, PTY and other out-of-process writes are not recorded."
  }
}
```

> **关于 `protected_tools`：** 该字段是**接口声明**，不是运行时对全部工具文件写入行为的自动检测。其中 `present` / `office` 不通过 `ctx.fs` 修改文件（`present` 只做存在性检查，`office` 的 `ctx.fs` 调用只读、图片经 `attachments.saveImages` 保存），因此**不应解读为它们的文件写入受 Protect 保护**。判断实际保护范围，以上文"保护什么"中经过验证的 `ctx.fs` 写接口为准。

### 三个状态值

| 值 | 含义 | 能否说"受保护" |
|---|---|---|
| `IMPLEMENTED` | 已实现，且有测试在它失效时会失败 | **可以** |
| `NOT_IMPLEMENTED` | 明确未实现，或受上游接口约束无法实现 | **不可以** |
| `UNVERIFIED` | 代码存在，但从未在真实环境验证过 | **不可以** |

`UNVERIFIED` **永远不会**序列化成 `true`。它既不是承诺也不是拒绝，所以在状态里保持为字符串。

### `ok` 的含义

`ok: true` 只表示 **`status` 命令执行成功**。

它**不**表示：

- 文件受保护
- 文件未被修改
- Vault 内容与磁盘一致

`status_semantics.healthy_does_not_imply_intact` 恒为 `true`；`status_semantics.warning` 是同一句话的机器可读版本。

### 现有字段保持不变

原有 8 个字段（`ok`、`vault`、`database`、`blobs_dir`、`snapshots`、`blobs`、`unfinished_transactions`、`core_version`）均未改动。`protection` 与 `status_semantics` 是**新增**字段，向后兼容。

### Daemon 三态

`status` 还会报告守护进程（daemon）的运行状态。这是**观察结果**，不是猜测：

| `daemon_status` | `daemon_running` | 语义 |
|---|---|---|
| `RUNNING` | `true` | 握手成功，确认 Daemon 正常响应 |
| `NOT_RUNNING` | `false` | 确认没有进程持有该 Vault 的锁 |
| `UNKNOWN` | `null` | 无法确认 Daemon 是否正常运行 |

**`daemon_running` 是三值字段，不是布尔值：**

- `true` ↔ `RUNNING`
- `false` ↔ `NOT_RUNNING`
- **`null` ↔ `UNKNOWN`**

**`UNKNOWN` 不能当作 `false`。** `null` 表示"我们不知道"，不是"没有运行"。把它读成 `false` 会得到一个我们没有证据支持的结论。

两条判定规则：

- **锁被持有 ≠ Daemon 正常运行。** 锁被占有只说明**有东西**占着这个 Vault；只有握手成功才报告 `RUNNING`，否则保持 `UNKNOWN`。
- **IPC 异常不能直接解释为 Daemon 未运行。** 连接失败、超时、权限错误都可能来自一个正在忙的 Daemon。只有在**锁未被持有**时才确定 `NOT_RUNNING`——内核互斥量由 Daemon 贯穿整个生命周期持有，锁空闲是强证据。

真实输出（三态）：

```json
{ "daemon_running": true,  "daemon_status": "RUNNING",
  "daemon_detail": "a daemon answered the handshake for this vault" }
```

```json
{ "daemon_running": false, "daemon_status": "NOT_RUNNING",
  "daemon_detail": "no process holds this vault's lock" }
```

```json
{ "daemon_running": null,  "daemon_status": "UNKNOWN",
  "daemon_detail": "daemon liveness could not be established; treat as unknown, not as stopped" }
```

`daemon_detail` 是同一结论的人类可读解释。

---

## `snapshot list`：过滤与分页

列出记录的文件版本。默认按**时间倒序**（最新在前）。

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `--limit` | 非负整数 | `1000` | 本页最多返回行数 |
| `--offset` | 非负整数 | `0` | 跳过前 N 行 |
| `--before` | 整数（Unix 纳秒） | 不过滤 | 只返回 `created_at_ns <= before` 的行 |
| `--after` | 整数（Unix 纳秒） | 不过滤 | 只返回 `created_at_ns >= after` 的行 |

**`count` 与 `total` 的区别：**

- `count` = **本页行数**
- `total` = **过滤后匹配的总行数**（不受 `--limit`/`--offset` 影响）

用 `total` 判断分页是否结束，不要用 `count`。

**排序规则：** 按 `created_at_ns` 降序；`--offset`/`--limit` 作用在这个有序序列上，因此连续分页不会重复也不会遗漏。

### 示例

```powershell
dsh-db --vault <v> snapshot list
# {"ok":true,"count":7,"total":7,"offset":0,"limit":1000,"snapshots":[...]}
```

```powershell
dsh-db --vault <v> snapshot list --limit 3
# {"ok":true,"count":3,"total":7,"offset":0,"limit":3,"snapshots":[...]}

dsh-db --vault <v> snapshot list --limit 3 --offset 3
# {"ok":true,"count":3,"total":7,"offset":3,"limit":3,"snapshots":[...]}
```

**连续分页：** 第一页取 `--offset 0`，第二页取 `--offset 3`，第三页取 `--offset 6`；三页拼接后与不带分页的完整列表逐行一致。

单行字段：

```json
{
  "snapshot_id": 7,
  "txn_id": "0d5a8415-...",
  "canonical_path": "...\\f6.txt",
  "prior_state": "present",
  "blob_hash": "606cc585...",
  "byte_length": 5,
  "created_at_ns": 1797029154073380100
}
```

### 边界与错误行为

**空结果是正常的成功响应**，不是错误：

```json
{"ok":true,"count":0,"total":0,"offset":0,"limit":1000,"snapshots":[]}
```

**非法参数以退出码 1 失败，并输出错误 JSON：**

```powershell
dsh-db --vault <v> snapshot list --limit abc
# {"error":"--limit needs a non-negative integer, got \"abc\"","ok":false}     exit=1

dsh-db --vault <v> snapshot list --offset -1
# {"error":"--offset needs a non-negative integer, got \"-1\"","ok":false}     exit=1

dsh-db --vault <v> snapshot list --after 100 --before 50
# {"error":"--after (100) must not be greater than --before (50)","ok":false}  exit=1
```

`--after` 大于 `--before` 是自相矛盾的条件，**报错而非返回空列表**——空列表会被误读为"没有数据"。

**不支持 `--path` 过滤。** 该功能尚未实现，不要使用。

---

## `recent`：最近活动

显示最近的快照、事务和未完成事务，**按时间倒序合并**。

```powershell
dsh-db --vault <v> recent [--limit N]      # 默认 10
```

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `--limit` | 非负整数 | `10` | 返回最多 N 条事件 |

### 输出结构

```json
{
  "ok": true,
  "count": 3,
  "limit": 3,
  "order": "newest_first",
  "events": [
    {"kind":"snapshot","at_ns":1797029154073380100,"snapshot_id":7,
     "txn_id":"0d5a8415-...","path":"...\\f6.txt","prior_state":"present","byte_length":5},
    {"kind":"transaction","at_ns":1797029154063272100,
     "txn_id":"0d5a8415-...","verb":"update","state":"COMMITTED"},
    {"kind":"snapshot","at_ns":1797029154057671200,"snapshot_id":6, ...}
  ],
  "unavailable": [
    "recent restores: restores are not recorded as their own activity rows",
    "out-of-process writes (shell/PTY): never recorded, see protection.shell"
  ]
}
```

**排序：** `order: "newest_first"`。主序按 `at_ns` 降序；同一时间戳按 `txn_id` 排序，保证顺序稳定可复现。

**空记录：** 无历史时返回 `{"ok":true,"count":0,"events":[],...}`，不是错误。

### `unavailable` 的含义

`unavailable` **不代表系统发生错误**。它表示当前系统**不能可靠提供**该类历史记录。

| 条目 | 真实原因 |
|---|---|
| `recent restores` | `restore` 目前**不写独立的活动记录**，只改变文件内容。因此无法列出"最近恢复" |
| `out-of-process writes (shell/PTY)` | Shell / PTY 等外部进程的写入**根本不被记录**（见 `protection.shell`） |

**Shell / PTY 等外部进程的修改不属于 DSH-DB 可完整观测的事务历史。** 它们既不会出现在 `recent` 中，也不会出现在 `snapshot list` 中。

这是把"看不到"明确说出来，而不是让它看起来像"没发生"。

**CLI 目前只有 JSON 输出，没有人类可读模式。**

---


## 已知限制
### TOCTOU：检查与写入之间仍有竞态窗口

DSH-DB 通过**路径**获取文件对象身份并做校验，而 Provider 在实际写入时**再次按路径打开**文件。

两者之间存在竞态窗口：从 `prepare` 到实际写入之间，路径可能被替换或重定向。

**实测数据：** 在 `prepare` 之后、`apply` 之前修改文件，**50 次试验全部未被检测（100%）**。

关闭该窗口需要让 Provider 接受并使用一个已打开的文件句柄（句柄贯穿写入），这需要修改上游 Provider 接口，当前**未实现**。

**不得声称已实现句柄级贯穿保护。**

### apply_patch：不保证多文件事务原子性

- **每个文件**有独立的 pre-image，可以各自恢复。
- **跨文件没有事务**：上游 patch 引擎的语义是"第一个失败就停止后续操作，且不回滚"。
- 部分失败后，已修改的文件需要**手动**恢复，不会自动回滚。
- 在 Adapter 层无法识别 patch 的批次边界，因此无法提供跨文件事务。

**不得声称多文件修改具有全局原子性或完整回滚保证。**

### move：不是原子移动，且目标已存在时拒绝覆盖

**产品契约：普通 `move` 要求目标路径不存在。**

| 情形 | 行为 |
|---|---|
| 源存在、目标**不存在** | 正常移动 |
| 源存在、目标**已存在** | **拒绝执行**，返回版本冲突（`VERSION_CONFLICT`），**不会自动覆盖目标文件** |
| 源不存在 | 拒绝 |

拒绝时**不会删除源文件，也不会修改目标文件**——两侧内容都保持原样。

**当前版本不提供普通 `move` 的覆盖模式。** 若将来需要覆盖，必须设计为**独立、显式授权**的操作，不得改变普通 `move` 的现有语义。

在保护层面，`move` 会为**源**与**目标**两侧记录 pre-image，但上游的移动是"先发布目标、再删除源"两步操作，两者不是原子提交。中途失败会留下中间状态，需要恢复流程处理——此时会产生**两个**待处理事务（目标侧与源侧各一个）。

**这不是完整的原子移动，也不构成 TOCTOU 防护。**

### 其他

- **同用户进程**可以直接读写 Vault 文件与备份目录，DSH-DB 没有 ACL 隔离。
- **断电持久性未经验证。** 已做目录同步错误传播，但没有进行真实断电测试。
- **符号链接**（file symlink）在当前测试环境中因缺少 `SeCreateSymbolicLinkPrivilege` 而**未验证**。
- **跨卷 / FAT / UNC 路径**的对象身份识别**未验证**。
- **真实 IPC 卡死 / 超时场景未验证。** Daemon 状态判定中的 `UNKNOWN` 分支已由单元测试覆盖，但没有构造一个真正卡死的 Daemon 进程来测试。

### 故障注入验证状态

以下五项已完成**真实故障注入验证**：

| 编号 | 场景 | 结果 |
|---|---|---|
| FJ-01 | 临时文件写入失败 | **PASS**（文件未变、无 temp 残留、事务干净中止） |
| FJ-02 | rename / replace 失败 | **PASS**（文件未变、temp 清理、事务干净中止） |
| FJ-03 | 事务记录写入失败 | **PASS**（文件已写入、事务停在可恢复状态） |
| FJ-04 | 事务执行期间进程终止 | **PASS**（真实子进程，恢复后状态确定） |
| FJ-05 | 提交边界附近进程终止 | **PASS**（真实子进程，pre-image 可精确恢复） |

**必须准确理解这三件事：**

1. **FJ-04 / FJ-05 是进程终止测试，不是断电测试。** 它们证明进程崩溃后可以恢复到确定状态，**不**证明断电后的持久性。断电持久性仍为 **UNVERIFIED**。

2. **FJ-03 允许出现"文件已写入但事务仍处于非终态"的中间状态。** 当提交记录写入失败时，文件内容确实已经改变，事务停在 `APPLYING` / `RECOVERY_REQUIRED` 等非终态，并被列为未完成事务；此时 pre-image 仍然可用，可以精确恢复。**不能把这种情况描述为"从未发生修改"。**

3. **多文件全局原子事务仍未实现（BLOCKED）。** 每个文件有独立 pre-image 且可各自恢复，但跨文件没有事务：部分失败时已提交的文件保持已提交，不会自动回滚。

---

## Recovery 操作指南

![事务状态 —— 事务如何进入 `RECOVERY_REQUIRED`](assets/readme/transaction-states.svg)

*事务状态 —— 事务如何进入 `RECOVERY_REQUIRED`*

### `RECOVERY_REQUIRED` 是什么意思

当 reconcile 时，磁盘上的文件内容**既不匹配**已记录的 pre-image，**也不匹配**已记录的
目标结果，事务就会进入 `RECOVERY_REQUIRED`。实际含义是：在 DSH-DB 持有该文件事务期间，
**有别的写入者动过它**——可能是崩溃时字节恰好落盘、另一个写入者，或进程外编辑。


**关于这个状态，必须准确理解：**

| 说法 | 实际情况 |
|---|---|
| "数据已经损坏" | **不一定。** 当前文件内容可能完全有效——只是它不是 DSH-DB 记录的两种状态之一。 |
| "恢复已经完成" | **不是。** `RECOVERY_REQUIRED` 恰恰表示恢复**被刻意跳过**了。 |
| "可以继续写" | **不可以。** 在人工处理之前，DSH-DB 会持续报告该事务。 |

**哪些事务仍需检查？** 就是 `recovery list` 列出的那些——该命令返回的正是未完成集合
（`PREPARING` / `PREPARED` / `APPLYING` / `RECOVERY_REQUIRED` / `RECOVERING`）。

![Recovery 操作流程 —— 五个安全步骤](assets/readme/recovery-workflow.svg)

*Recovery 操作流程 —— 五个安全步骤*

### 安全操作顺序


### 命令：与当前 CLI 完全一致

所有命令都需要 `--vault <path>`。完整命令集：

```
dsh-db --vault <path> status                    # 计数 + 保护范围 + daemon 三态
dsh-db --vault <path> recovery list             # 列出需要处理的未完成事务
dsh-db --vault <path> recovery run [--dry-run]  # 通过检查磁盘状态来收敛未完成事务
dsh-db --vault <path> transaction list          # 事务列表（含未完成）
dsh-db --vault <path> transaction inspect <id>  # 查看单个事务的操作
dsh-db --vault <path> snapshot list             # 已记录的文件版本
dsh-db --vault <path> snapshot verify <id>      # 端到端校验快照 blob
dsh-db --vault <path> snapshot restore <id> [--force]
dsh-db --vault <path> integrity check           # 完整一致性报告
```

**一个 `RECOVERY_REQUIRED` 事务的真实输出**（取自当前构建）：

```json
$ dsh-db --vault <v> recovery list
{"count":1,"ok":true,"unfinished":[{"created_at_ns":1797051359828431800,
  "state":"RECOVERY_REQUIRED","txn_id":"f9d5f4e0-...","verb":"update"}]}

$ dsh-db --vault <v> transaction inspect f9d5f4e0-...
{"created_at_ns":1797051359828431800,
 "note":"PREPARED and the file no longer matches its pre-image",
 "ok":true,"settled_at_ns":null,"state":"RECOVERY_REQUIRED",
 "txn_id":"f9d5f4e0-...","verb":"update"}

$ dsh-db --vault <v> recovery run
{"forwarded_to_daemon":true,"ok":true,"payload":{"reports":[
  {"decision":"needs_review",
   "detail":"the file matches neither the pre-image nor the intended result; another writer may have changed it",
   "disk_relation":"MatchesNeither","new_state":"RECOVERY_REQUIRED",
   "prior_state":"RecoveryRequired","txn_id":"f9d5f4e0-..."}]}}
```

**`recovery run` 可以安全重复执行。** 连续执行三次，返回的报告完全相同，文件字节未变，
也没有产生新快照。它**不会猜测**：只要磁盘状态仍无法判定，就继续报告 `needs_review`，
事务保持在 `RECOVERY_REQUIRED`。

**`integrity check` 也会把未完成事务报出来：**

```json
{"ok":false,"report":{"checks":[...,{"detail":"1 unfinished: f9d5f4e0-...=RECOVERY_REQUIRED",
  "name":"unfinished_transactions","verdict":"Problem"}]}}
```

所以这里的 `integrity: ok:false` **不是**数据损坏——而是有未解决的事务。

### Recovery 无法收敛时怎么办

| 情况 | 该做什么 |
|---|---|
| `recovery run` 持续返回 `needs_review` | 磁盘内容既不匹配 pre-image 也不匹配目标结果。**由你判断哪个内容是正确的**，然后选择 `snapshot restore <id>`（回滚），或接受当前文件（无需操作）。 |
| 无法判断 | **停下来。** 不要改 Vault。保留 `status`、`recovery list`、`transaction inspect`、`snapshot list`、`integrity check` 的输出。 |
| 只想先看看，不动手 | `recovery run --dry-run` 只报告判断结果，**不持久化**任何状态变化。 |

### 绝对不能做的事

- **不要手工编辑 SQLite 数据库。** 事务表、快照表与 CAS 索引必须保持一致；手工改动可能造出
  一个"报告成功但 blob 已不匹配"的 Vault。
- **不要通过删除快照、事务记录或 staging 目录来消除告警。** 这删掉的正是恢复所需的证据，
  是在掩盖问题而不是修复问题。
- **不要在未检查文件的情况下强行恢复。** 当目标自快照之后已被改动，`snapshot restore`
  要求加 `--force`；该标志应当是一次审慎决策，而不是条件反射。

### Recovery 不是什么

| 说法 | 实际 |
|---|---|
| "能恢复任意文件系统灾难" | **不能。** 它恢复的是 DSH-DB 有快照记录的文件。 |
| "保证断电持久性" | **不保证。** 断电持久性为 `UNVERIFIED`——未做过真实断电测试。进程终止测试**不能**替代它。 |
| "能恢复 Shell / PTY / 外部进程的修改" | **不能。** 这些从不经过 `ctx.fs`，因此没有 pre-image。 |
| "多文件操作是全局原子的" | **不是。** 每个文件有独立 pre-image 可各自恢复；跨文件没有事务。 |
| "`snapshot restore` 可以安全覆盖生产数据" | 当目标已被改动时它**拒绝执行**，除非给出 `--force`。它会把快照内容写回记录的路径。 |

---

## 备份

DSH-DB 提供本地同盘恢复备份：

```
dsh-db --vault <vault> backup create  <backup-root>
dsh-db --vault <vault> backup list    <backup-root>
dsh-db --vault <vault> backup verify  <backup-root> <backup-id>
dsh-db --vault <vault> backup restore <backup-root> <backup-id> <new-directory>
```

### 备份等级：`LOCAL_SAME_DISK_RECOVERY_BACKUP`

> 备份目录与 Vault 位于**同一块物理磁盘**的不同分区。
>
> 它能抵御**逻辑误操作**（误删、数据库损坏、失败的恢复、升级出错）。
>
> 它**不能**抵御：
> - 物理磁盘损坏、SSD 控制器故障、固件故障
> - 同用户恶意进程
> - 勒索软件
> - 误格式化整盘
>
> **这不是独立物理备份，不是灾难恢复备份，不能替代异地/独立介质备份。**

每份备份清单（`BACKUP-MANIFEST.json`）内嵌 `scope_note`，即使备份被单独复制到别处，限制说明也随清单一起保留。

**恢复只创建新目录**：`restore` 在目标已存在时会直接拒绝，因此无法覆盖生产 Vault。

---

![架构 —— Agent 工具、`ctx.fs` 接缝、Daemon 与 Vault](assets/readme/architecture.svg)

*架构 —— Agent 工具、`ctx.fs` 接缝、Daemon 与 Vault*

## 架构概览


组件：

| 组件 | 说明 |
|---|---|
| `dsh-db-core` | 事务引擎、CAS、SQLite 存储、备份/恢复 |
| `dsh-db-ipc` | 命名管道协议、Vault 单例锁 |
| `dsh-db-daemon` | 常驻服务，持有 Vault 并串行处理请求 |
| `dsh-db-cli` | 离线检查/恢复工具 |
| `dsh-db-adapter` | TypeScript Provider 适配器 |

### Protect 边界


> **重要：** Vault 状态正常**不代表**文件没有被外部修改。Shell、PTY 及其他进程外的写入
> 既不会被拦截，也不会被记录。

---

## 已知安全风险总览

| 编号 | 风险 | 等级 |
|---|---|---|
| R1 | Shell / PTY / 外部进程绕过 Protect | **HIGH** |
| R3 | 断电持久性未证明 | **HIGH** |
| R4 | 同一用户进程可破坏 Vault 与备份 | **HIGH** |
| R-A | 同盘备份无法抵御物理磁盘故障 | **HIGH** |
| TOCTOU | 检查与写入之间存在竞态窗口 | **MEDIUM** |
| R7 | `apply_patch` 无跨文件事务 | **MEDIUM** |
| HMAC | 备份与清单无密钥认证，无法检测"数据+清单"同时篡改 | **MEDIUM** |

---

## 构建与测试

需要 Rust 工具链；Windows 上还需要 MSVC 构建工具（`link.exe`）。在**仓库根目录**执行：

```powershell
cd vault
cargo build --workspace
cargo test  --workspace -- --test-threads=1
```

TypeScript Adapter：

```powershell
cd vault\dsh-db-adapter
npm run build
npm run typecheck
```

如果 Windows 命令行里没有 `cargo`，请改用"Developer Command Prompt"运行（它会自动配置
MSVC 环境），而不是用绝对路径去调用 `vcvars64.bat`。

测试时应串行执行（`--test-threads=1`），因为部分测试会启动真实 daemon 进程并竞争同名的内核互斥量。

---

## 设计原则

> **先保护原始数据，再执行修改。**
>
> **先证明能够恢复，再宣称具备保护能力。**
>
> **不得把"状态正常"当作"文件未被修改"。**

---

## 许可证

MIT License，完整文本见 [LICENSE](LICENSE)。

Copyright (c) 2026 Lei Meng

**作者：** Lei Meng
**联系方式：** evangel2022@163.com
