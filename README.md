# DSH-DB

**A file-protection and recovery prototype for DeepSeek Harness**

> 中文版本 (Chinese): [README.zh-CN.md](README.zh-CN.md)

**Author:** Lei Meng  
**Contact:** evangel2022@163.com

---

![DSH-DB — AI file transaction protection and recovery](assets/readme/hero.svg)

*DSH-DB — AI file transaction protection and recovery*

## What this is

DSH-DB is a **Filesystem Provider plugin** for DeepSeek Harness. It adds write-ahead snapshots (pre-images) and recoverability to agent-driven file modifications.

It intercepts file modifications made through Harness file tools, saves the original content to a content-addressed store (BLAKE3 CAS) *before* the modification happens, and records an auditable transaction. Afterwards, the file can be restored to any recorded version.

**Core principle: protect the original data before performing the modification. Prove that recovery works before claiming protection.**

---

## Security boundary and protection scope

> ### ⚠ Read this section first
>
> DSH-DB Protect **only protects** file modifications performed through integrated file tools and their Provider execution paths.
>
> Direct modifications initiated through Shell, PTY, PowerShell, Bash, or other external processes are **outside the protection boundary**.
>
> **A healthy Vault status does not prove that protected files have not been modified externally.**

### What is protected

| Operation | Protected |
|---|---|
| `write` tool | **Yes** |
| `edit` tool | **Yes** |
| `apply_patch` | **Yes** (per file — see limitations below) |
| `str_replace_editor` | **Yes** |
| `delete` | **Yes** |
| `move` | **Yes** (both source and destination; refused when the destination exists — see below) |
| `present` / `office` document tools | **See the note below** (they do not go through the `ctx.fs` write path) |

<details>
<summary>About <code>present</code> and <code>office</code> (click to expand)</summary>

`status.protection.protected_tools` lists `present` and `office`, but this does **not** mean their file writes are protected by DSH-DB Protect. The accurate picture is:

| Tool | Actual behaviour |
|---|---|
| `present` | **Declares existing files as deliverables.** It performs existence and path-related checks (`stat` / `lstat` / `resolve`) and **does not modify files through `ctx.fs`**. It is not a file-modification tool, so there is no "protected write" to speak of. |
| `office` | Its current `ctx.fs` calls are **read-only** (`readBytes` / `readByteRange` / `stat` / `resolve`). Its image-saving path goes through `attachments.saveImages`, which does **not** pass through DSH-DB's `ctx.fs` Protect. This does not mean all `office` behaviour is read-only, nor that all attachment writes are protected. |

**`protected_tools` is an interface declaration, not a runtime detection of every tool's file-writing behaviour.** The actual protection scope of DSH-DB is defined by the verified `ctx.fs` file-operation paths (`writeText` / `editText` / `patchText` / `deleteFile` / `moveFile`).

</details>


The tools listed above — `write` / `edit` / `apply_patch` / `str_replace_editor` / `delete` / `move` — go through Harness's `ctx.fs` write interface, and therefore trigger DSH-DB's write-ahead protection. See the collapsed note above for `present` and `office`.

### What is NOT protected

| Operation | Protected | Why |
|---|---|---|
| **PowerShell** (`tool-pwsh`) | **No** | Runs through `ctx.shell`, never `ctx.fs` |
| **Bash** (`tool-bash`) | **No** | Same |
| **PTY / terminal** (`terminal-bash`) | **No** | Same |
| **Shell executor** | **No** | External processes bypass the Provider entirely |
| Any other subprocess | **No** | Same |
| User editing in their own terminal/editor | **No** | Entirely outside Harness |
| External programs writing files | **No** | Same |

**Verified by experiment:** after rewriting a DSH-DB-protected file with PowerShell, the file content did change, while the Vault's `status` still reported `ok: true`, `unfinished_transactions: 0`, and produced no new snapshot.

**Therefore:**

- `dsh-db status` reporting healthy does **not** mean the file was not modified externally.
- Snapshots can only restore the state *before* the modifications DSH-DB actually saw.
- Modifications that bypass the tool path cannot be prevented, detected, or recovered — there is no pre-image.

### What DSH-DB is not

| Common misconception | Reality |
|---|---|
| OS-level filesystem protection | **No.** It is a Provider plugin |
| Kernel-level file access interception | **No.** There is no filesystem filter driver |
| Tamper-proof | **No.** Same-user processes can rewrite both the Vault and the files |
| Complete filesystem monitoring | **No.** Only the `ctx.fs` path is covered |
| Protection against malicious processes | **No.** A process with the same user rights can bypass everything |

---

## `status` and the protection scope

`dsh-db status` now emits the protection scope in machine-readable form. **This is the authoritative source for "what is protected"** — more reliable than any document.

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

> **About `protected_tools`:** this field is an **interface declaration**, not a runtime detection of every tool's file-writing behaviour. `present` / `office` do not modify files through `ctx.fs` (`present` only performs existence checks; `office`'s `ctx.fs` calls are read-only and its images are saved via `attachments.saveImages`), so they **must not** be read as "their file writes are protected". For the real scope, rely on the verified `ctx.fs` write interfaces listed under "What is protected".

### The three values

| Value | Meaning | May you claim "protected"? |
|---|---|---|
| `IMPLEMENTED` | Shipped, with a test that fails if it stops working | **Yes** |
| `NOT_IMPLEMENTED` | Deliberately not implemented, or blocked by an upstream interface | **No** |
| `UNVERIFIED` | The code exists but has never been validated in a real environment | **No** |

`UNVERIFIED` **never** serialises to `true`. It is neither a promise nor a refusal, so it stays a string in the status payload.

### What `ok` means

`ok: true` means only that **the `status` command succeeded**.

It does **not** mean:

- the files are protected
- the files are unmodified
- the Vault contents match the disk

`status_semantics.healthy_does_not_imply_intact` is always `true`; `status_semantics.warning` is the machine-readable form of the same sentence.

### Existing fields are unchanged

The original eight fields (`ok`, `vault`, `database`, `blobs_dir`, `snapshots`, `blobs`, `unfinished_transactions`, `core_version`) are untouched. `protection` and `status_semantics` are **additive**, so this is backward compatible.

### Daemon tri-state

`status` also reports whether a daemon is running. This is an **observation**, not a guess:

| `daemon_status` | `daemon_running` | Meaning |
|---|---|---|
| `RUNNING` | `true` | The handshake succeeded; a daemon is responding normally |
| `NOT_RUNNING` | `false` | Confirmed that no process holds this vault's lock |
| `UNKNOWN` | `null` | Could not establish whether a daemon is running |

**`daemon_running` is a tri-state field, not a boolean:**

- `true` ↔ `RUNNING`
- `false` ↔ `NOT_RUNNING`
- **`null` ↔ `UNKNOWN`**

**`UNKNOWN` must not be treated as `false`.** `null` means "we do not know", not "it is not running". Reading it as `false` would assert a conclusion we have no evidence for.

Two rules govern the verdict:

- **A held lock does not mean the daemon is healthy.** A held lock only proves that *something* owns this vault. `RUNNING` is reported only after a successful handshake; otherwise the answer stays `UNKNOWN`.
- **An IPC error must not be read as "the daemon is not running".** Connection failures, timeouts and permission errors can all come from a daemon that is merely busy. `NOT_RUNNING` is claimed only when the **lock is not held** — the kernel mutex is held by the daemon for its entire lifetime, so a free lock is strong evidence.

Real output (all three states):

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

`daemon_detail` is the human-readable explanation of the same conclusion.

---

## `snapshot list`: filtering and pagination

Lists recorded file versions. The default order is **newest first**.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--limit` | non-negative integer | `1000` | Maximum rows in this page |
| `--offset` | non-negative integer | `0` | Skip the first N rows |
| `--before` | integer (Unix nanoseconds) | no filter | Only rows with `created_at_ns <= before` |
| `--after` | integer (Unix nanoseconds) | no filter | Only rows with `created_at_ns >= after` |

**`count` vs `total`:**

- `count` = **rows in this page**
- `total` = **total rows matching the filters** (unaffected by `--limit`/`--offset`)

Use `total` to decide whether paging is finished, never `count`.

**Sort order:** descending `created_at_ns`. `--offset`/`--limit` apply to that ordered sequence, so consecutive pages neither duplicate nor skip rows.

### Examples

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

**Consecutive paging:** first page `--offset 0`, second `--offset 3`, third `--offset 6`. Concatenating the three pages reproduces the unpaged list row for row.

A single row:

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

### Boundaries and errors

**An empty result is a normal success response**, not an error:

```json
{"ok":true,"count":0,"total":0,"offset":0,"limit":1000,"snapshots":[]}
```

**Invalid arguments fail with exit code 1 and an error JSON:**

```powershell
dsh-db --vault <v> snapshot list --limit abc
# {"error":"--limit needs a non-negative integer, got \"abc\"","ok":false}     exit=1

dsh-db --vault <v> snapshot list --offset -1
# {"error":"--offset needs a non-negative integer, got \"-1\"","ok":false}     exit=1

dsh-db --vault <v> snapshot list --after 100 --before 50
# {"error":"--after (100) must not be greater than --before (50)","ok":false}  exit=1
```

`--after` greater than `--before` is self-contradictory, so it **fails rather than returning an empty list** — an empty list would be misread as "there is no data".

**`--path` filtering is not supported.** It is not implemented; do not use it.

---

## `recent`: what happened lately

Shows recent snapshots, transactions and unfinished transactions, **merged newest-first**.

```powershell
dsh-db --vault <v> recent [--limit N]      # default 10
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--limit` | non-negative integer | `10` | Return at most N events |

### Output shape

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

**Order:** `order: "newest_first"`. Primary sort is descending `at_ns`; ties are broken by `txn_id` so the order is stable and reproducible.

**Empty history:** with no activity this returns `{"ok":true,"count":0,"events":[],...}` — not an error.

### What `unavailable` means

`unavailable` **does not indicate a system error.** It means the current system **cannot reliably provide** that category of history.

| Entry | Real reason |
|---|---|
| `recent restores` | `restore` currently **does not write its own activity row**; it only changes file content. So "recent restores" cannot be listed |
| `out-of-process writes (shell/PTY)` | Writes by shell / PTY and other external processes **are never recorded at all** (see `protection.shell`) |

**Modifications by shell, PTY and other external processes are not part of the transaction history DSH-DB can fully observe.** They appear neither in `recent` nor in `snapshot list`.

Stating this explicitly prevents "not visible" from being mistaken for "did not happen".

**The CLI currently emits JSON only; there is no human-readable mode.**

---


## Known limitations

### TOCTOU: the race window between check and write is still open

DSH-DB resolves and verifies a file's object identity **through the path**, and the Provider then **opens the path again** to perform the actual write.

A race window exists between the two: between `prepare` and the actual write, the path can be replaced or redirected.

**Measured:** modifying the file after `prepare` but before `apply` went **undetected in 50 out of 50 trials (100%)**.

Closing this window requires the Provider to accept and use an already-open file handle (handle-passing writes), which requires changing the upstream Provider interface. This is **not implemented**.

**Do not claim handle-level atomic protection.**

### apply_patch: no multi-file transaction atomicity

- **Each file** has its own pre-image and can be restored individually.
- **There is no cross-file transaction.** The upstream patch engine stops at the first failure **without rollback**.
- After a partial failure, already-modified files must be restored **manually**; there is no automatic rollback.
- The Adapter cannot observe the patch's batch boundary, so it cannot provide a cross-file transaction.

**Do not claim global atomicity or complete rollback for multi-file changes.**

### move: not an atomic move, and the destination must not exist

**Product contract: a plain `move` requires the destination path to be absent.**

| Case | Behaviour |
|---|---|
| Source exists, destination **absent** | Normal move |
| Source exists, destination **exists** | **Refused**, returns a version conflict (`VERSION_CONFLICT`); the destination is **not** overwritten automatically |
| Source absent | Refused |

On refusal, **neither is the source deleted nor is the destination modified** — both sides keep their current content.

**This version provides no overwrite mode for a plain `move`.** If overwriting is ever needed, it must be designed as a **separate, explicitly authorised** operation and must not change the existing semantics of a plain `move`.

At the protection layer, `move` records pre-images on **both** the source and the destination, but the upstream move is a two-step operation (publish destination, then remove source), and the two steps do not commit atomically. A mid-way failure leaves an intermediate state that requires recovery — and leaves **two** pending transactions, one for each side.

**This is not a fully atomic move, and it is not TOCTOU protection.**

### Other

- **Same-user processes** can read and write the Vault files and the backup directory directly. There is no ACL isolation.
- **Power-loss durability is not proven.** Directory sync errors are now propagated, but no real power-loss test has been performed.
- **File symlinks** are **unverified** in this environment (missing `SeCreateSymbolicLinkPrivilege`).
- **Cross-volume / FAT / UNC** object identity is **unverified**.
- **A genuinely hung or timed-out IPC peer is unverified.** The `UNKNOWN` branch of the daemon liveness decision is covered by unit tests, but no truly stuck daemon process has been constructed to exercise it end to end.

### Fault-injection status

Five fault windows have been verified with **real fault injection**:

| ID | Scenario | Result |
|---|---|---|
| FJ-01 | Temp-file write fails | **PASS** (target unchanged, no temp left, clean abort) |
| FJ-02 | rename / replace fails | **PASS** (target unchanged, temp cleaned up, clean abort) |
| FJ-03 | Transaction-record write fails | **PASS** (file already written, txn left recoverable) |
| FJ-04 | Process death during the mutation | **PASS** (real child process, deterministic recovery) |
| FJ-05 | Process death at the commit boundary | **PASS** (real child process, pre-image restores exactly) |

**Three things must be understood precisely:**

1. **FJ-04 / FJ-05 are process-termination tests, not power-loss tests.** They prove the vault recovers to a determinate state after a process death. They do **not** prove durability across power loss. Power-loss durability remains **UNVERIFIED**.

2. **FJ-03 can leave "file written but transaction still non-terminal".** When the commit record cannot be written, the file content *has* already changed; the transaction stays in a non-terminal state (`APPLYING` / `RECOVERY_REQUIRED`) and is listed as unfinished. The pre-image is still usable and restores exactly. **This must not be described as "no modification ever happened".**

3. **Multi-file global atomicity is still not implemented (BLOCKED).** Each file has its own pre-image and can be restored individually, but there is no cross-file transaction: on a partial failure, already-committed files stay committed and are not rolled back automatically.

---

## Recovery guide

![Transaction states — how a transaction reaches `RECOVERY_REQUIRED`](assets/readme/transaction-states.svg)

*Transaction states — how a transaction reaches `RECOVERY_REQUIRED`*

### What `RECOVERY_REQUIRED` means

A transaction moves to `RECOVERY_REQUIRED` when, at reconciliation time, the file on disk
matches **neither** the recorded pre-image **nor** the recorded intended result. In practice
this means: while DSH-DB held an open transaction for that file, **something else changed it**
— a crash that landed the bytes, another writer, or an out-of-process edit.


**Critical facts about this state:**

| Claim | Reality |
|---|---|
| "The data is corrupted" | **Not necessarily.** The current file content may be perfectly valid — it is simply not one of the two states DSH-DB recorded. |
| "Recovery is done" | **No.** `RECOVERY_REQUIRED` means recovery has **deliberately not** been performed. |
| "It is safe to keep writing" | **No.** DSH-DB will keep reporting the transaction until a human resolves it. |

**Which transactions still need attention?** Those listed by `recovery list` — that command
returns exactly the unfinished set (`PREPARING` / `PREPARED` / `APPLYING` /
`RECOVERY_REQUIRED` / `RECOVERING`).

![Recovery workflow — the five safe steps](assets/readme/recovery-workflow.svg)

*Recovery workflow — the five safe steps*

### Safe operating order


### The commands, exactly as they exist

All commands take `--vault <path>`. The full surface is:

```
dsh-db --vault <path> status                    # counters + protection scope + daemon tri-state
dsh-db --vault <path> recovery list             # unfinished transactions needing attention
dsh-db --vault <path> recovery run [--dry-run]  # resolve unfinished transactions by inspection
dsh-db --vault <path> transaction list          # transactions, including unfinished ones
dsh-db --vault <path> transaction inspect <id>  # one transaction's operations
dsh-db --vault <path> snapshot list             # recorded file versions
dsh-db --vault <path> snapshot verify <id>      # verify a snapshot's blob end to end
dsh-db --vault <path> snapshot restore <id> [--force]
dsh-db --vault <path> integrity check           # full vault consistency report
```

**Real output for a `RECOVERY_REQUIRED` transaction** (captured from this build):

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

**`recovery run` is safe to repeat.** Running it three times in a row produced the same
report, left the file byte-identical, and created no new snapshots. It does **not** guess:
if the disk state is still undecidable it re-reports `needs_review` and leaves the
transaction at `RECOVERY_REQUIRED`.

**`integrity check` reports the open transaction too:**

```json
{"ok":false,"report":{"checks":[...,{"detail":"1 unfinished: f9d5f4e0-...=RECOVERY_REQUIRED",
  "name":"unfinished_transactions","verdict":"Problem"}]}}
```

So `integrity: ok:false` here is **not** corruption — it is an unresolved transaction.

### When recovery does not resolve it

| Situation | What to do |
|---|---|
| `recovery run` keeps returning `needs_review` | The disk content matches neither recorded state. **Decide the correct content yourself**, then either `snapshot restore <id>` (roll back) or accept the current file (nothing to do). |
| You cannot decide | **Stop.** Do not edit the Vault. Preserve the output of `status`, `recovery list`, `transaction inspect`, `snapshot list`, and `integrity check`. |
| You want to check without acting | `recovery run --dry-run` reports decisions **without** persisting any state change. |

### What you must NOT do

- **Do not hand-edit the SQLite database.** The transaction table, snapshot table and CAS
  index must stay consistent; a manual edit can make a Vault that reports success while its
  blobs no longer match.
- **Do not delete snapshots, transaction rows, or staging directories** to make a warning
  disappear. That removes the only evidence needed to recover, and hides a real problem
  rather than fixing it.
- **Do not force-restore over a file you have not inspected.** `snapshot restore` requires
  `--force` when the destination has changed since the snapshot; that flag is there to be a
  deliberate decision, not a reflex.

### What Recovery is NOT

| Claim | Reality |
|---|---|
| "Recovery recovers any filesystem disaster" | **No.** It restores files DSH-DB recorded snapshots for. |
| "It guarantees power-loss durability" | **No.** Power-loss durability is `UNVERIFIED` — no real power-cut test was performed. Process-death tests are **not** a substitute. |
| "It can recover Shell / PTY / external edits" | **No.** Those never pass through `ctx.fs`, so no pre-image exists. |
| "Multi-file operations are globally atomic" | **No.** Each file has its own pre-image and can be restored individually; there is no cross-file transaction. |
| "`snapshot restore` overwrites production safely" | It **refuses** when the destination has changed unless `--force` is given. It writes the snapshot content to the recorded path. |

---

## Backups

DSH-DB provides local same-disk recovery backups:

```
dsh-db --vault <vault> backup create  <backup-root>
dsh-db --vault <vault> backup list    <backup-root>
dsh-db --vault <vault> backup verify  <backup-root> <backup-id>
dsh-db --vault <vault> backup restore <backup-root> <backup-id> <new-directory>
```

### Backup level: `LOCAL_SAME_DISK_RECOVERY_BACKUP`

> The backup directory and the Vault live on **different partitions of the same physical disk**.
>
> It protects against **logical mistakes** (accidental deletion, database corruption, a failed restore, a bad upgrade).
>
> It does **NOT** protect against:
> - Physical disk failure, SSD controller failure, firmware bugs
> - Same-user malicious processes
> - Ransomware
> - Reformatting the whole disk
>
> **This is not an independent physical backup, not a disaster-recovery backup, and not a substitute for offsite or separate-medium backup.**

Every backup manifest (`BACKUP-MANIFEST.json`) embeds a `scope_note`, so the limitation stays with the backup even if it is copied elsewhere.

**Restore only creates a new directory**: `restore` refuses when the destination already exists, so it cannot overwrite a production Vault.

---

![Architecture — agent tools, the `ctx.fs` seam, the daemon and the Vault](assets/readme/architecture.svg)

*Architecture — agent tools, the `ctx.fs` seam, the daemon and the Vault*

## Architecture


Components:

| Component | Purpose |
|---|---|
| `dsh-db-core` | Transaction engine, CAS, SQLite storage, backup/restore |
| `dsh-db-ipc` | Named pipe protocol, Vault single-instance lock |
| `dsh-db-daemon` | Resident service owning the Vault, serialising requests |
| `dsh-db-cli` | Offline inspection and recovery |
| `dsh-db-adapter` | TypeScript Provider adapter |

### Protect boundary


> **Important:** a healthy Vault status does **not** prove that files have not been modified
> externally. Shell, PTY and other out-of-process writes are neither blocked nor recorded.

---

## Known security risks

| ID | Risk | Severity |
|---|---|---|
| R1 | Shell / PTY / external processes bypass Protect | **HIGH** |
| R3 | Power-loss durability unproven | **HIGH** |
| R4 | Same-user processes can damage the Vault and backups | **HIGH** |
| R-A | Same-disk backup cannot survive physical disk failure | **HIGH** |
| TOCTOU | Race window between check and write | **MEDIUM** |
| R7 | `apply_patch` has no cross-file transaction | **MEDIUM** |
| HMAC | No keyed authentication; "data + manifest" tampering is undetectable | **MEDIUM** |

---

## Build and test

Requires a Rust toolchain and, on Windows, the MSVC build tools (`link.exe`). Run these
from the repository root:

```powershell
cd vault
cargo build --workspace
cargo test  --workspace -- --test-threads=1
```

TypeScript adapter:

```powershell
cd vault\dsh-db-adapter
npm run build
npm run typecheck
```

If `cargo` is not already on your `PATH` inside a Windows shell, run it from a
"Developer Command Prompt" (which sets up the MSVC environment for you) instead of
passing an absolute path to `vcvars64.bat`.

Run tests serially (`--test-threads=1`): several tests start real daemon processes and contend over the same named kernel mutex.

---

## Design principles

> **Protect the original data before performing the modification.**
>
> **Prove that recovery works before claiming protection.**
>
> **Never treat "status looks healthy" as "the file was not modified".**

---

## License

MIT License. See [LICENSE](LICENSE) for the full text.

Copyright (c) 2026 Lei Meng

**Author:** Lei Meng
**Contact:** evangel2022@163.com
