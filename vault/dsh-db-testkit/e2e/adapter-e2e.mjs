/**
 * End-to-end adapter integration test.
 *
 * Boots a real `Context`, mounts the DSH-DB adapter as `ctx.fs`, and drives real
 * mutations through it against a live daemon. Every assertion checks the FILE ON
 * DISK, not just the return value, because the whole point is that the bytes are
 * recoverable.
 *
 * Run with: node e2e/adapter-e2e.mjs --vault <vault> --daemon-exe <path> --probe <path>
 */

import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const args = process.argv.slice(2)
function arg(name, fallback) {
  const index = args.indexOf(name)
  return index >= 0 ? args[index + 1] : fallback
}

const vault = arg('--vault')
const workspace = arg('--workspace')
const daemonExe = arg('--daemon-exe')
const probe = arg('--probe')

if (!vault || !workspace || !daemonExe || !probe) {
  console.error('usage: --vault <p> --workspace <p> --daemon-exe <p> --probe <p>')
  process.exit(2)
}

const results = []
function record(name, passed, detail) {
  results.push({ name, passed, detail })
  console.log(JSON.stringify({ test: name, passed, detail }))
}

const sha = (text) => createHash('sha256').update(text).digest('hex')

// ---- locate the adapter relative to THIS file ----
// The checkout can live anywhere, so every path is derived from the script's own
// location instead of a hard-coded absolute path. This file lives at
// <repo>/vault/dsh-db-testkit/e2e/, so the repo root is three levels up.
const { fileURLToPath } = await import('node:url')
const { dirname: pathDirname, resolve: pathResolve } = await import('node:path')
const HERE = pathDirname(fileURLToPath(import.meta.url))
const REPO_ROOT = pathResolve(HERE, '..', '..', '..')
const ADAPTER_ROOT = pathResolve(REPO_ROOT, 'vault', 'dsh-db-adapter')

// ---- boot a real Cordis context and mount the adapter ----
const cordisEntry = pathToFileURL(
  pathResolve(ADAPTER_ROOT, 'node_modules', '@deepseek-ai', 'cordis', 'lib', 'index.js'),
).href
const { Context } = await import(cordisEntry)

const adapterEntry = pathToFileURL(pathResolve(ADAPTER_ROOT, 'lib', 'index.js')).href
const { DshDbFileSystem } = await import(adapterEntry)

// ---- refuse to test a stale build ----
// `lib/` is generated from `src/`, so a test that silently loaded an older
// artifact would report on code nobody is running. Compare modification times
// before doing anything else: a source file newer than the built entry means the
// build is stale, and every result below would be meaningless.
{
  const adapterRoot = ADAPTER_ROOT
  const { statSync, readdirSync } = await import('node:fs')
  const builtAt = statSync(`${adapterRoot}/lib/index.js`).mtimeMs
  const staleSources = []
  for (const name of readdirSync(`${adapterRoot}/src`)) {
    if (!name.endsWith('.ts')) continue
    if (statSync(`${adapterRoot}/src/${name}`).mtimeMs > builtAt) staleSources.push(name)
  }
  if (staleSources.length > 0) {
    console.error(
      `adapter build is STALE: ${staleSources.join(', ')} newer than lib/index.js\n` +
      `run \`npm run build\` in vault/dsh-db-adapter before the E2E`,
    )
    process.exit(3)
  }
  record('adapter_build_fresh', true, `lib/index.js is newer than ${readdirSync(`${adapterRoot}/src`).length} source files`)
}


// The base class requires `sandboxPolicy` for `workspace-write`, and the daemon
// protects the pre-image regardless of the mode. A permissive policy keeps this
// test about DSH-DB's own guarantee, not about sandbox containment.
process.env.DSH_DB_PROBE = probe

// ---- start the daemon ----
const daemon = spawn(daemonExe, ['--vault', vault], { stdio: ['ignore', 'pipe', 'pipe'] })
let daemonOut = ''
daemon.stdout.on('data', (d) => { daemonOut += d.toString() })
daemon.stderr.on('data', (d) => { daemonOut += d.toString() })

async function waitForReady() {
  const deadline = Date.now() + 15_000
  while (Date.now() < deadline) {
    if (daemonOut.includes('ready')) return true
    await new Promise((r) => setTimeout(r, 100))
  }
  return false
}

const ready = await waitForReady()
if (!ready) {
  console.error('daemon did not become ready:\n' + daemonOut)
  process.exit(1)
}
record('daemon_starts', true, 'daemon reported ready')

// ---- mount the adapter as ctx.fs ----
const ctx = new Context()
let provider
try {
  // A minimal sandbox policy service so the base class's `inject` resolves.
  const policy = {
    defaultMode: 'danger-full-access',
    resolve: () => ({ mode: 'danger-full-access', workspaceRoot: workspace }),
    overrideOf: () => undefined,
  }
  ctx.provide('sandboxPolicy', policy)
  provider = new DshDbFileSystem(ctx, { cwd: workspace, vault })
  record('adapter_mounts', true, `registered ctx.fs as ${provider.name}`)
} catch (error) {
  record('adapter_mounts', false, String(error))
  daemon.kill()
  process.exit(1)
}

const file = join(workspace, 'adapter-e2e.txt')

// ---- T02: overwrite is protected and restorable ----
writeFileSync(file, 'ORIGINAL-FROM-ADAPTER')
const target = await provider.resolve(file)
const originalHash = sha('ORIGINAL-FROM-ADAPTER')

const writeResult = await provider.writeText(target, 'REPLACED-FROM-ADAPTER', undefined, undefined, {
  mode: 'danger-full-access',
  workspaceRoot: workspace,
})
record(
  't02_write_protected',
  writeResult.operation === 'update' && readFileSync(file, 'utf8') === 'REPLACED-FROM-ADAPTER',
  `operation=${writeResult.operation}`,
)

// ---- T02b: creating a NEW file with no intent ----
// An earlier version derived `update` for every unguarded write, and the core
// rejects an update against an absent target, so this path failed closed.
const createdFile = join(workspace, 'adapter-e2e-created.txt')
const createdTarget = await provider.resolve(createdFile)
let createResult
let createError = ''
try {
  createResult = await provider.writeText(createdTarget, 'CREATED-FROM-ADAPTER', undefined, undefined, {
    mode: 'danger-full-access',
    workspaceRoot: workspace,
  })
} catch (error) {
  createError = String(error)
}
record(
  't02b_create_new_file',
  createResult?.operation === 'create' && readFileSync(createdFile, 'utf8') === 'CREATED-FROM-ADAPTER',
  createResult ? `operation=${createResult.operation}` : `threw: ${createError}`,
)

// ---- T02c: createIfAbsent onto an existing target still refuses ----
// The refusal must be visible in the error CODE, not just as "something threw":
// a caller that asked for create-only needs to tell "already exists" apart from
// an unrelated protection failure.
let t02cRejected = false
let t02cCode = ''
try {
  await provider.writeText(target, 'SHOULD-NOT-LAND', { kind: 'createIfAbsent' }, undefined, {
    mode: 'danger-full-access',
    workspaceRoot: workspace,
  })
} catch (error) {
  t02cRejected = true
  t02cCode = String(error?.code ?? '')
}
record(
  't02c_create_if_absent_refuses_existing',
  t02cRejected && readFileSync(file, 'utf8') === 'REPLACED-FROM-ADAPTER',
  `rejected=${t02cRejected} content=${readFileSync(file, 'utf8')}`,
)
record(
  't02c_create_if_absent_error_code',
  t02cCode === 'FS_STALE_VERSION',
  `code=${t02cCode || '<none>'} (want FS_STALE_VERSION)`,
)


// ---- T09: the daemon holds a recoverable pre-image ----
const cli = pathResolve(REPO_ROOT, 'vault', 'target', 'debug', 'dsh-db.exe')
function run(cmd, argv) {
  return new Promise((resolve) => {
    const child = spawn(cmd, argv, { encoding: 'utf8' })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    child.on('close', (code) => resolve({ code, out }))
  })
}

const list = await run(cli, ['--vault', vault, 'snapshot', 'list'])
let snapshots = []
try {
  snapshots = JSON.parse(list.out.trim().split('\n').pop()).snapshots ?? []
} catch { /* handled by the assertion below */ }
const ours = snapshots.find((s) => s.canonical_path === file)
record(
  't09_pre_image_stored',
  ours !== undefined && ours.prior_state === 'present',
  `snapshots=${snapshots.length} ours=${JSON.stringify(ours ?? null)}`,
)

// ---- T02d: the refused create left no snapshot behind ----
// A create that was rejected before any mutation must not have recorded a
// pre-image for that path; a stray snapshot would be a phantom recovery target.
const afterRefusal = await run(cli, ['--vault', vault, 'snapshot', 'list'])
let snapshotsAfter = []
try {
  snapshotsAfter = JSON.parse(afterRefusal.out.trim().split('\n').pop()).snapshots ?? []
} catch { /* assertion below reports it */ }
const refusedSnapshots = snapshotsAfter.filter((s) => s.canonical_path === file)
record(
  't02d_refused_create_leaves_no_snapshot',
  refusedSnapshots.length === 1,
  `snapshots_for_path=${refusedSnapshots.length} (1 = only the legitimate overwrite) total=${snapshotsAfter.length}`,
)

// ---- restore and verify the bytes come back ----
const snapshotId = ours?.snapshot_id
const restore = await run(cli, ['--vault', vault, 'snapshot', 'restore', String(snapshotId)])
const restored = readFileSync(file, 'utf8')
record(
  't05_restore_round_trip',
  restored === 'ORIGINAL-FROM-ADAPTER' && sha(restored) === originalHash,
  `restore=${restore.out.trim()} hash_match=${sha(restored) === originalHash}`,
)

// ---- restore is idempotent ----
const restore2 = await run(cli, ['--vault', vault, 'snapshot', 'restore', String(snapshotId)])
record(
  't13_restore_idempotent',
  restore2.out.includes('already_intact') && readFileSync(file, 'utf8') === 'ORIGINAL-FROM-ADAPTER',
  restore2.out.trim(),
)

// ---- T14/T15: moveFile refuses to overwrite an existing destination ----
// The adapter protects the destination as `create`, so its prepare requires the
// target to be absent. These run BEFORE the daemon is stopped.
{
  const mvSrc = join(workspace, 'mv-src.txt')
  const mvDst = join(workspace, 'mv-dst.txt')
  writeFileSync(mvSrc, 'MV-SOURCE')
  writeFileSync(mvDst, 'MV-DESTINATION-ORIGINAL')

  const srcTarget = await provider.resolve(mvSrc)
  const dstTarget = await provider.resolve(mvDst)
  let overwriteRefused = false
  try {
    await provider.moveFile(srcTarget, dstTarget, {}, undefined, undefined)
  } catch {
    overwriteRefused = true
  }
  record(
    't14_move_refuses_existing_destination',
    overwriteRefused &&
      readFileSync(mvSrc, 'utf8') === 'MV-SOURCE' &&
      readFileSync(mvDst, 'utf8') === 'MV-DESTINATION-ORIGINAL',
    `refused=${overwriteRefused} src=${JSON.stringify(readFileSync(mvSrc, 'utf8'))} dst=${JSON.stringify(readFileSync(mvDst, 'utf8'))}`,
  )

  // Once the destination is free the same move must succeed. This also proves a
  // refused prepare does not leave the path stuck in the re-entrant guard.
  rmSync(mvDst, { force: true })
  let movedOk = false
  let moveDetail = ''
  try {
    const outcome = await provider.moveFile(srcTarget, dstTarget, {}, undefined, undefined)
    movedOk = outcome?.sourceDeleted === true && !existsSync(mvSrc) && readFileSync(mvDst, 'utf8') === 'MV-SOURCE'
    moveDetail = `sourceDeleted=${outcome?.sourceDeleted}`
  } catch (error) {
    moveDetail = String(error).slice(0, 140)
  }
  record('t15_move_succeeds_to_free_path', movedOk, moveDetail)
}

// ---- T10: daemon down means the adapter refuses ----
daemon.kill()
await new Promise((r) => setTimeout(r, 600))
writeFileSync(file, 'GUARDED-BEFORE-KILL')
const beforeKill = readFileSync(file, 'utf8')
let refused = false
let refusal = ''
try {
  await provider.writeText(target, 'SHOULD-NEVER-LAND', undefined, undefined, {
    mode: 'danger-full-access',
    workspaceRoot: workspace,
  })
} catch (error) {
  refused = true
  refusal = String(error)
}
record(
  't10_fail_closed_when_daemon_down',
  refused && readFileSync(file, 'utf8') === beforeKill,
  `refused=${refused} detail=${refusal.slice(0, 160)}`,
)

// ---- summary ----
const failed = results.filter((r) => !r.passed)
console.log(JSON.stringify({
  summary: {
    total: results.length,
    passed: results.length - failed.length,
    failed: failed.length,
  },
}))
process.exit(failed.length === 0 ? 0 : 1)
