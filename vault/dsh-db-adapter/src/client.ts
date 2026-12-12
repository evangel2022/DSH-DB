/**
 * DSH-DB daemon client for the adapter.
 *
 * Speaks the daemon's line-delimited JSON protocol. Every failure to reach or
 * authenticate the daemon raises {@link DshDbUnavailableError}, which the provider
 * turns into a refusal — never into an unprotected write.
 *
 * @module @dsh-db/fs-adapter/client
 */

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'

/** Raised when the daemon cannot be reached or refuses authentication. */
export class DshDbUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'DshDbUnavailableError'
  }
}

/** A prepared transaction the adapter must apply or abort. */
export interface ProtectDecision {
  txnId: string
  snapshotId: number
  canonicalPath: string
  priorPresent: boolean
  priorHash: string | null
}

interface RuntimeFile {
  protocol: number
  pipe_path: string
  token: string
  pid: number
  owner_sid: string
  vault_root: string
}

/**
 * A minimal blocking client over the daemon pipe.
 *
 * Node has no first-class named-pipe API for arbitrary framing, so this client
 * shells out to the bundled probe binary, which speaks the protocol natively.
 * The probe prints one JSON object per invocation; failures surface as a
 * non-zero exit plus an `ok: false` object.
 */
export class DshDbClient {
  private readonly vault: string
  private readonly probePath: string
  private closed = false

  constructor(vault: string, probePath?: string) {
    this.vault = vault
    this.probePath = probePath ?? process.env.DSH_DB_PROBE ?? 'dsh-db-probe.exe'
  }

  /** Read the runtime file, or explain why the daemon is unavailable. */
  private readRuntime(): RuntimeFile {
    const path = join(this.vault, 'database', 'daemon.json')
    let raw: string
    try {
      raw = readFileSync(path, 'utf8')
    } catch (error) {
      throw new DshDbUnavailableError(
        `no daemon runtime file at ${path}; start dsh-db-daemon before running protected tools`,
        { cause: error },
      )
    }
    const parsed = JSON.parse(raw) as Partial<RuntimeFile>
    if (
      typeof parsed.pipe_path !== 'string'
      || typeof parsed.token !== 'string'
      || typeof parsed.protocol !== 'number'
    ) {
      throw new DshDbUnavailableError(`runtime file at ${path} is malformed`)
    }
    return parsed as RuntimeFile
  }

  /** Run one probe invocation and return its parsed result. */
  private invoke(args: string[]): Record<string, unknown> {
    if (this.closed) throw new DshDbUnavailableError('dsh-db client is closed')
    // Reading the runtime file first gives a precise "daemon not running" error
    // instead of a generic pipe failure.
    this.readRuntime()
    const result = spawnSync(this.probePath, ['--vault', this.vault, ...args], {
      encoding: 'utf8',
      timeout: 60_000,
    })
    if (result.error) {
      throw new DshDbUnavailableError(`could not run ${this.probePath}: ${result.error.message}`, {
        cause: result.error,
      })
    }
    const line = (result.stdout ?? '').trim().split('\n').filter(Boolean).at(-1)
    if (line === undefined) {
      throw new DshDbUnavailableError(
        `dsh-db probe produced no output (exit ${result.status}); stderr: ${(result.stderr ?? '').trim()}`,
      )
    }
    try {
      return JSON.parse(line) as Record<string, unknown>
    } catch {
      throw new DshDbUnavailableError(`dsh-db probe produced non-JSON output: ${line}`)
    }
  }

  /** Capture the pre-image and make the transaction durable up to PREPARED. */
  async prepare(input: {
    workspaceRoot: string
    path: string
    verb: string
    intended?: Uint8Array | undefined
  }): Promise<ProtectDecision> {
    const args = [
      '--op', 'prepare',
      '--workspace', input.workspaceRoot,
      '--path', input.path,
      '--verb', input.verb,
    ]
    if (input.intended !== undefined) {
      args.push('--intended', createHash('sha256').update(input.intended).digest('hex'))
    }
    const result = this.invoke(args)
    if (result.ok !== true) {
      throw new DshDbUnavailableError(String(result.error ?? 'prepare failed'))
    }
    const payload = result.payload as Record<string, unknown>
    return {
      txnId: String(payload.txn_id),
      snapshotId: Number(payload.snapshot_id),
      canonicalPath: String(payload.canonical_path),
      priorPresent: Boolean(payload.prior_present),
      priorHash: payload.prior_hash === null ? null : String(payload.prior_hash),
    }
  }

  /** Report the mutation outcome so the daemon can verify and commit. */
  async apply(input: { txnId: string; ok: boolean; error?: string }): Promise<void> {
    const args = [
      '--op', input.ok ? 'apply' : 'apply_failed',
      '--txn', input.txnId,
    ]
    const result = this.invoke(args)
    if (result.ok !== true) {
      throw new DshDbUnavailableError(String(result.error ?? 'apply failed'))
    }
  }

  /** Abandon a prepared transaction. */
  async abort(txnId: string): Promise<void> {
    this.invoke(['--op', 'abort', '--txn', txnId])
  }

  /** Mark the client closed; the next call refuses. */
  async close(): Promise<void> {
    this.closed = true
  }
}
