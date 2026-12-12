/**
 * DSH-DB filesystem adapter.
 *
 * A Cordis plugin that registers `ctx.fs` with DSH-DB protection layered over the
 * official sandboxing provider. It loads INSTEAD OF `@deepseek-ai/dsh-fs-sandbox`
 * and does not modify upstream source.
 *
 * ## Why it extends `SandboxedFileSystem` and not `LocalFileSystem`
 *
 * `LocalFileSystem`'s mutation overrides take four arguments and drop the fifth
 * `sandboxPolicy` argument that `FileSystem` declares. A subclass of
 * `LocalFileSystem` that forwards `(target, content, expected, signal)` would
 * therefore silently discard the per-call sandbox policy — a containment bypass
 * produced by a signature mismatch rather than by intent. Extending
 * `SandboxedFileSystem` keeps the policy flowing through `checkedTarget`.
 *
 * ## Recursion
 *
 * Every override computes the protection step, and then performs the *original*
 * implementation by calling the `SandboxedFileSystem.prototype` method directly
 * through `Reflect.apply`. It never re-enters its own public method, so there is
 * exactly one Protect per mutation and no recursive backup.
 *
 * @module @dsh-db/fs-adapter
 */

import { Context } from '@deepseek-ai/cordis'
import { FsError } from '@deepseek-ai/dsh-fs'
import type {
  FsDeleteOutcome,
  FsEditRequest,
  FsErrorCode,
  FsMoveOutcome,
  FsTarget,
  FsVersion,
  FsWriteIntent,
  FsWriteOutcome,
} from '@deepseek-ai/dsh-fs'
import type { PatchHunk } from '@deepseek-ai/dsh-fs-patch'
import { SandboxedFileSystem } from '@deepseek-ai/dsh-fs-sandbox'
import type { Config as SandboxedConfig } from '@deepseek-ai/dsh-fs-sandbox'
import type { SandboxExecutionPolicy } from '@deepseek-ai/dsh-sandbox'
import type {} from '@deepseek-ai/dsh-sandbox-policy'
import { DshDbClient, DshDbUnavailableError } from './client.ts'
import type { ProtectDecision } from './client.ts'

/**
 * Map a `prepare` failure onto the shared `FsErrorCode` vocabulary.
 *
 * The IPC contract carries only a message, not a code, so the daemon's stable
 * `CODE:` prefix is the only thing to classify on. `VERSION_CONFLICT` covers both
 * "create was requested but the target already exists" and "the observed version
 * moved"; both are stale-version rejections from the caller's point of view, and
 * `FS_STALE_VERSION` is the upstream code for exactly that.
 *
 * Anything unrecognised keeps `FS_IO_ERROR`: an unmapped failure must stay a
 * generic protection failure rather than be mislabelled as something the caller
 * could act on.
 */
function classifyPrepareFailure(detail: string): FsErrorCode {
  if (detail.startsWith('VERSION_CONFLICT:')) return 'FS_STALE_VERSION'
  return 'FS_IO_ERROR'
}

/** Configuration for the adapter. */
export interface Config {
  /** Vault root the daemon serves. Required. */
  vault: string
  /**
   * What to do when the daemon cannot be reached.
   *
   * `refuse` (default) is the only mode that upholds the DSH-DB guarantee: the
   * mutation is rejected with an error rather than applied unprotected.
   * `observe-only` still refuses; the field exists so a deployment has to state
   * its intent explicitly rather than inherit one by accident.
   */
  onUnavailable?: 'refuse'
  /**
   * Workspace root reported to the daemon. Defaults to the provider's configured
   * `cwd`, which is the same directory the tools resolve relative paths against.
   */
  workspaceRoot?: string
}

/** Resolved adapter configuration. */
type ResolvedConfig = Config
/** Raised when the vault is not configured for this provider instance. */
export class AdapterMisconfigured extends Error {}

/**
 * The protection-aware provider.
 *
 * One instance per `ctx.fs` registration; the client is owned per instance so the
 * plugin's fiber disposal also drops the connection.
 */
export class DshDbFileSystem extends SandboxedFileSystem {
  /** Injected by the runtime; `sandboxPolicy` comes from the base class. */
  static override inject = ['sandboxPolicy']

  private readonly db: DshDbClient
  private readonly workspaceRoot: string
  /** Guards against a re-entrant Protect on the same target within one call. */
  private readonly inFlight = new Set<string>()

  constructor(ctx: Context, config: SandboxedConfig & Config) {
    if (typeof config.vault !== 'string' || config.vault.trim().length === 0) {
      throw new AdapterMisconfigured(
        'dsh-db: the fs adapter requires a `vault` path; refusing to start without one',
      )
    }
    // The Loader normally applies the base Config schema, which defaults these.
    // A direct (non-Loader) construction — as in tests and embedding — bypasses
    // that, so supply the same defaults here rather than letting the base class
    // reject an unset value.
    const withDefaults = {
      cwd: process.cwd(),
      ...config,
      diffBasisMaxBytes: config.diffBasisMaxBytes ?? 10 * 1024 * 1024,
    }
    super(ctx, withDefaults)
    this.db = new DshDbClient(config.vault)
    this.workspaceRoot = config.workspaceRoot ?? config.cwd ?? process.cwd()
  }

  /**
   * Run `mutation` under one DSH-DB transaction.
   *
   * The ordering is the whole guarantee: `prepare` returns only after the daemon
   * has durably stored and verified the pre-image and written `PREPARED`. Only
   * then is the provider's own mutation invoked. A failure at any point before
   * that returns throws and the file is untouched.
   */
  private async protect<T>(
    verb: 'create' | 'update' | 'edit' | 'patch' | 'delete',
    displayPath: string,
    intended: Uint8Array | undefined,
    signal: AbortSignal | undefined,
    mutation: () => Promise<T>,
  ): Promise<T> {
    if (this.inFlight.has(displayPath)) {
      // A nested Protect for the same path would double-record the pre-image.
      throw new FsError(
        `dsh-db: refusing a re-entrant protect for "${displayPath}"`,
        'FS_IO_ERROR',
      )
    }
    this.inFlight.add(displayPath)
    let decision: ProtectDecision
    try {
      decision = await this.db.prepare({
        workspaceRoot: this.workspaceRoot,
        path: displayPath,
        verb,
        intended,
      })
    } catch (error: unknown) {
      // Fail closed. Never apply the mutation when protection did not happen.
      const detail = error instanceof Error ? error.message : String(error)
      throw new FsError(
        `dsh-db: refusing to modify "${displayPath}" because it could not be protected: ${detail}`,
        classifyPrepareFailure(detail),
        { cause: error },
      )
    }

    try {
      const result = await mutation()
      await this.db.apply({ txnId: decision.txnId, ok: true })
      return result
    } catch (error: unknown) {
      // Report the failure so the daemon can inspect the file and decide between
      // ABORTED (unchanged) and RECOVERY_REQUIRED (changed then failed).
      try {
        await this.db.apply({
          txnId: decision.txnId,
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        })
      } catch {
        // The apply report is best-effort; the daemon's startup recovery will
        // resolve the transaction from the PREPARED record regardless.
      }
      throw error
    } finally {
      this.inFlight.delete(displayPath)
    }
  }

  /**
   * Resolve the DSH-DB verb for a full-file write.
   *
   * An intent supplied by the policy layer is authoritative and needs no probe:
   * `createIfAbsent` means the writer believes the target is absent and the
   * provider will enforce that, while `replaceIfVersion` pins an observed
   * version, which only an existing file can have.
   *
   * Without an intent the verb must reflect the target's actual state. Assuming
   * `update` unconditionally made every create fail closed, because the core
   * rejects an update against an absent file. A target that is present but is
   * not a regular file stays `update` on purpose: the provider already reports
   * `FS_NOT_REGULAR_FILE` for it, and this layer must not invent a create.
   *
   * Only the stat's absence is read as absent. A failing stat propagates, so an
   * unreadable target is never mistaken for a missing one. The gap between this
   * probe and publication is not closed here — the provider's guarded
   * `writeTarget` re-probes and the core re-observes during `prepare`, so a
   * change in that gap fails closed rather than writing silently.
   */
  private async resolveWriteVerb(
    target: FsTarget,
    expected: FsWriteIntent | undefined,
  ): Promise<'create' | 'update'> {
    if (expected?.kind === 'createIfAbsent') return 'create'
    if (expected?.kind === 'replaceIfVersion') return 'update'
    return (await this.stat(target)) === undefined ? 'create' : 'update'
  }

  override async writeText(
    target: FsTarget,
    content: string,
    expected?: FsWriteIntent,
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy,
  ): Promise<FsWriteOutcome> {
    const verb = await this.resolveWriteVerb(target, expected)
    const bytes = new TextEncoder().encode(content)
    return this.protect(verb, this.processPath(target), bytes, signal, () =>
      Reflect.apply(SandboxedFileSystem.prototype.writeText, this, [
        target,
        content,
        expected,
        signal,
        sandboxPolicy,
      ]) as Promise<FsWriteOutcome>)
  }

  override async editText(
    target: FsTarget,
    edit: FsEditRequest,
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy,
  ) {
    return this.protect('edit', this.processPath(target), undefined, signal, () =>
      Reflect.apply(SandboxedFileSystem.prototype.editText, this, [
        target,
        edit,
        expected,
        signal,
        sandboxPolicy,
      ]))
  }

  override async patchText(
    target: FsTarget,
    hunks: readonly PatchHunk[],
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy,
  ) {
    return this.protect('patch', this.processPath(target), undefined, signal, () =>
      Reflect.apply(SandboxedFileSystem.prototype.patchText, this, [
        target,
        hunks,
        expected,
        signal,
        sandboxPolicy,
      ]))
  }

  override async deleteFile(
    target: FsTarget,
    expected?: { version: FsVersion },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy,
  ): Promise<FsDeleteOutcome> {
    return this.protect('delete', this.processPath(target), undefined, signal, () =>
      Reflect.apply(SandboxedFileSystem.prototype.deleteFile, this, [
        target,
        expected,
        signal,
        sandboxPolicy,
      ]) as Promise<FsDeleteOutcome>)
  }

  override async moveFile(
    source: FsTarget,
    destination: FsTarget,
    options: {
      hunks?: readonly PatchHunk[]
      expectedSource?: { version: FsVersion }
      expectedDestination?: FsWriteIntent
    },
    signal?: AbortSignal,
    sandboxPolicy?: SandboxExecutionPolicy,
  ): Promise<FsMoveOutcome> {
    // The official move publishes the destination and then removes the source,
    // and it is not one atomic step. DSH-DB protects only the SOURCE pre-image
    // here, so a crash mid-move leaves the source recoverable but the destination
    // is not covered. That limitation is recorded in the G1-B security report and
    // is why `move` is reported as partially protected rather than protected.
    // G1-C3 WP-03: protect BOTH sides of the move.
    //
    // The official move publishes the destination and then removes the source, in
    // two steps. Protecting only the source left the destination's previous content
    // unrecoverable: a move onto an existing file destroyed it with no pre-image.
    //
    // Order matters:
    //   1. capture the DESTINATION pre-image first (the file about to be replaced);
    //   2. capture the SOURCE pre-image;
    //   3. only then perform the move.
    //
    // The destination is protected as a `create`: its prepare REQUIRES the target to
    // be absent, so a move onto an existing file is refused by the core before
    // anything is touched. Protecting it as an `update` (the previous behaviour)
    // inverted both directions — an ordinary move onto a free path failed because
    // the core expected a present file, while a move onto an existing file was
    // allowed and silently replaced it.
    //
    // Refusing to overwrite is the agreed product contract. Overwriting is not
    // reachable through this path; if it is ever wanted it must be a separate,
    // explicitly authorised operation.
    const destinationPath = this.processPath(destination)
    const sourcePath = this.processPath(source)
    return this.protectTargetsInOrder(
      [
        { verb: 'create', displayPath: destinationPath },
        { verb: 'delete', displayPath: sourcePath },
      ],
      signal,
      () =>
        Reflect.apply(SandboxedFileSystem.prototype.moveFile, this, [
          source,
          destination,
          options,
          signal,
          sandboxPolicy,
        ]) as Promise<FsMoveOutcome>,
    )
  }

  /**
   * Prepare several targets under one mutation, then commit them.
   *
   * Each target gets its own transaction (the daemon has no cross-transaction
   * commit today), so this is ordered multi-target protection, not a distributed
   * transaction. What it guarantees: by the time the mutation runs, every listed
   * target's pre-image has been durably recorded, so any of them can be restored.
   * What it does not guarantee: that the later commits all succeed — a failure
   * mid-sequence leaves earlier commits applied, which the G1-C3 apply_patch
   * report documents as the residual gap shared with the upstream patch engine.
   */
  private async protectTargetsInOrder<T>(
    targets: readonly { verb: 'create' | 'update' | 'edit' | 'patch' | 'delete'; displayPath: string }[],
    signal: AbortSignal | undefined,
    mutation: () => Promise<T>,
  ): Promise<T> {
    for (const target of targets) {
      if (this.inFlight.has(target.displayPath)) {
        throw new FsError(
          `dsh-db: refusing a re-entrant protect for "${target.displayPath}"`,
          'FS_IO_ERROR',
        )
      }
    }
    const prepared: { txnId: string; displayPath: string }[] = []
    const cleanUp = async (): Promise<void> => {
      for (const entry of prepared.reverse()) {
        try {
          await this.db.abort(entry.txnId)
        } catch {
          // Aborting is best-effort; the transaction stays PREPARED and startup
          // recovery will resolve it. Never mask the original failure.
        }
        this.inFlight.delete(entry.displayPath)
      }
    }

    try {
      for (const target of targets) {
        this.inFlight.add(target.displayPath)
        let decision
        try {
          decision = await this.db.prepare({
            workspaceRoot: this.workspaceRoot,
            path: target.displayPath,
            verb: target.verb,
          })
        } catch (error: unknown) {
          // `prepared` cannot release this path — it is only recorded on success —
          // so drop the marker here. Otherwise a refused prepare (for example a move
          // onto an occupied destination) would pin the path in `inFlight` and every
          // later operation on it would fail as a spurious re-entrant protect.
          this.inFlight.delete(target.displayPath)
          throw error
        }
        prepared.push({ txnId: decision.txnId, displayPath: target.displayPath })
      }
      const result = await mutation()
      for (const entry of prepared) {
        try {
          await this.db.apply({ txnId: entry.txnId, ok: true })
        } catch (error: unknown) {
          const detail = error instanceof Error ? error.message : String(error)
          throw new FsError(
            `dsh-db: the file move happened but transaction ${entry.txnId} for ` +
              `"${entry.displayPath}" did not commit: ${detail}. ` +
              `The pre-image is recorded; run recovery to resolve it.`,
            'FS_IO_ERROR',
          )
        }
      }
      return result
    } catch (error: unknown) {
      const detail = error instanceof Error ? error.message : String(error)
      await cleanUp()
      throw error
    } finally {
      for (const entry of prepared) this.inFlight.delete(entry.displayPath)
    }
  }

  /** Close the daemon connection when the fiber unloads. */
  async dispose(): Promise<void> {
    await this.db.close()
  }
}

export { DshDbUnavailableError }
export type { ProtectDecision } from './client.ts'
export default DshDbFileSystem
