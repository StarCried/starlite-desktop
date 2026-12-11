import type { ModelHitMask } from "./vendor-types.js";

export interface NativeHitMask extends Omit<ModelHitMask, "bits"> { bits: number[] }

function sameMask(a: ModelHitMask, b: ModelHitMask): boolean {
  if (
    a.width !== b.width ||
    a.height !== b.height ||
    a.left !== b.left ||
    a.top !== b.top ||
    a.displayWidth !== b.displayWidth ||
    a.displayHeight !== b.displayHeight ||
    a.viewportWidth !== b.viewportWidth ||
    a.viewportHeight !== b.viewportHeight ||
    a.bits.length !== b.bits.length
  ) {
    return false;
  }
  for (let i = 0; i < a.bits.length; i += 1) {
    if (a.bits[i] !== b.bits[i]) return false;
  }
  return true;
}

/** Coalesce frames without allowing a late native update to restore an old model. */
export class InteractionMaskBridge {
  #mask: ModelHitMask | undefined;
  #pending: ModelHitMask | undefined;
  #hasPending = false;
  #sending = false;
  #lastSent: ModelHitMask | null | undefined;
  #revision = 0;
  readonly #waiters=new Set<()=>void>();
  constructor(
    readonly send: (mask: NativeHitMask | null) => Promise<unknown>,
    readonly onFailure: () => void,
  ) {}
  update(mask: ModelHitMask | undefined): void {
    this.#mask = mask;
    if (!this.#sending && !this.#hasPending && this.#matchesLastSent(mask)) return;
    this.#pending = mask;
    this.#hasPending = true;
    void this.#flush();
  }
  /** Wait for the current and any coalesced newer coverage to reach native. */
  ready():Promise<void> {
    return this.#sending||this.#hasPending?new Promise(resolve=>this.#waiters.add(resolve)):Promise.resolve();
  }
  /** The VRM portrait and canvas keep fixed CSS bounds when only the native
   * surface changes. Reuse its alpha coverage while paused, updating only the
   * full-window coordinate space; never revive invalidated model coverage. */
  resizeFixedViewport(width: number, height: number): void {
    const mask = this.#mask;
    if (!mask || !Number.isFinite(width) || !Number.isFinite(height)
      || width <= 0 || height <= 0 || width > 16384 || height > 16384
      || width === mask.viewportWidth && height === mask.viewportHeight) return;
    this.update({...mask,viewportWidth:width,viewportHeight:height});
  }
  /** Native viewport resizing clears its coverage while preserving an active drag. */
  invalidateForViewport(): void {
    this.#revision += 1;
    this.#mask = undefined;
    this.#pending = undefined;
    this.#hasPending = false;
    this.#lastSent = undefined;
  }
  hitTest(x: number, y: number): boolean {
    const mask = this.#mask;
    if (!mask || !Number.isFinite(x) || !Number.isFinite(y)) return false;
    const u = (x - mask.left) / mask.displayWidth;
    const v = (y - mask.top) / mask.displayHeight;
    if (u < 0 || u >= 1 || v < 0 || v >= 1) return false;
    const pixel = Math.floor(v * mask.height) * mask.width + Math.floor(u * mask.width);
    return Boolean(mask.bits[pixel >> 3]! & (1 << (pixel & 7)));
  }
  #matchesLastSent(mask: ModelHitMask | undefined): boolean {
    if (this.#lastSent === undefined) return false;
    if (mask === undefined) return this.#lastSent === null;
    return this.#lastSent !== null && sameMask(this.#lastSent, mask);
  }
  async #flush(): Promise<void> {
    if (this.#sending) return;
    this.#sending = true;
    try {
      while (this.#hasPending) {
        const mask = this.#pending;
        this.#hasPending = false;
        if (this.#matchesLastSent(mask)) continue;
        const revision = this.#revision;
        const snapshot = mask ? { ...mask, bits: new Uint8Array(mask.bits) } : null;
        await this.send(snapshot ? { ...snapshot, bits: Array.from(snapshot.bits) } : null);
        if (this.#revision === revision) this.#lastSent = snapshot;
      }
    } catch {
      this.#revision += 1;
      this.#mask = undefined;
      this.#pending = undefined;
      this.#hasPending = false;
      this.#lastSent = undefined;
      this.onFailure();
    } finally {
      this.#sending = false;
      for(const resolve of this.#waiters)resolve();
      this.#waiters.clear();
    }
  }
}
