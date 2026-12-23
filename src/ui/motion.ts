/**
 * Miuix-style touch feedback and glass morph transitions.
 * Press: sink scale + soft light spot at the pointer (MiuixIndication / InteractiveHighlight values).
 * Sound/haptic: AndroidBridge.touchFeedback(sound, haptic) on device, a WebAudio drop fallback in the browser.
 * The in-app settings dialog can turn motion, sound and haptics off at runtime.
 */

export type MorphOrigin = 'center' | 'top' | 'top-left' | 'top-right' | 'bottom';

const PRESS_SELECTOR = 'button:not(:disabled), a.btn, a.repo-link';
const TOUCH_THROTTLE_MS = 45;
const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

interface TouchFeedbackBridge {
  touchFeedback?: (sound: boolean, haptic: boolean) => void;
}

let motionEnabled = true;
let touchSoundEnabled = true;
let touchHapticsEnabled = true;

/** Global motion switch from the settings dialog; also respected by morphIn. */
export function setMotionEnabled(enabled: boolean): void {
  motionEnabled = enabled;
}

export function isMotionEnabled(): boolean {
  return motionEnabled;
}

/** Separate sound and haptic switches for touch feedback. */
export function setTouchFeedbackOptions(options: { sound: boolean; haptics: boolean }): void {
  touchSoundEnabled = options.sound;
  touchHapticsEnabled = options.haptics;
}

/** Compact surfaces sink to 0.94; larger surfaces sink less (Miuix PressFeedback, 160 px reference side). */
export function sinkScaleFor(width: number, height: number): number {
  const side = Math.max(width, height);
  if (!Number.isFinite(side) || side <= 0) return 1;
  const ratio = Math.max(1, side / 160);
  return 1 - 0.06 * (2 / (1 + ratio));
}

export function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined'
    && typeof window.matchMedia === 'function'
    && window.matchMedia(REDUCED_MOTION_QUERY).matches;
}

function closestPressTarget(target: EventTarget | null): HTMLElement | null {
  if (!(target instanceof Element)) return null;
  const el = target.closest<HTMLElement>(PRESS_SELECTOR);
  if (!el || el.getAttribute('aria-disabled') === 'true') return null;
  return el;
}

/** Adds the sink / light-spot state to the control under each primary pointer press. */
export function installPressFeedback(doc: Document = document): () => void {
  let active: { el: HTMLElement; pointerId: number } | null = null;

  const release = (): void => {
    if (!active) return;
    active.el.classList.remove('sink-pressed');
    active = null;
  };

  const onDown = (event: PointerEvent): void => {
    if (!motionEnabled || !event.isPrimary || event.button !== 0) return;
    const el = closestPressTarget(event.target);
    if (!el) return;
    release();
    const rect = el.getBoundingClientRect();
    el.classList.add('sinkable');
    el.style.setProperty('--sink-scale', sinkScaleFor(rect.width, rect.height).toFixed(4));
    el.style.setProperty('--press-x', `${Math.min(rect.width, Math.max(0, event.clientX - rect.left)).toFixed(1)}px`);
    el.style.setProperty('--press-y', `${Math.min(rect.height, Math.max(0, event.clientY - rect.top)).toFixed(1)}px`);
    // Flush the resting style once so a quick tap paints the pressed frame, not only the release.
    void el.offsetWidth;
    el.classList.add('sink-pressed');
    active = { el, pointerId: event.pointerId };
  };

  const onMove = (event: PointerEvent): void => {
    if (!active || event.pointerId !== active.pointerId || event.pointerType !== 'mouse') return;
    const rect = active.el.getBoundingClientRect();
    const outside = event.clientX < rect.left || event.clientX > rect.right
      || event.clientY < rect.top || event.clientY > rect.bottom;
    if (outside) release();
  };

  const onEnd = (event: PointerEvent): void => {
    if (active && event.pointerId === active.pointerId) release();
  };

  const onBlur = (): void => release();

  doc.addEventListener('pointerdown', onDown, { passive: true });
  doc.addEventListener('pointermove', onMove, { passive: true });
  doc.addEventListener('pointerup', onEnd, { passive: true });
  doc.addEventListener('pointercancel', onEnd, { passive: true });
  window.addEventListener('blur', onBlur);
  return () => {
    release();
    doc.removeEventListener('pointerdown', onDown);
    doc.removeEventListener('pointermove', onMove);
    doc.removeEventListener('pointerup', onEnd);
    doc.removeEventListener('pointercancel', onEnd);
    window.removeEventListener('blur', onBlur);
  };
}

let audioContext: AudioContext | null = null;

/** Original synthesized water-drop touch sound (WebAudio) used when the native bridge is absent. */
export function playSynthDrop(): boolean {
  if (typeof window === 'undefined' || typeof window.AudioContext !== 'function') return false;
  try {
    audioContext ??= new AudioContext();
    const ctx = audioContext;
    if (ctx.state === 'suspended') void ctx.resume();
    const start = ctx.currentTime + 0.004;

    const master = ctx.createGain();
    master.gain.value = 0.85;
    master.connect(ctx.destination);

    // Bubble body: pitch rises quickly while the envelope decays — the "bloop" of a drop.
    const body = ctx.createOscillator();
    body.type = 'sine';
    body.frequency.setValueAtTime(700, start);
    body.frequency.exponentialRampToValueAtTime(1760, start + 0.06);
    const bodyGain = ctx.createGain();
    bodyGain.gain.setValueAtTime(0.0001, start);
    bodyGain.gain.exponentialRampToValueAtTime(0.2, start + 0.004);
    bodyGain.gain.exponentialRampToValueAtTime(0.0001, start + 0.17);
    body.connect(bodyGain).connect(master);
    body.start(start);
    body.stop(start + 0.18);

    // Octave partial for the wet shimmer.
    const shimmer = ctx.createOscillator();
    shimmer.type = 'sine';
    shimmer.frequency.setValueAtTime(1400, start);
    shimmer.frequency.exponentialRampToValueAtTime(3520, start + 0.055);
    const shimmerGain = ctx.createGain();
    shimmerGain.gain.setValueAtTime(0.0001, start);
    shimmerGain.gain.exponentialRampToValueAtTime(0.05, start + 0.003);
    shimmerGain.gain.exponentialRampToValueAtTime(0.0001, start + 0.08);
    shimmer.connect(shimmerGain).connect(master);
    shimmer.start(start);
    shimmer.stop(start + 0.09);

    // Tiny surface tick at the impact.
    const tick = ctx.createOscillator();
    tick.type = 'triangle';
    tick.frequency.setValueAtTime(3400, start);
    const tickGain = ctx.createGain();
    tickGain.gain.setValueAtTime(0.0001, start);
    tickGain.gain.exponentialRampToValueAtTime(0.05, start + 0.002);
    tickGain.gain.exponentialRampToValueAtTime(0.0001, start + 0.014);
    tick.connect(tickGain).connect(master);
    tick.start(start);
    tick.stop(start + 0.02);
    return true;
  } catch (error) {
    console.warn('[SmaliAtlas] Could not play the touch sound', error);
    return false;
  }
}

/** Plays the drop sound + light haptic for clicks on controls (native bridge first, synth fallback). */
export function installTouchFeedback(doc: Document = document): () => void {
  let lastAt = 0;

  const onClick = (event: MouseEvent): void => {
    if (!touchSoundEnabled && !touchHapticsEnabled) return;
    if (!closestPressTarget(event.target)) return;
    const now = performance.now();
    if (now - lastAt < TOUCH_THROTTLE_MS) return;
    lastAt = now;
    const bridge = (window as typeof window & { AndroidBridge?: TouchFeedbackBridge }).AndroidBridge;
    if (typeof bridge?.touchFeedback === 'function') {
      try {
        bridge.touchFeedback(touchSoundEnabled, touchHapticsEnabled);
        return;
      } catch (error) {
        console.warn('[SmaliAtlas] Native touch feedback failed', error);
      }
    }
    if (touchSoundEnabled) playSynthDrop();
  };

  doc.addEventListener('click', onClick);
  return () => doc.removeEventListener('click', onClick);
}

const ORIGIN_CSS: Record<MorphOrigin, string> = {
  center: 'center',
  top: 'top center',
  'top-left': 'top left',
  'top-right': 'top right',
  bottom: 'center bottom',
};

interface RectLike {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

function originPoint(rect: RectLike, origin: MorphOrigin): { x: number; y: number } {
  const cx = rect.left + rect.width / 2;
  const cy = rect.top + rect.height / 2;
  switch (origin) {
    case 'top-left': return { x: rect.left, y: rect.top };
    case 'top-right': return { x: rect.right, y: rect.top };
    case 'top': return { x: cx, y: rect.top };
    case 'bottom': return { x: cx, y: rect.bottom };
    default: return { x: cx, y: cy };
  }
}

/**
 * Glass morph: the popup grows out of the control that opened it (or scales in from its
 * own center when no anchor rect is available), fading in from blur.
 */
export function morphIn(
  el: HTMLElement,
  anchor: DOMRect | null,
  options: { origin?: MorphOrigin; durationMs?: number } = {},
): void {
  if (!motionEnabled || prefersReducedMotion()) return;
  const origin = options.origin ?? 'center';
  const duration = options.durationMs ?? 340;
  const rect = el.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return;

  let fromTransform: string;
  if (anchor && anchor.width > 0 && anchor.height > 0) {
    const target = originPoint(rect, origin);
    const source = originPoint(anchor, origin);
    const dx = source.x - target.x;
    const dy = source.y - target.y;
    const scaleX = Math.min(1, Math.max(0.18, anchor.width / rect.width));
    const scaleY = Math.min(1, Math.max(0.18, anchor.height / rect.height));
    fromTransform = `translate(${dx.toFixed(2)}px, ${dy.toFixed(2)}px) scale(${scaleX.toFixed(4)}, ${scaleY.toFixed(4)})`;
  } else if (origin === 'center') {
    fromTransform = 'translateY(10px) scale(0.9)';
  } else {
    fromTransform = 'translateY(-10px) scale(0.94)';
  }

  if (typeof el.animate === 'function') {
    el.style.transformOrigin = ORIGIN_CSS[origin];
    el.animate(
      [
        { transform: fromTransform, opacity: 0, filter: 'blur(10px)' },
        { transform: 'translate(0px, 0px) scale(1, 1)', opacity: 1, filter: 'blur(0px)' },
      ],
      { duration, easing: 'cubic-bezier(0.2, 0.9, 0.24, 1)', fill: 'backwards' },
    );
    return;
  }
  el.classList.add('glass-pop-in');
  window.setTimeout(() => el.classList.remove('glass-pop-in'), duration + 40);
}
