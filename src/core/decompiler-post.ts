/**
 * Post-passes for the heuristic pseudo-Java decompiler.
 * They work on rendered raw lines (with link markers) before links are expanded:
 * - fold straight-line StringBuilder append chains into string concatenation
 * - inline single-use temporary variables
 * - fold "x = x op y" into augmented assignments and x++/x--
 * - flatten "} else { if (...) { ... } }" into "} else if (...) {"
 * - merge consecutive guarded jumps to the same label (if-a goto L; if-b goto L -> if (a || b) goto L)
 * - recover boolean literals and conditions in methods returning Z
 */

const M_OPEN = '\u0001';
const M_MID = '\u0002';
const M_CLOSE = '\u0003';
const OPAQUE = '\u0004';

/** Regex fragment for a method name that may be wrapped in a link marker. */
function linkedName(name: string): string {
  return `(?:${name}|${M_OPEN}[^${M_MID}]*${M_MID}${name}${M_CLOSE})`;
}

const APPEND_NAME = linkedName('append');
const TOSTRING_NAME = linkedName('toString');
const START_BUILDER_RE = new RegExp(
  `^([vp]\\d+) = (?:new (?:StringBuilder|StringBuffer)|${M_OPEN}[^${M_MID}]*${M_MID}new (?:StringBuilder|StringBuffer)${M_CLOSE})\\(\\);$`,
);
const APPEND_RE = new RegExp(`^([vp]\\d+)\\.${APPEND_NAME}\\((.+)\\);$`);
const APPEND_ALIAS_RE = new RegExp(`^([vp]\\d+) = ([vp]\\d+)\\.${APPEND_NAME}\\((.+)\\);$`);
const RETURN_TOSTRING_RE = new RegExp(`^return ([vp]\\d+)\\.${TOSTRING_NAME}\\(\\);$`);
const ASSIGN_TOSTRING_RE = new RegExp(`^([vp]\\d+) = ([vp]\\d+)\\.${TOSTRING_NAME}\\(\\);$`);

export type PostKind = 'code' | 'comment' | 'label';

export interface PostLine {
  text: string;
  depth: number;
  kind: PostKind;
}

function isIdentChar(ch: string): boolean {
  return /[A-Za-z0-9_$]/.test(ch);
}

/** Replaces every link marker span with OPAQUE characters, keeping string length/indices. */
export function maskLinks(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    if (text[i] === M_OPEN) {
      const close = text.indexOf(M_CLOSE, i + 1);
      const end = close >= 0 ? close + 1 : text.length;
      out += OPAQUE.repeat(end - i);
      i = end;
    } else {
      out += text[i];
      i += 1;
    }
  }
  return out;
}

/** Same as maskLinks, but every link span becomes a single OPAQUE character. */
function compactMask(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    if (text[i] === M_OPEN) {
      const close = text.indexOf(M_CLOSE, i + 1);
      const end = close >= 0 ? close + 1 : text.length;
      out += OPAQUE;
      i = end;
    } else {
      out += text[i];
      i += 1;
    }
  }
  return out;
}

/** Finds whole-identifier occurrences outside link markers (indices match the raw text). */
export function identifierOccurrences(masked: string, name: string): number[] {
  const out: number[] = [];
  if (name.length === 0) return out;
  let from = 0;
  while (from <= masked.length) {
    const idx = masked.indexOf(name, from);
    if (idx < 0) break;
    const before = idx > 0 ? masked[idx - 1] : '';
    const afterIdx = idx + name.length;
    const after = afterIdx < masked.length ? masked[afterIdx] : '';
    if ((before === '' || !isIdentChar(before)) && (after === '' || !isIdentChar(after))) {
      out.push(idx);
    }
    from = idx + name.length;
  }
  return out;
}

function findMatchingClose(s: string, openIdx: number, open: string, close: string): number {
  let depth = 0;
  let i = openIdx;
  while (i < s.length) {
    const c = s[i];
    if (c === '"') {
      i += 1;
      while (i < s.length) {
        if (s[i] === '\\') { i += 2; continue; }
        if (s[i] === '"') { i += 1; break; }
        i += 1;
      }
      continue;
    }
    if (c === open) depth += 1;
    else if (c === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

function isOuterParenthesized(raw: string): boolean {
  const s = compactMask(raw.trim());
  if (!s.startsWith('(')) return false;
  return findMatchingClose(s, 0, '(', ')') === s.length - 1;
}

/** True for a trailing string literal: `"..."` consuming the whole expression. */
function isWholeStringLiteral(raw: string): boolean {
  const s = compactMask(raw.trim());
  if (!s.startsWith('"')) return false;
  let i = 1;
  while (i < s.length) {
    if (s[i] === '\\') { i += 2; continue; }
    if (s[i] === '"') return i === s.length - 1;
    i += 1;
  }
  return false;
}

/** An atom followed only by field/member/call/index postfix operations. */
function isSimpleExpression(raw: string): boolean {
  const s = compactMask(raw.trim());
  if (s.length === 0) return false;
  let i = 0;
  if (s[i] === OPAQUE) {
    i += 1;
  } else if (s[i] === '"') {
    i += 1;
    let closed = false;
    while (i < s.length) {
      if (s[i] === '\\') { i += 2; continue; }
      if (s[i] === '"') { i += 1; closed = true; break; }
      i += 1;
    }
    if (!closed) return false;
  } else if (/[0-9]/.test(s[i])) {
    const m = /^(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)[fFlLdD]?/.exec(s.slice(i));
    if (!m) return false;
    i += m[0].length;
  } else if (/[A-Za-z_$]/.test(s[i])) {
    const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(s.slice(i));
    if (!m) return false;
    if (m[0] === 'new' || m[0] === 'instanceof') return false;
    i += m[0].length;
  } else {
    return false;
  }
  while (i < s.length) {
    const c = s[i];
    if (c === '.') {
      i += 1;
      if (s[i] === OPAQUE) {
        i += 1;
      } else {
        const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(s.slice(i));
        if (!m) return false;
        i += m[0].length;
      }
    } else if (c === '(') {
      const close = findMatchingClose(s, i, '(', ')');
      if (close < 0) return false;
      i = close + 1;
    } else if (c === '[') {
      const close = findMatchingClose(s, i, '[', ']');
      if (close < 0) return false;
      i = close + 1;
    } else {
      return false;
    }
  }
  return true;
}

function wrapOperand(raw: string): string {
  const t = raw.trim();
  if (t.length === 0) return '""';
  if (isWholeStringLiteral(t) || isSimpleExpression(t) || isOuterParenthesized(t)) return t;
  return `(${t})`;
}

function singleVar(raw: string): string | null {
  const t = raw.trim();
  return /^[vp]\d+$/.test(t) ? t : null;
}

interface PendingArg {
  raw: string;
  varRef: string | null;
}

function foldStringBuildersOnce(lines: PostLine[]): { lines: PostLine[]; changed: boolean } {
  const remove = new Set<number>();
  const replace = new Map<number, string>();
  let changed = false;

  for (let i = 0; i < lines.length; i++) {
    if (remove.has(i) || replace.has(i)) continue;
    const start = lines[i];
    if (start.kind !== 'code') continue;
    const mStart = START_BUILDER_RE.exec(start.text);
    if (!mStart) continue;
    const depth = start.depth;
    const aliases = new Set<string>([mStart[1]]);
    const args: PendingArg[] = [];
    const chainLines: number[] = [i];
    let endIdx = -1;
    let endKind: 'return' | 'assign' | null = null;
    let endTarget = '';

    for (let j = i + 1; j < lines.length; j++) {
      const ln = lines[j];
      if (ln.kind !== 'code' || ln.depth !== depth) break;
      const t = ln.text;
      const mAppend = APPEND_RE.exec(t);
      if (mAppend && aliases.has(mAppend[1])) {
        const raw = mAppend[2];
        args.push({ raw, varRef: singleVar(raw) });
        chainLines.push(j);
        continue;
      }
      const mAlias = APPEND_ALIAS_RE.exec(t);
      if (mAlias && aliases.has(mAlias[2])) {
        const raw = mAlias[3];
        args.push({ raw, varRef: singleVar(raw) });
        aliases.add(mAlias[1]);
        chainLines.push(j);
        continue;
      }
      const mRet = RETURN_TOSTRING_RE.exec(t);
      if (mRet && aliases.has(mRet[1])) {
        endIdx = j;
        endKind = 'return';
        break;
      }
      const mAssign = ASSIGN_TOSTRING_RE.exec(t);
      if (mAssign && aliases.has(mAssign[2])) {
        endIdx = j;
        endKind = 'assign';
        endTarget = mAssign[1];
        break;
      }
      break;
    }
    if (endIdx < 0 || endKind === null) continue;

    // Simple definitions directly before the chain (same depth, straight-line only).
    const defs = new Map<string, { index: number; expr: string }>();
    for (let k = i - 1; k >= 0 && k >= i - 16; k--) {
      if (remove.has(k) || replace.has(k)) break;
      const pl = lines[k];
      if (pl.kind !== 'code' || pl.depth !== depth) break;
      const mDef = /^([vp]\d+) = (.+);$/.exec(pl.text);
      if (!mDef) break;
      if (!defs.has(mDef[1])) defs.set(mDef[1], { index: k, expr: mDef[2] });
    }

    const consumed = new Set<number>([...chainLines, endIdx]);
    const resolvedCache = new Map<string, string>();
    const resolveArg = (arg: PendingArg): string => {
      if (!arg.varRef) return arg.raw;
      const cached = resolvedCache.get(arg.varRef);
      if (cached !== undefined) return cached;
      const def = defs.get(arg.varRef);
      if (!def || consumed.has(def.index)) return arg.raw;
      if (remove.has(def.index)) return arg.raw;
      let usedElsewhere = false;
      for (let q = 0; q < lines.length; q++) {
        if (consumed.has(q) || q === def.index || remove.has(q)) continue;
        const text = replace.get(q) ?? lines[q].text;
        if (identifierOccurrences(maskLinks(text), arg.varRef).length > 0) {
          usedElsewhere = true;
          break;
        }
      }
      if (usedElsewhere) return arg.raw;
      if (identifierOccurrences(maskLinks(def.expr), arg.varRef).length > 0) return arg.raw;
      remove.add(def.index);
      resolvedCache.set(arg.varRef, def.expr);
      return def.expr;
    };

    const resolved = args.map(resolveArg);
    const hasString = resolved.some((a) => isWholeStringLiteral(a));
    const pieces = resolved.map(wrapOperand);
    if (!hasString) pieces.unshift('""');
    const concat = pieces.length > 0 ? pieces.join(' + ') : '""';

    for (const idx of chainLines) remove.add(idx);
    replace.set(endIdx, endKind === 'return' ? `return ${concat};` : `${endTarget} = ${concat};`);
    changed = true;
  }

  if (!changed) return { lines, changed: false };
  const next: PostLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (remove.has(i)) continue;
    const replacement = replace.get(i);
    next.push(replacement !== undefined ? { ...lines[i], text: replacement } : lines[i]);
  }
  return { lines: next, changed: true };
}

/** Folds straight-line `new StringBuilder()` append chains into string concatenation. */
export function foldStringBuilders(lines: PostLine[]): PostLine[] {
  let current = lines;
  for (let pass = 0; pass < 4; pass++) {
    const res = foldStringBuildersOnce(current);
    if (!res.changed) break;
    current = res.lines;
  }
  return current;
}

function inlineSingleUseOnce(lines: PostLine[]): { lines: PostLine[]; changed: boolean } {
  for (let i = 0; i + 1 < lines.length; i++) {
    const a = lines[i];
    const b = lines[i + 1];
    if (a.kind !== 'code' || b.kind !== 'code' || a.depth !== b.depth) continue;
    const mA = /^([vp]\d+) = (.+);$/.exec(a.text);
    if (!mA) continue;
    const name = mA[1];
    if (!/^v\d+$/.test(name)) continue;
    const expr = mA[2];
    if (identifierOccurrences(maskLinks(expr), name).length > 0) continue;
    const bMask = maskLinks(b.text);
    const occ = identifierOccurrences(bMask, name);
    const selfAssign = new RegExp(`^${name} = `).test(b.text);
    let useIndex: number;
    if (selfAssign) {
      if (occ.length !== 2 || occ[0] !== 0) continue;
      useIndex = occ[1];
    } else {
      if (occ.length !== 1) continue;
      let elsewhere = false;
      for (let j = 0; j < lines.length; j++) {
        if (j === i || j === i + 1) continue;
        if (identifierOccurrences(maskLinks(lines[j].text), name).length > 0) {
          elsewhere = true;
          break;
        }
      }
      if (elsewhere) continue;
      useIndex = occ[0];
    }
    const trimmed = expr.trim();
    const replacement = isWholeStringLiteral(trimmed) || isSimpleExpression(trimmed) || isOuterParenthesized(trimmed)
      ? trimmed
      : `(${trimmed})`;
    const newB = `${b.text.slice(0, useIndex)}${replacement}${b.text.slice(useIndex + name.length)}`;
    const next = [...lines.slice(0, i), { ...b, text: newB }, ...lines.slice(i + 2)];
    return { lines: next, changed: true };
  }
  return { lines, changed: false };
}

/** Inlines single-use temporary assignments into the immediately following statement. */
export function inlineSingleUse(lines: PostLine[]): PostLine[] {
  let current = lines;
  for (let pass = 0; pass < 8; pass++) {
    const res = inlineSingleUseOnce(current);
    if (!res.changed) break;
    current = res.lines;
  }
  return current;
}

/**
 * Folds `x = x op y` into `x op= y` when `y` is a single operand or a
 * parenthesized expression. `x = x + 1` / `x = x - 1` become `x++` / `x--`.
 * Targets can be registers (`v0`, `p1`) or simple field accesses (`this.balance`).
 */
export function foldAugmentedAssignments(lines: PostLine[]): PostLine[] {
  return lines.map((ln) => {
    if (ln.kind !== 'code') return ln;
    const masked = maskLinks(ln.text);
    const m = /^((?:[vp]\d+|[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*)) = \1 ([+\-*/%&|^]|<<|>>>|>>) (.+);$/.exec(masked);
    if (!m) return ln;
    const target = m[1];
    const op = m[2];
    const prefix = `${target} = ${target} ${op} `;
    if (!ln.text.startsWith(prefix) || !ln.text.endsWith(';')) return ln;
    const rhsStart = prefix.length;
    const rhsEnd = ln.text.length - 1;
    const rhsMasked = masked.slice(rhsStart, rhsEnd);
    if (!isSimpleExpression(rhsMasked.trim()) && !isOuterParenthesized(rhsMasked) && !isWholeStringLiteral(rhsMasked.trim())) {
      return ln;
    }
    if ((op === '+' || op === '-') && /^1L?$/.test(rhsMasked.trim())) {
      return { ...ln, text: `${target}${op === '+' ? '++' : '--'};` };
    }
    return { ...ln, text: `${target} ${op}= ${ln.text.slice(rhsStart, rhsEnd)};` };
  });
}

/**
 * Rewrites
 *   } else {
 *     if (cond) {
 *       body
 *     }
 *   }
 * into `} else if (cond) {` and shifts the body one level left.
 * Only the exact single-`if` else shape is changed; else bodies that hold
 * anything else are left alone.
 */
export function flattenElseIfChains(lines: PostLine[]): PostLine[] {
  let current = lines;
  for (let pass = 0; pass < 8; pass++) {
    let changed = false;
    const out: PostLine[] = [];
    let i = 0;
    while (i < current.length) {
      const outer = current[i];
      const next = current[i + 1];
      if (outer.kind === 'code' && next?.kind === 'code'
        && outer.text.trim() === '} else {' && next.depth === outer.depth + 1) {
        const masked = maskLinks(next.text);
        if (masked.startsWith('if (') && masked.endsWith(') {')) {
          const innerDepth = next.depth;
          let close = -1;
          let bad = false;
          for (let j = i + 2; j < current.length; j++) {
            const ln = current[j];
            if (ln.depth < innerDepth) { bad = true; break; }
            if (ln.depth === innerDepth && ln.kind === 'code') {
              const t = ln.text.trim();
              if (t.startsWith('} else')) { bad = true; break; }
              if (t === '}') { close = j; break; }
            }
          }
          if (!bad && close > i + 1) {
            const after = current[close + 1];
            if (after && after.kind === 'code' && after.depth === outer.depth && after.text.trim() === '}') {
              const cond = next.text.slice(4, -3);
              out.push({ ...outer, text: `} else if (${cond}) {` });
              for (let k = i + 2; k < close; k++) out.push({ ...current[k], depth: current[k].depth - 1 });
              i = close + 1;
              changed = true;
              continue;
            }
          }
        }
      }
      out.push(outer);
      i += 1;
    }
    current = out;
    if (!changed) break;
  }
  return current;
}

/**
 * Merges consecutive conditional jumps to the same label:
 * `if (a) goto L; if (b) goto L;` -> `if (a || b) goto L;`.
 * This is common in compiler output for short-circuit range checks such as
 * `c < '0' || c > '9'`.
 */
export function mergeGotoGuards(lines: PostLine[]): PostLine[] {
  const out: PostLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.kind !== 'code') { out.push(ln); continue; }
    const masked = maskLinks(ln.text);
    const m = /^if \((.+)\) goto (L[0-9a-f]+);$/.exec(masked);
    if (!m) { out.push(ln); continue; }
    const label = m[2];
    const guardOperand = (raw: string, masked: string): string => (/&&|\?/.test(masked) ? `(${raw})` : raw);
    let condRaw = guardOperand(ln.text.slice(4, ln.text.length - label.length - 8), m[1]);
    let consumed = 0;
    for (let j = i + 1; j < lines.length; j++) {
      const nx = lines[j];
      if (nx.kind !== 'code' || nx.depth !== ln.depth) break;
      const nm = /^if \((.+)\) goto (L[0-9a-f]+);$/.exec(maskLinks(nx.text));
      if (!nm || nm[2] !== label) break;
      const nextRaw = nx.text.slice(4, nx.text.length - label.length - 8);
      condRaw = `${condRaw} || ${guardOperand(nextRaw, nm[1])}`;
      consumed += 1;
    }
    if (consumed === 0) { out.push(ln); continue; }
    out.push({ ...ln, text: `if (${condRaw}) goto ${label};` });
    i += consumed;
  }
  return out;
}

function varsInMasked(masked: string): string[] {
  const out: string[] = [];
  const re = /\bv\d+\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(masked)) !== null) out.push(m[0]);
  return out;
}

function extractConditionMasked(masked: string): string | null {
  const m = /^(?:\} else )?(?:if|while) \(/.exec(masked);
  if (!m) return null;
  const start = m[0].length;
  let depth = 1;
  let i = start;
  while (i < masked.length) {
    if (masked[i] === '(') depth += 1;
    else if (masked[i] === ')') {
      depth -= 1;
      if (depth === 0) break;
    }
    i += 1;
  }
  if (depth !== 0) return null;
  return masked.slice(start, i);
}

interface BooleanInfo {
  boolVars: Set<string>;
  nonBool: Set<string>;
}

function analyzeBooleanVars(lines: PostLine[]): BooleanInfo {
  const nonBool = new Set<string>();
  const assigned = new Set<string>();
  const copies: { target: string; source: string }[] = [];
  const markAllVars = (masked: string): void => {
    for (const v of varsInMasked(masked)) nonBool.add(v);
  };

  for (const ln of lines) {
    if (ln.kind !== 'code') continue;
    const masked = maskLinks(ln.text).trim();
    const cond = extractConditionMasked(masked);
    if (cond !== null) {
      const c = cond.trim();
      const allowed = /^v\d+$/.test(c) || /^!\s*v\d+$/.test(c) || /^v\d+ (?:==|!=) [01]$/.test(c);
      if (!allowed) markAllVars(cond);
      continue;
    }
    const mRet = /^return (.*);$/.exec(masked);
    if (mRet) {
      const expr = mRet[1].trim();
      const allowed = /^v\d+$/.test(expr) || /^!\s*v\d+$/.test(expr) || /^(?:true|false)$/.test(expr);
      if (!allowed) markAllVars(expr);
      continue;
    }
    const mAssign = /^([vp]\d+) = (.*);$/.exec(masked);
    if (mAssign) {
      const target = mAssign[1];
      const rhs = mAssign[2].trim();
      if (target.startsWith('v')) assigned.add(target);
      if (/^(?:0|1|true|false)$/.test(rhs)) continue;
      if (/^v\d+$/.test(rhs)) {
        if (target.startsWith('v')) copies.push({ target, source: rhs });
        continue;
      }
      const hasComparison = /(?:==|!=|<=|>=|<|>|instanceof)/.test(rhs);
      const hasLogical = /(?:&&|\|\||!)/.test(rhs);
      if (hasLogical && !hasComparison) {
        // Logical operands stay boolean; the target is a boolean variable.
        continue;
      }
      if (hasComparison) {
        // The comparison result is boolean; its operands are data values.
        markAllVars(rhs);
        continue;
      }
      if (hasLogical) {
        markAllVars(rhs);
        continue;
      }
      if (target.startsWith('v')) nonBool.add(target);
      markAllVars(rhs);
      continue;
    }
    // Any other statement (calls, stores, jumps with payloads) treats vN as data.
    markAllVars(masked);
  }

  // A copy from a non-boolean variable makes the target non-boolean too.
  let changed = true;
  while (changed) {
    changed = false;
    for (const c of copies) {
      if (nonBool.has(c.source) && !nonBool.has(c.target)) {
        nonBool.add(c.target);
        changed = true;
      }
    }
  }

  // A boolean variable copied into a non-boolean target stays boolean; targets are handled when rewriting.
  const boolVars = new Set<string>();
  for (const v of assigned) if (!nonBool.has(v)) boolVars.add(v);
  return { boolVars, nonBool };
}

/** Rewrites 0/1 boolean assignments and `!= 0` conditions in methods returning Z. */
export function recoverBooleanLiterals(lines: PostLine[], returnType: string): PostLine[] {
  if (returnType !== 'Z') return lines;
  const { boolVars } = analyzeBooleanVars(lines);
  if (boolVars.size === 0) return lines;
  return lines.map((ln) => {
    if (ln.kind !== 'code') return ln;
    const mCond = /^((?:\} else )?(?:if|while) \()v(\d+) (==|!=) 0(\)(?:.*))$/.exec(ln.text);
    if (mCond) {
      const name = `v${mCond[2]}`;
      if (!boolVars.has(name)) return ln;
      const cond = mCond[3] === '!=' ? name : `!${name}`;
      return { ...ln, text: `${mCond[1]}${cond}${mCond[4]}` };
    }
    const mAssign = /^([vp]\d+) = (.*);$/.exec(ln.text);
    if (!mAssign) return ln;
    const target = mAssign[1];
    const rhs = mAssign[2].trim();
    if (boolVars.has(target)) {
      if (rhs === '0') return { ...ln, text: `${target} = false;` };
      if (rhs === '1') return { ...ln, text: `${target} = true;` };
      return ln;
    }
    if (/^v\d+$/.test(target) && /^v\d+$/.test(rhs) && boolVars.has(rhs)) {
      // Ternary has lower precedence than assignment, so the outer parentheses are noise.
      return { ...ln, text: `${target} = ${rhs} ? 1 : 0;` };
    }
    return ln;
  });
}

/** Applies all post-passes in order. */
export function simplifyDecompiledLines(lines: PostLine[], returnType: string): PostLine[] {
  let current = foldStringBuilders(lines);
  current = inlineSingleUse(current);
  current = foldAugmentedAssignments(current);
  current = flattenElseIfChains(current);
  current = mergeGotoGuards(current);
  current = recoverBooleanLiterals(current, returnType);
  return current;
}
