/**
 * Line-level manifest audit: marks serious security-relevant declarations in
 * the decoded manifest XML so the UI can warn on the exact line.
 */

import { PERMISSION_RULES } from './scan-rules';

export type ManifestAuditRule =
  | 'permission' | 'debuggable' | 'sharedUserId' | 'exported'
  | 'accessibility' | 'deviceAdmin' | 'notificationListener';
export type ManifestAuditSeverity = 'critical' | 'high';

export interface ManifestAuditFinding {
  id: string;
  rule: ManifestAuditRule;
  severity: ManifestAuditSeverity;
  /** 1-based line in the decoded manifest XML. */
  line: number;
  /** Permission name, component name or attribute value the rule matched. */
  subject: string;
}

interface ParsedAttr {
  name: string;
  value: string;
  line: number;
}

interface ParsedElement {
  tag: string;
  startLine: number;
  endLine: number;
  attrs: ParsedAttr[];
  children: ParsedElement[];
}

function stripComments(xml: string): string {
  let out = '';
  let i = 0;
  while (i < xml.length) {
    const start = xml.indexOf('<!--', i);
    if (start < 0) {
      out += xml.slice(i);
      break;
    }
    out += xml.slice(i, start);
    const end = xml.indexOf('-->', start + 4);
    const stop = end < 0 ? xml.length : end + 3;
    out += xml.slice(start, stop).replace(/[^\n]/g, ' ');
    i = stop;
  }
  return out;
}

function countNewlines(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) count++;
  return count;
}

const TAG_RE = /<(\/?)([A-Za-z_][\w:.-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
const ATTR_RE = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;

function parseAttrs(body: string, baseLine: number): ParsedAttr[] {
  const attrs: ParsedAttr[] = [];
  ATTR_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ATTR_RE.exec(body))) {
    attrs.push({
      name: match[1],
      value: match[2] ?? match[3] ?? '',
      line: baseLine + countNewlines(body.slice(0, match.index)),
    });
  }
  return attrs;
}

function parseElements(rawXml: string): ParsedElement[] {
  const xml = stripComments(rawXml);
  const elements: ParsedElement[] = [];
  const stack: ParsedElement[] = [];
  const attach = (el: ParsedElement): void => {
    const parent = stack[stack.length - 1];
    if (parent) parent.children.push(el);
    elements.push(el);
  };
  TAG_RE.lastIndex = 0;
  let line = 1;
  let searchIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TAG_RE.exec(xml))) {
    line += countNewlines(xml.slice(searchIndex, match.index));
    searchIndex = match.index;
    const closing = match[1] === '/';
    const tag = match[2];
    if (closing) {
      for (let s = stack.length - 1; s >= 0; s--) {
        if (stack[s].tag === tag) {
          stack[s].endLine = line;
          stack.length = s;
          break;
        }
      }
      continue;
    }
    let body = match[3];
    const selfClose = /\/\s*$/.test(body);
    if (selfClose) body = body.replace(/\/\s*$/, '');
    const el: ParsedElement = {
      tag, startLine: line, endLine: line, attrs: parseAttrs(body, line), children: [],
    };
    attach(el);
    if (!selfClose) stack.push(el);
  }
  return elements;
}

function attr(el: ParsedElement, name: string): ParsedAttr | undefined {
  return el.attrs.find((a) => a.name === `android:${name}`) ?? el.attrs.find((a) => a.name === name);
}

function intentFilterLine(el: ParsedElement, actionName: string): number | undefined {
  for (const filter of el.children) {
    if (filter.tag !== 'intent-filter') continue;
    for (const child of filter.children) {
      if (child.tag !== 'action') continue;
      const a = attr(child, 'name');
      if (a?.value === actionName) return a.line;
    }
  }
  return undefined;
}

function isLauncherComponent(el: ParsedElement): boolean {
  for (const filter of el.children) {
    if (filter.tag !== 'intent-filter') continue;
    let hasMain = false;
    let hasLauncher = false;
    for (const child of filter.children) {
      if (child.tag === 'action' && attr(child, 'name')?.value === 'android.intent.action.MAIN') hasMain = true;
      if (child.tag === 'category' && attr(child, 'name')?.value === 'android.intent.category.LAUNCHER') hasLauncher = true;
    }
    if (hasMain && hasLauncher) return true;
  }
  return false;
}

/** Returns serious manifest line findings sorted by line. */
export function analyzeManifestLines(rawXml: string): ManifestAuditFinding[] {
  const elements = parseElements(rawXml);
  const findings: ManifestAuditFinding[] = [];
  const seen = new Set<string>();
  const add = (rule: ManifestAuditRule, severity: ManifestAuditSeverity, line: number, subject: string): void => {
    if (!Number.isFinite(line) || line < 1) return;
    const id = `${rule}:${line}:${subject}`;
    if (seen.has(id)) return;
    seen.add(id);
    findings.push({ id, rule, severity, line, subject });
  };

  for (const el of elements) {
    if (el.tag === 'uses-permission' || el.tag === 'uses-permission-sdk-23') {
      const nameAttr = attr(el, 'name');
      const name = nameAttr?.value ?? '';
      const rule = PERMISSION_RULES[name];
      if (rule && (rule.severity === 'critical' || rule.severity === 'high')) {
        add('permission', rule.severity, nameAttr?.line ?? el.startLine, name);
      }
      continue;
    }
    if (el.tag === 'manifest') {
      const shared = attr(el, 'sharedUserId');
      if (shared?.value) add('sharedUserId', 'high', shared.line, shared.value);
      continue;
    }
    if (el.tag === 'application') {
      const dbg = attr(el, 'debuggable');
      if (dbg?.value === 'true') add('debuggable', 'high', dbg.line, 'android:debuggable="true"');
      continue;
    }
    if (el.tag !== 'activity' && el.tag !== 'activity-alias' && el.tag !== 'service'
      && el.tag !== 'receiver' && el.tag !== 'provider') continue;
    const component = attr(el, 'name')?.value ?? el.tag;
    const permAttr = attr(el, 'permission');
    const perm = permAttr?.value ?? '';
    const exported = attr(el, 'exported');
    const enabled = attr(el, 'enabled');
    const a11yLine = intentFilterLine(el, 'android.accessibilityservice.AccessibilityService');
    const adminLine = intentFilterLine(el, 'android.app.action.DEVICE_ADMIN_ENABLED');
    const notifLine = intentFilterLine(el, 'android.service.notification.NotificationListenerService');
    if (a11yLine !== undefined || perm === 'android.permission.BIND_ACCESSIBILITY_SERVICE') {
      add('accessibility', 'critical', permAttr?.line ?? a11yLine ?? el.startLine, component);
    }
    if (adminLine !== undefined || perm === 'android.permission.BIND_DEVICE_ADMIN') {
      add('deviceAdmin', 'high', adminLine ?? permAttr?.line ?? el.startLine, component);
    }
    if (notifLine !== undefined || perm === 'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE') {
      add('notificationListener', 'high', notifLine ?? permAttr?.line ?? el.startLine, component);
    }
    const hasIntentFilter = el.children.some((child) => child.tag === 'intent-filter');
    const implicitlyExported = exported === undefined && hasIntentFilter;
    const exportedRisk = !perm && enabled?.value !== 'false' && !isLauncherComponent(el)
      && (exported?.value === 'true' || implicitlyExported);
    if (exportedRisk) {
      add('exported', 'high', exported?.line ?? el.startLine, `${el.tag}: ${component}`);
    }
  }
  return findings.sort((a, b) => a.line - b.line || a.severity.localeCompare(b.severity) || a.id.localeCompare(b.id));
}
