import { describe, expect, it } from 'vitest';
import { buildPermissionEvidence, hasPermissionEvidenceRule } from '../src/core/permission-evidence';
import type { XrefEntry } from '../src/core/analyze';

function call(fromKey: string, fromLabel: string, targetKey: string): XrefEntry {
  return { fromKey, fromLabel, addr: 0, kind: 'call', targetKey, targetLabel: targetKey, targetInProject: false };
}

describe('permission-code evidence', () => {
  it('maps SMS permission to SmsManager callers', () => {
    const rows = buildPermissionEvidence(
      ['android.permission.SEND_SMS'],
      { all: [
        call('Lcom/x/A;->send', 'A.send', 'Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V'),
        call('Lcom/x/A;->send2', 'A.send2', 'Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V'),
      ] },
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].status).toBe('found');
    expect(rows[0].totalCallers).toBe(2);
    expect(rows[0].label.tr).toBe('SMS gönderme');
    expect(rows[0].hits[0].callers.map((c) => c.label)).toEqual(['A.send', 'A.send2']);
    expect(rows[0].hits[0].api.en).toBe('SMS send through SmsManager');
  });

  it('reports not-found for API permissions and manifest-only for boot/admin', () => {
    const rows = buildPermissionEvidence(
      ['android.permission.CAMERA', 'android.permission.RECEIVE_BOOT_COMPLETED', 'android.permission.BIND_DEVICE_ADMIN'],
      { all: [] },
    );
    expect(rows.map((r) => r.status)).toEqual(['not-found', 'manifest-only', 'manifest-only']);
    expect(rows.every((r) => r.hits.length === 0)).toBe(true);
  });

  it('finds overlay and package query calls and skips unknown permissions', () => {
    const rows = buildPermissionEvidence(
      ['android.permission.SYSTEM_ALERT_WINDOW', 'android.permission.QUERY_ALL_PACKAGES', 'com.example.CUSTOM'],
      { all: [
        call('Lcom/x/O;->show', 'O.show', 'Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V'),
        call('Lcom/x/P;->apps', 'P.apps', 'Landroid/content/pm/PackageManager;->getInstalledPackages(I)Ljava/util/List;'),
      ] },
    );
    expect(rows).toHaveLength(2);
    expect(rows[0].status).toBe('found');
    expect(rows[1].status).toBe('found');
    expect(rows[1].hits[0].callers[0].key).toBe('Lcom/x/P;->apps');
    expect(hasPermissionEvidenceRule('android.permission.INTERNET')).toBe(true);
    expect(hasPermissionEvidenceRule('android.permission.BIND_ACCESSIBILITY_SERVICE')).toBe(true);
    expect(hasPermissionEvidenceRule('android.permission.MANAGE_EXTERNAL_STORAGE')).toBe(true);
    expect(hasPermissionEvidenceRule('com.example.CUSTOM')).toBe(false);
  });

  it('caps callers per API while keeping the total count', () => {
    const all = [1, 2, 3, 4, 5].map((i) => call(`Lcom/x/A;->m${i}`, `A.m${i}`, 'Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V'));
    const [row] = buildPermissionEvidence(['android.permission.SEND_SMS'], { all }, 2);
    expect(row.hits[0].callers).toHaveLength(2);
    expect(row.totalCallers).toBe(5);
  });
});
