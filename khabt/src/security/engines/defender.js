/*
 * محرك Microsoft Defender (ويندوز فقط) عبر PowerShell.
 * - المسارات تُمرَّر عبر متغيرات البيئة لا عبر نص الأمر، فلا يمكن حقن أوامر.
 * - كل الأوامر ثابتة، والمخرجات JSON تُحلَّل بأمان.
 */
import { runProgram } from '../exec.js';

const IS_WIN = process.platform === 'win32';
const PS = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command'];

const STATUS_SCRIPT = `
$ProgressPreference = 'SilentlyContinue'
$s = Get-MpComputerStatus
$iso = { param($d) if ($d) { ([datetime]$d).ToString('o') } else { $null } }
[pscustomobject]@{
  enabled = [bool]$s.AntivirusEnabled
  realtime = [bool]$s.RealTimeProtectionEnabled
  service = [bool]$s.AMServiceEnabled
  signatureVersion = [string]$s.AntivirusSignatureVersion
  signatureUpdated = (& $iso $s.AntivirusSignatureLastUpdated)
  quickScanEnd = (& $iso $s.QuickScanEndTime)
  fullScanEnd = (& $iso $s.FullScanEndTime)
} | ConvertTo-Json -Compress`;

const SCAN_SCRIPT = `
$ProgressPreference = 'SilentlyContinue'
Start-MpScan -ScanType CustomScan -ScanPath $env:KHABT_SCAN_PATH
exit 0`;

const THREATS_SCRIPT = `
$ProgressPreference = 'SilentlyContinue'
$names = @{}
Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = [string]$_.ThreatName }
$out = @(Get-MpThreatDetection | Select-Object -First 500 | ForEach-Object {
  [pscustomobject]@{
    id = [string]$_.ThreatID
    threat = $names[[string]$_.ThreatID]
    resources = @($_.Resources | ForEach-Object { [string]$_ })
    time = if ($_.InitialDetectionTime) { ([datetime]$_.InitialDetectionTime).ToString('o') } else { $null }
  }
})
ConvertTo-Json -InputObject $out -Depth 4 -Compress`;

const UPDATE_SCRIPT = `
$ProgressPreference = 'SilentlyContinue'
Update-MpSignature
exit 0`;

/** يحوّل مخرجات Get-MpComputerStatus إلى كائن واضح */
export function parseDefenderStatus(stdout) {
  const j = JSON.parse(String(stdout || '').replace(/^﻿/, '').trim() || '{}');
  return {
    enabled: Boolean(j.enabled),
    realtime: Boolean(j.realtime),
    service: Boolean(j.service),
    signatureVersion: j.signatureVersion || '',
    signatureUpdated: j.signatureUpdated || null,
    quickScanEnd: j.quickScanEnd || null,
    fullScanEnd: j.fullScanEnd || null
  };
}

/** يحوّل قائمة الكشوفات إلى تهديدات موحّدة، ويُزيل بادئة file:_ من المسارات */
export function parseDefenderThreats(stdout) {
  let arr = JSON.parse(String(stdout || '').replace(/^﻿/, '').trim() || '[]');
  if (!Array.isArray(arr)) arr = [arr];
  const out = [];
  for (const d of arr) {
    const resources = Array.isArray(d.resources) ? d.resources : [d.resources];
    for (const r of resources) {
      const raw = String(r || '');
      const m = /^(?:file|containerfile):_?(.*)$/i.exec(raw);
      const file = m ? m[1] : raw;
      if (!file) continue;
      out.push({ engineId: String(d.id || ''), threat: String(d.threat || 'تهديد'), file, detectedAt: d.time || null });
    }
  }
  return out;
}

export const defender = {
  id: 'defender',
  name: 'Microsoft Defender',

  async available() {
    if (!IS_WIN) return { available: false, reason: 'متاح على ويندوز فقط' };
    const r = await runProgram('powershell.exe', [...PS, 'if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { "ok" }'], { timeout: 20000 });
    return r.code === 0 && /ok/.test(r.stdout) ? { available: true, reason: '' } : { available: false, reason: 'Microsoft Defender غير متاح أو مُعطّل' };
  },

  async status() {
    const r = await runProgram('powershell.exe', [...PS, STATUS_SCRIPT], { timeout: 25000 });
    if (r.code !== 0) throw new Error('تعذّر قراءة حالة Defender: ' + (r.stderr || '').trim().slice(0, 200));
    return parseDefenderStatus(r.stdout);
  },

  /** يفحص كل مسار على حدة ثم يعيد التهديدات المكتشفة منذ بدء الفحص */
  async scan(paths, { signal, onProgress } = {}) {
    const startedAt = Date.now();
    const errors = [];
    for (let i = 0; i < paths.length; i++) {
      if (signal?.aborted) break;
      onProgress?.({ path: paths[i], index: i, total: paths.length });
      const r = await runProgram('powershell.exe', [...PS, SCAN_SCRIPT], {
        timeout: 6 * 60 * 60 * 1000, signal, env: { KHABT_SCAN_PATH: paths[i] }
      });
      if (r.code !== 0 && !r.aborted) errors.push(`Defender (${paths[i]}): ${(r.stderr || '').trim().slice(0, 160)}`);
    }
    const threats = await this.threats();
    return {
      threats: threats.filter(t => !t.detectedAt || Date.parse(t.detectedAt) >= startedAt - 60000),
      errors
    };
  },

  async threats() {
    const r = await runProgram('powershell.exe', [...PS, THREATS_SCRIPT], { timeout: 60000 });
    if (r.code !== 0) return [];
    return parseDefenderThreats(r.stdout);
  },

  async update() {
    const r = await runProgram('powershell.exe', [...PS, UPDATE_SCRIPT], { timeout: 10 * 60 * 1000 });
    return { ok: r.code === 0, message: r.code === 0 ? 'تم تحديث تواقيع Defender' : ('فشل التحديث: ' + (r.stderr || '').trim().slice(0, 200)) };
  }
};
