/*
 * تشغيل برامج خارجية بأمان:
 * - بدون shell أبداً: الوسائط تُمرَّر كمصفوفة، فلا يمكن حقن أوامر.
 * - مهلة زمنية وإمكانية الإلغاء.
 * - stdin يُغلق دائماً (PowerShell ينتظره وإلا يتجمّد).
 */
import { spawn } from 'node:child_process';

const MAX_OUTPUT = 8 * 1024 * 1024;

export function runProgram(file, args = [], { timeout = 60000, env, signal, onStdout, input } = {}) {
  return new Promise(resolve => {
    let stdout = '', stderr = '', settled = false, timedOut = false;
    let child;
    const finish = result => { if (!settled) { settled = true; clearTimeout(timer); resolve(result); } };
    try {
      child = spawn(file, args, { shell: false, windowsHide: true, env: { ...process.env, ...(env || {}) } });
    } catch (e) {
      return finish({ code: -1, stdout: '', stderr: String(e.message || e), error: 'spawn' });
    }
    const kill = () => { try { child.kill('SIGKILL'); } catch { /* انتهى */ } };
    const timer = setTimeout(() => { timedOut = true; kill(); }, timeout);
    if (signal) {
      if (signal.aborted) kill();
      else signal.addEventListener('abort', kill, { once: true });
    }
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', d => {
      if (stdout.length < MAX_OUTPUT) stdout += d;
      if (onStdout) onStdout(d);
    });
    child.stderr.on('data', d => { if (stderr.length < 64 * 1024) stderr += d; });
    child.on('error', e => finish({ code: -1, stdout, stderr: String(e.message || e), error: e.code || 'error' }));
    child.on('close', code => finish({ code, stdout, stderr, timedOut, aborted: Boolean(signal?.aborted) }));
    child.stdin.end(input !== undefined ? input : undefined);
  });
}

/** هل البرنامج متاح في PATH؟ */
export async function hasProgram(file, versionArgs = ['--version']) {
  const r = await runProgram(file, versionArgs, { timeout: 8000 });
  return r.code === 0 ? { available: true, output: r.stdout.trim().split(/\r?\n/)[0] || '' } : { available: false, output: '' };
}
