'use strict';
// تخزين بسيط في ملف JSON مع كتابة ذرّية

const fs = require('node:fs');
const path = require('node:path');

class Store {
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir, 'db.json');
    this.data = { scans: [], schedules: [] };
    this.timer = null;
    fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(this.file)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        this.data.scans = Array.isArray(parsed.scans) ? parsed.scans : [];
        this.data.schedules = Array.isArray(parsed.schedules) ? parsed.schedules : [];
      } catch (e) {
        console.error('[store] تعذّرت قراءة قاعدة البيانات، سيتم البدء من جديد:', e.message);
      }
    }
    // الفحوصات التي انقطعت بسبب إعادة تشغيل الخادم
    for (const s of this.data.scans) {
      if (s.status === 'running' || s.status === 'queued') {
        s.status = 'failed';
        s.error = 'توقف الخادم أثناء الفحص';
      }
    }
  }

  get scans() {
    return this.data.scans;
  }
  get schedules() {
    return this.data.schedules;
  }

  save() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.flush(), 200);
  }

  flush() {
    clearTimeout(this.timer);
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data));
    fs.renameSync(tmp, this.file);
  }
}

module.exports = { Store };
