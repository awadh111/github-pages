/*
 * قراءة أسطر من استجابة متدفقة (NDJSON لـ Ollama، أو SSE لبقية المزوّدين).
 */
export async function* readLines(body) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, '');
      buf = buf.slice(i + 1);
      yield line;
    }
  }
  buf += decoder.decode();
  if (buf.trim()) yield buf.replace(/\r$/, '');
}

/** يعطي بيانات SSE: كل قيمة data: كنص (يتجاهل الأحداث الأخرى إن لم تُطلب) */
export async function* sseData(body) {
  for await (const line of readLines(body)) {
    if (line.startsWith('data:')) yield line.slice(5).trim();
  }
}
