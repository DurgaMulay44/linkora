// Run:  node test-ai.js   (reads your .env, asks Gemini one question, prints Google's exact reply)
try { process.loadEnvFile(); } catch { console.log('No .env file found in this folder. Run this from your Linkora folder.'); }
const E = process.env, base = (E.AI_BASE_URL || '').replace(/\/$/, ''), model = E.AI_MODEL, key = (E.AI_API_KEY || '').trim();
console.log('AI_BASE_URL :', base || '(empty)'); console.log('AI_MODEL    :', JSON.stringify(model)); console.log('AI_API_KEY  :', key ? key.slice(0, 4) + '... (' + key.length + ' characters)' : '(empty)');
(async () => {
  const r = await fetch(base + '/chat/completions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key },
    body: JSON.stringify({ model, messages: [{ role: 'user', content: 'Say hello in 5 words.' }] }) }).catch(e => ({ fail: e.message }));
  if (r.fail) return console.log('\nCould not reach the AI address:', r.fail);
  console.log('\nStatus:', r.status); console.log((await r.text()).replace(key, 'HIDDEN').slice(0, 1200));
  if (!r.ok && /generativelanguage/.test(base)) { const m = await fetch('https://generativelanguage.googleapis.com/v1beta/models?key=' + key).then(x => x.json()).catch(() => ({}));
    console.log('\nModels your key can see:', (m.models || []).filter(x => (x.supportedGenerationMethods || []).includes('generateContent')).map(x => x.name.replace('models/', '')).slice(0, 25).join(', ') || '(none, the key may be invalid)'); }
})();
