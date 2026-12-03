'use strict';
const INBOX_MAX_BYTES = 8 * 1024 * 1024;
const INBOX_MAX_PDF_BYTES = 16 * 1024 * 1024;
function inboxFileLimit(file) { const name=String(file?.name||'').toLowerCase(); const type=String(file?.type||'').toLowerCase(); return (name.endsWith('.pdf')||type==='application/pdf')?INBOX_MAX_PDF_BYTES:INBOX_MAX_BYTES; }
const inboxParseLabels = {ready:'文字已提取',unsupported:'保留原件 · 暂不支持提取',empty:'没有可提取文字',error:'提取失败 · 原件已保留'};
let inboxState = {mode:'demo',entries:[],entry:null,uploadMode:'text',attempt:null,uploadBusy:false,detailBusy:false};
let inboxSelectionVersion = 0;
function inboxSize(bytes) { return bytes >= 1024*1024 ? (bytes/(1024*1024)).toFixed(1)+' MiB' : Math.max(1,Math.ceil(bytes/1024))+' KiB'; }
function inboxId() { return 'web-inbox-'+crypto.randomUUID(); }
function inboxExtraction(entry) {
  const text=typeof entry.extracted_text==='string'?entry.extracted_text:'';
  const chars=Number.isInteger(entry.extracted_chars)&&entry.extracted_chars>=0?entry.extracted_chars:typeof entry.extracted_text==='string'?Array.from(text).length:null;
  const previewSource=typeof entry.extracted_preview==='string'?entry.extracted_preview:text.replace(/\s+/g,' ').trim();
  const previewChars=Array.from(previewSource);
  const label=entry.parse_status==='ready'&&!entry.filename?'文字已保存':inboxParseLabels[entry.parse_status]||'提取状态待确认';
  const action=entry.filename?'文字已提取并保留':'文字已保存，共';
  const fallback={ready:chars===0?'资料已保存，未返回可显示文字。':chars===null?label+'。':action+' '+chars.toLocaleString('zh-CN')+' 个字符。',unsupported:'原件已保留，暂不支持提取文字。',empty:'原件已保留，没有可提取文字。',error:'文字提取失败，原件已保留。'}[entry.parse_status]||'资料已保存，提取状态待确认。';
  return {label,feedback:typeof entry.extraction_feedback==='string'&&entry.extraction_feedback.trim()?entry.extraction_feedback:fallback+(entry.parse_message?' '+entry.parse_message:''),preview:entry.parse_status==='ready'?previewChars.slice(0,160).join(''):'',truncated:entry.parse_status==='ready'&&(entry.preview_truncated===true||previewChars.length>160)};
}
function inboxAnalysisFeedback(entry) { return entry?.summary?'摘要和建议已生成。'+(entry.suggested_tasks?.length?entry.suggested_tasks.length+' 条建议任务待你决定。':'本次没有提出可执行的建议任务。'):''; }
function clearInboxAttempt() { if(!inboxState.uploadBusy) { inboxState.attempt=null; $('#inbox-upload-status').textContent=''; } }
function resetInbox() { inboxSelectionVersion++; inboxState={mode:'demo',entries:[],entry:null,uploadMode:'text',attempt:null,uploadBusy:false,detailBusy:false}; $('#inbox-list').replaceChildren(); $('#inbox-detail').replaceChildren(); $('#inbox-upload-form').reset(); $('#inbox-file-name').textContent='还没有选择文件'; $('#inbox-upload-status').textContent=''; setInboxUploadMode('text'); }
function setInboxUploadMode(mode) {
  if(inboxState.uploadBusy)return;
  if(inboxState.uploadMode!==mode)clearInboxAttempt();
  inboxState.uploadMode=mode;
  $('#inbox-text-fields').hidden=mode!=='text'; $('#inbox-file-fields').hidden=mode!=='file';
  document.querySelectorAll('[data-inbox-mode]').forEach(b=>b.classList.toggle('selected',b.dataset.inboxMode===mode));
}
function lockInboxUpload(locked) {
  inboxState.uploadBusy=locked;
  $('#inbox-upload-form').querySelectorAll('input,textarea,button').forEach(el=>el.disabled=locked);
  $('#inbox-upload').textContent=locked?(inboxState.uploadMode==='file'?'正在上传并提取文字…':'正在保存文字…'):inboxState.attempt?'重试保存到收件箱':'保存到收件箱';
}
async function loadInbox() {
  if(!token)return;
  try { const result=await api('/api/inbox'); inboxState.entries=result.items||[]; inboxState.mode=result.mode; renderInboxList(); if(inboxState.entry)renderInboxDetail(); }
  catch(error) { showError(error.message); }
}
function renderInboxList() {
  $('#inbox-list').innerHTML=inboxState.entries.length?inboxState.entries.map(entry=>'<button class="inbox-row '+(inboxState.entry?.id===entry.id?'selected':'')+'" data-inbox-id="'+escapeHtml(entry.id)+'"><strong>'+escapeHtml(entry.title||entry.filename||'未命名资料')+'</strong><span>'+escapeHtml(inboxExtraction(entry).label)+'</span><small>'+escapeHtml(formatDate(entry.created_at))+' · '+escapeHtml(inboxSize(entry.size||0))+'</small></button>').join(''):'<div class="empty">还没有收到资料。上传后会先留在这里，聊天不会自动进入收件箱。</div>';
  $('#inbox-list').querySelectorAll('[data-inbox-id]').forEach(button=>button.onclick=()=>openInboxEntry(button.dataset.inboxId));
}
async function openInboxEntry(id) {
  const version=++inboxSelectionVersion;
  $('#inbox-detail').innerHTML='<div class="empty">正在读取资料…</div>';
  try { const result=await api('/api/inbox/'+encodeURIComponent(id)); if(version!==inboxSelectionVersion)return; inboxState.entry=result.entry; inboxState.detailBusy=false; renderInboxList(); renderInboxDetail(); }
  catch(error) { if(version===inboxSelectionVersion)$('#inbox-detail').innerHTML='<div class="error">'+escapeHtml(error.message)+'</div>'; }
}
function renderInboxDetail() {
  const entry=inboxState.entry; if(!entry)return;
  const extraction=inboxExtraction(entry);
  const conversions=entry.conversions||[];
  const note=conversions.find(c=>c.kind==='note');
  const ready=entry.parse_status==='ready'&&!!entry.extracted_text;
  const canAnalyze=ready&&inboxState.mode==='model'&&!entry.summary;
  const suggested=(entry.suggested_tasks||[]).map((text,index)=>{const conversion=conversions.find(c=>c.kind==='task'&&c.task_index===index);return '<div class="inbox-suggestion"><p>'+escapeHtml(text)+'</p>'+(conversion?'<button type="button" class="text-button" data-converted-item="'+escapeHtml(conversion.item_id)+'">已转为任务 →</button>':'<button type="button" class="secondary" data-inbox-task="'+index+'">转为任务</button>')+'</div>';}).join('');
  $('#inbox-detail').innerHTML='<div class="inbox-detail-top"><span class="eyebrow">资料原件与处理结果</span><span class="status">'+escapeHtml(extraction.label)+'</span></div><h2>'+escapeHtml(entry.title||entry.filename||'未命名资料')+'</h2><p class="muted">'+escapeHtml(entry.filename||'粘贴的文字')+' · '+escapeHtml(inboxSize(entry.size||0))+' · '+escapeHtml(formatDate(entry.created_at))+'</p><p class="inbox-parse-message" role="status">'+escapeHtml(extraction.feedback)+'</p>'+(extraction.preview?'<div class="detail-label">原文预览</div><div class="detail-value">'+escapeHtml(extraction.preview)+(extraction.truncated?'…':'')+'</div>':'')+'<div id="inbox-detail-error" class="error" role="alert" hidden></div><div class="inbox-actions"><button type="button" class="primary" id="inbox-analyze" '+(!canAnalyze?'disabled':'')+'>'+ (entry.summary?'摘要已生成':'分析摘要与建议')+'</button>'+(note?'<button type="button" class="secondary" data-converted-item="'+escapeHtml(note.item_id)+'">已存为资料 →</button>':'<button type="button" class="secondary" id="inbox-note">存为资料</button>')+'</div><p class="muted">'+(entry.summary?'已保存本次整理结果，可查看摘要或选择要创建的任务。':inboxState.mode!=='model'?'需要先在“连接模型”配置真实模型，才能生成摘要与建议。':!ready?'当前没有可分析的提取文字；可先保留原件或手动创建任务。':'点击分析才会把提取文字发送给已配置模型，可能等待约 90 秒。')+' 存为资料或转任务不会自动设置提醒、保存长期记忆。</p><p id="inbox-analysis-status" class="inbox-parse-message" role="status">'+escapeHtml(inboxAnalysisFeedback(entry))+'</p><div class="detail-label">摘要</div><div class="detail-value">'+escapeHtml(entry.summary||'尚未分析。上传资料不会自动调用模型。')+'</div><div class="detail-label">建议任务 · 逐条由你决定</div>'+(suggested||'<div class="muted">'+(entry.summary?'本次没有提出可执行的任务。':'分析完成后，如果有建议任务，会显示在这里。')+'</div>')+'<div class="detail-label">自己指定一个任务</div><form id="inbox-manual-task" class="progress-form"><input id="inbox-task-title" maxlength="160" required aria-label="任务标题" placeholder="这份资料需要我做什么？"><button class="secondary" type="submit">创建任务</button></form><details class="inbox-original"><summary>查看已提取原文</summary><pre>'+escapeHtml(entry.extracted_text||'没有可显示的提取文字。原件已保存在你的助手服务中。')+'</pre></details>'+(conversions.length?'<div class="detail-label">已转换</div><div class="inbox-conversions">'+conversions.map(c=>'<button type="button" class="text-button" data-converted-item="'+escapeHtml(c.item_id)+'">'+escapeHtml(c.kind==='task'?'任务':'资料')+' · '+escapeHtml(c.title||entry.title)+' →</button>').join('')+'</div>':'');
  $('#inbox-analyze').onclick=()=>analyzeInboxEntry(entry.id);
  if($('#inbox-note'))$('#inbox-note').onclick=()=>convertInboxEntry(entry.id,{kind:'note'});
  $('#inbox-detail').querySelectorAll('[data-inbox-task]').forEach(button=>button.onclick=()=>convertInboxEntry(entry.id,{kind:'task',task_index:Number(button.dataset.inboxTask)}));
  $('#inbox-detail').querySelectorAll('[data-converted-item]').forEach(button=>button.onclick=()=>openDetail(button.dataset.convertedItem));
  $('#inbox-manual-task').onsubmit=event=>{event.preventDefault();const title=$('#inbox-task-title').value.trim();if(title)convertInboxEntry(entry.id,{kind:'task',title});};
  if(inboxState.detailBusy)lockInboxDetail(true);
}
function lockInboxDetail(locked) { inboxState.detailBusy=locked; $('#inbox-detail').querySelectorAll('button,input').forEach(el=>el.disabled=locked); if(!locked&&$('#inbox-analyze'))$('#inbox-analyze').disabled=!(inboxState.entry?.parse_status==='ready'&&inboxState.entry?.extracted_text&&inboxState.mode==='model'&&!inboxState.entry?.summary); }
function inboxDetailError(message) { const el=$('#inbox-detail-error'); if(el){el.textContent=message;el.hidden=!message;} }
async function analyzeInboxEntry(id) {
  if(inboxState.detailBusy)return; const version=inboxSelectionVersion; lockInboxDetail(true); inboxDetailError(''); $('#inbox-analysis-status').textContent='正在分析，原资料已保存。请等待结果，不会自动创建事项。';
  try { const result=await api('/api/inbox/'+encodeURIComponent(id)+'/analyze',{method:'POST',body:'{}'}); if(version!==inboxSelectionVersion)return; inboxState.entry=result.entry; renderInboxDetail(); }
  catch(error) { if(version===inboxSelectionVersion)inboxDetailError(error.message+' 原资料仍在，可以稍后重试。'); }
  finally { if(version===inboxSelectionVersion){lockInboxDetail(false);$('#inbox-analysis-status').textContent=inboxAnalysisFeedback(inboxState.entry)||'分析未完成，可稍后重试。';} }
}
async function convertInboxEntry(id,body) {
  if(inboxState.detailBusy)return;const version=inboxSelectionVersion;lockInboxDetail(true);inboxDetailError('');
  try { const result=await api('/api/inbox/'+encodeURIComponent(id)+'/convert',{method:'POST',body:JSON.stringify(body)}); if(version!==inboxSelectionVersion)return; inboxState.entry=result.entry; renderInboxDetail(); await refresh(); }
  catch(error) { if(version===inboxSelectionVersion)inboxDetailError(error.message+' 可以重试同一转换，服务端会避免重复创建。'); }
  finally { if(version===inboxSelectionVersion)lockInboxDetail(false); }
}
function readInboxFile(file) { return new Promise((resolve,reject)=>{ const reader=new FileReader();reader.onerror=()=>reject(new Error('文件读取失败，请重新选择'));reader.onload=()=>{const value=String(reader.result||'');const comma=value.indexOf(',');if(comma<0)reject(new Error('文件读取结果无效'));else resolve(value.slice(comma+1));};reader.readAsDataURL(file); }); }
async function createInboxPayload() {
  const title=$('#inbox-title').value.trim();
  const base={request_id:inboxId(),source:'manual'}; if(title)base.title=title;
  if(inboxState.uploadMode==='text') { const text=$('#inbox-text').value.trim();if(!text)throw new Error('先粘贴需要保存的文字');if(Array.from(text).length>40000)throw new Error('一次最多保存 40,000 字');return {...base,text}; }
  const file=$('#inbox-file').files[0]; if(!file)throw new Error('先选择一个文件'); const limit=inboxFileLimit(file); if(file.size>limit)throw new Error('文件超过 '+(limit/(1024*1024))+' MiB，请选择较小的文件');
  const encoded = await readInboxFile(file);
  const padding = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  const byteCount = Math.max(file.size, encoded.length * 3 / 4 - padding);
  if (byteCount > limit) throw new Error('文件超过 '+(limit/(1024*1024))+' MiB');
  // The first five decoded bytes must be "%PDF-" to use the larger limit.
  if (byteCount > INBOX_MAX_BYTES && !/^JVBERi[0-3]/.test(encoded)) throw new Error('非 PDF 文件不能超过8 MiB');
  return {...base,file:{name:file.name,content_type:file.type||'application/octet-stream',data_base64:encoded}};
}
$('#inbox-upload-form').onsubmit=async event=>{
  event.preventDefault();if(inboxState.uploadBusy)return;lockInboxUpload(true);showError('');$('#inbox-upload-status').textContent=inboxState.uploadMode==='file'?'正在上传并提取文字…':'正在保存文字…';
  try { if(!inboxState.attempt)inboxState.attempt=await createInboxPayload();const result=await api('/api/inbox',{method:'POST',body:JSON.stringify(inboxState.attempt)});inboxState.attempt=null;$('#inbox-upload-form').reset();$('#inbox-file-name').textContent='还没有选择文件';$('#inbox-upload-status').textContent=inboxExtraction(result.entry).feedback+(result.replayed?' 本次未重复保存。':'');inboxState.entry=result.entry;inboxSelectionVersion++;renderInboxDetail();await loadInbox(); }
  catch(error) { showError(error.message);$('#inbox-upload-status').textContent=inboxState.attempt?'本次资料和请求编号已保留。直接重试会使用同一编号，避免重复收件。':'没有发起上传，请检查内容后重试。'; }
  finally {lockInboxUpload(false);}
};
$('#inbox-file').onchange=()=>{clearInboxAttempt();const file=$('#inbox-file').files[0];const limit=file?inboxFileLimit(file):INBOX_MAX_BYTES;$('#inbox-file-name').textContent=file?file.name+' · '+inboxSize(file.size)+(file.size>limit?' · 超过大小限制':''):'还没有选择文件';};
$('#inbox-title').oninput=clearInboxAttempt;$('#inbox-text').oninput=clearInboxAttempt;
document.querySelectorAll('[data-inbox-mode]').forEach(button=>button.onclick=()=>setInboxUploadMode(button.dataset.inboxMode));
$('#inbox-refresh').onclick=loadInbox;
