'use strict';
const $=s=>document.querySelector(s);
const escapeHtml=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const labels={open:'进行中',waiting:'等待对方',paused:'已暂停',done:'已完成'};
const deliveryLabels={queued:'等待发送',sent:'平台已接收',failed:'发送失败',blocked:'暂不能发送',uncertain:'发送结果待核实'};
let token=localStorage.getItem('personal-agent-device-token')||'';
let data={items:[],memories:[],deliveries:[],connection:{}};
let messages=[],currentView='chat',selectedId=null,activeChat=null;
let localDevelopment=false;
function showMode(mode){
  const badge=$('#mode-badge');
  const notice=$('#mode-notice');
  badge.textContent=localDevelopment?'本地开发':mode==='model'?'模型模式':'规则演示模式';
  notice.hidden=!localDevelopment&&mode==='model';
  notice.textContent=localDevelopment
    ?(mode==='model'?'这是本地测试库，当前使用已选服务。':'这里使用独立测试数据和本地规则。')+'提醒仅供演练。'
    :'当前为规则演示模式：可验证记录和跟进流程；接入模型后才能进行开放式理解与个性化建议。这里的对话不会直接发到微信。';
}
function showError(message){$('#error').textContent=message;$('#error').hidden=!message;}
function formatDate(s){if(!s)return'尚未安排';const d=new Date(s);return Number.isNaN(d.getTime())?'时间待确认':new Intl.DateTimeFormat('zh-CN',{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'Asia/Shanghai'}).format(d);}
const stageLabels={queued:'排队中',dedup_wait:'等待去重',prefetch:'检查链接',model:'思考整理中',tool:'调用工具中',commit:'保存结果中',running:'处理中',working:'处理中'};
async function readChatSSE(response,onProgress){
  const reader=response.body.getReader();
  const decoder=new TextDecoder('utf-8',{fatal:true});
  let buf='',evName='',dataLines=[],totalBytes=0,skipLF=false;
  const maxBytes=16*1024*1024;
  const dispatch=()=>{
    if(!dataLines.length){evName='';return null;}
    const name=evName||'message',raw=dataLines.join('\n');
    evName='';dataLines=[];
    if(name==='progress'){
      if(raw.length<=4096&&onProgress){try{const p=JSON.parse(raw);if(p&&typeof p==='object')onProgress(p);}catch(_){}}
      return null;
    }
    if(name==='result'||name==='error'){
      const parsed=JSON.parse(raw);
      if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error('响应格式无效，请稍后重试');
      return {kind:name,payload:parsed};
    }
    return null;
  };
  const consumeLine=line=>{
    if(line==='')return dispatch();
    if(line.startsWith(':'))return null;
    const idx=line.indexOf(':');
    const field=idx>=0?line.slice(0,idx):line;
    let val=idx>=0?line.slice(idx+1):'';
    if(val.startsWith(' '))val=val.slice(1);
    if(field==='event')evName=val;
    else if(field==='data')dataLines.push(val);
    return null;
  };
  try{
    while(true){
      let idleTimer;
      let chunkRead;
      try{
        const idle=new Promise((_,reject)=>{
          idleTimer=setTimeout(()=>reject(new Error('连接长时间无响应，结果尚未确认，请刷新查看')),60000);
        });
        chunkRead=await Promise.race([reader.read(),idle]);
      }finally{clearTimeout(idleTimer);}
      const {value,done}=chunkRead;
      if(done){decoder.decode();break;}
      totalBytes+=value.byteLength;
      if(totalBytes>maxBytes)throw new Error('响应超过大小限制');
      const chunk=decoder.decode(value,{stream:true});
      if(!chunk)continue;
      let start=skipLF&&chunk.startsWith('\n')?1:0;
      skipLF=chunk.endsWith('\r');
      const newline=/\r\n|[\r\n]/g;
      newline.lastIndex=start;
      let match;
      while((match=newline.exec(chunk))!==null){
        const out=consumeLine(buf+chunk.slice(start,match.index));
        buf='';
        start=newline.lastIndex;
        if(out?.kind==='result')return out.payload;
        if(out?.kind==='error')throw chatError(out.payload,out.payload.status);
      }
      buf+=chunk.slice(start);
    }
    throw new Error('连接已中断，结果尚未确认，请刷新查看');
  }finally{
    try{await reader.cancel();}catch(_){}
    reader.releaseLock();
  }
}
function chatError(result,status){
  const message=result?.error?.message||result?.message||(typeof result?.error==='string'&&result.error);
  return Object.assign(new Error(message||'暂时无法连接助手，请稍后重试'),{status});
}
function cancelChat(){
  activeChat?.abort();
  activeChat=null;
  $('#send').disabled=false;
}
function forgetDevice(){
  cancelChat();
  token='';
  localStorage.removeItem('personal-agent-device-token');
  showPair();
}
async function api(path,options={}){
  const sessionToken=token;
  const response=await fetch(path,{...options,headers:{'Content-Type':'application/json',...(sessionToken?{Authorization:'Bearer '+sessionToken}:{}),...(options.headers||{})}});
  const result=await response.json();
  if(!response.ok){
    if(response.status===401&&token===sessionToken)forgetDevice();
    throw chatError(result,response.status);
  }
  return result;
}
async function apiChat(payload,onProgress,signal){
  const response=await fetch('/api/chat',{
    method:'POST',signal,
    headers:{'Content-Type':'application/json','Accept':'text/event-stream',...(token?{Authorization:'Bearer '+token}:{})},
    body:JSON.stringify(payload),
  });
  if(!response.ok){
    let result={};
    try{result=await response.json();}catch(_){}
    throw chatError(result,response.status);
  }
  const ct=(response.headers?.get?.('content-type')||'').split(';')[0].trim().toLowerCase();
  if(ct==='text/event-stream')return readChatSSE(response,onProgress);
  return response.json();
}
function showPair(){$('#pair-panel').hidden=false;$('#workspace').hidden=true;$('#disconnect').hidden=true;$('#connection-status').textContent='尚未连接';}
function setView(view){currentView=view;document.querySelectorAll('[data-view]').forEach(b=>b.classList.toggle('active',b.dataset.view===view));['chat','items','inbox','memories','harness','model'].forEach(v=>$('#'+v+'-view').hidden=v!==view);$('#view-title').textContent=({chat:'和助手聊聊',items:'正在跟进',inbox:'资料收件箱',memories:'记住的背景',harness:'运行服务',model:'连接模型'})[view];if(view==='harness')loadHarnesses();if(view==='model')loadModel();if(view==='inbox'&&typeof loadInbox==='function')loadInbox();}
function status(i){return '<span class="status '+escapeHtml(i.status)+'">'+escapeHtml(labels[i.status]||i.status)+'</span>';}
function renderMessages(){const el=$('#messages');if(!messages.length){el.innerHTML='<div class="empty-chat"><div class="large-symbol">✳</div><h2>有些事，不必一直<br>放在脑子里。</h2><p>随手说一声。我们一起记下来，想想下一步，再慢慢推进。</p><div class="example-buttons"><button data-example="记一下：周五前拿到小王的报价，明天下午3点问我进展。">交代一件事</button><button data-example="请记住：我做决定前喜欢先看两个备选方案。">告诉你一个偏好</button></div></div>';el.querySelectorAll('[data-example]').forEach(b=>b.onclick=()=>{$('#chat-input').value=b.dataset.example;$('#chat-input').focus();});return;}el.replaceChildren();for(const m of messages){const box=document.createElement('div');box.className='message '+(m.role==='user'?'user':'assistant');const who=document.createElement('div');who.className='who';who.textContent=m.role==='user'?'你':'个人助手';const bubble=document.createElement('div');bubble.className='bubble';bubble.textContent=m.text;box.append(who,bubble);el.append(box);}el.scrollTop=el.scrollHeight;}
function render(){const active=data.items.filter(i=>!['done','paused'].includes(i.status));$('#active-count').textContent=active.length;$('#context-count').textContent=active.length;showMode(data.mode);$('#connection-status').textContent=localDevelopment?'已连接本地测试库':data.connection?.wechat_linked?'微信账号已关联':'微信尚未关联';
$('#context-items').innerHTML=active.length?active.slice(-5).reverse().map(i=>'<button class="context-card" data-item="'+escapeHtml(i.id)+'">'+status(i)+'<h3>'+escapeHtml(i.title)+'</h3><p>'+escapeHtml(i.next_action||'等你补充下一步')+'</p><p>跟进 · '+escapeHtml(formatDate(i.next_followup))+'</p></button>').join(''):'<p class="muted">你交代的事情，会留在这里。</p>';
const q=$('#search').value.trim().toLowerCase(),filter=$('#filter').value;const items=data.items.filter(i=>(filter==='all'||(filter==='active'?!['done','paused'].includes(i.status):i.status===filter))&&[i.title,i.source_text,i.next_action,...(i.facts||[])].join(' ').toLowerCase().includes(q));
$('#item-list').innerHTML=items.length?items.slice().reverse().map(i=>'<button class="item-card" data-item="'+escapeHtml(i.id)+'">'+status(i)+'<h3>'+escapeHtml(i.title)+'</h3><p>'+escapeHtml(i.next_action||'下一步待确认')+'</p><p>跟进 · '+escapeHtml(formatDate(i.next_followup))+'</p></button>').join(''):'<div class="empty">这里还没有符合条件的事项。</div>';
renderMemories(data);
document.querySelectorAll('[data-item]').forEach(b=>b.onclick=()=>openDetail(b.dataset.item));}
async function refresh(loadMessages=false){
  const sessionToken=token;
  const state=await api('/api/state');
  if(token!==sessionToken)return;
  data=state;$('#pair-panel').hidden=true;$('#workspace').hidden=false;$('#disconnect').hidden=false;render();
  if(loadMessages){
    const history=await api('/api/chat/history');
    if(token===sessionToken){messages=history.messages||[];renderMessages();}
  }
}
function listHTML(items){return items?.length?'<ul class="detail-list">'+items.map(t=>'<li>'+escapeHtml(t)+'</li>').join(''):'<div class="muted">暂时没有</div>';}
async function openDetail(id){try{const d=await api('/api/items/'+encodeURIComponent(id));selectedId=id;const i=d.item;const latest=data.deliveries.filter(x=>x.item_id===id).slice(-1)[0];$('#detail-content').innerHTML=status(i)+'<h2>'+escapeHtml(i.title)+'</h2><div class="detail-label">原始消息</div><div class="detail-value">'+escapeHtml(i.source_text)+'</div><div class="detail-label">你确认的事实</div>'+listHTML(i.facts)+'<div class="detail-label">助手的建议</div>'+listHTML(i.suggestions)+'<div class="detail-label">下一步</div><div class="detail-value">'+escapeHtml(i.next_action||'待确认')+'</div><div class="detail-label">截止时间</div><div class="detail-value">'+escapeHtml(formatDate(i.due_at))+'</div><div class="detail-label">下次跟进</div><div class="detail-value">'+escapeHtml(formatDate(i.next_followup))+'</div><div class="detail-label">微信提醒</div><div class="detail-value">'+escapeHtml(latest?(deliveryLabels[latest.state]||latest.state)+(latest.error?' · '+latest.error:''):'尚无发送记录')+'</div><div class="detail-actions"><button class="secondary" data-state="'+(i.status==='done'?'open':'done')+'">'+(i.status==='done'?'恢复事项':'标记完成')+'</button><button class="secondary" data-state="'+(i.status==='paused'?'open':'paused')+'">'+(i.status==='paused'?'继续跟进':'暂停跟进')+'</button></div><div class="detail-label">调整跟进时间（北京时间）</div><form id="schedule-form" class="schedule-row"><input id="followup-input" type="datetime-local" aria-label="下次跟进时间" required><button class="secondary" type="submit">保存时间</button></form><form id="progress-form" class="progress-form"><input id="progress-input" placeholder="补充一句最新进展" aria-label="补充进展" maxlength="2000" required><button class="secondary" type="submit">记下</button></form><div class="detail-label">进展记录</div>'+((d.history||[]).slice().reverse().map(e=>'<div class="timeline-event">'+escapeHtml(e.text)+'<small>'+escapeHtml(formatDate(e.at))+'</small></div>').join('')||'<div class="muted">尚无进展记录</div>');
$('#detail-content').querySelectorAll('[data-state]').forEach(b=>b.onclick=()=>updateItem({status:b.dataset.state}));$('#schedule-form').onsubmit=e=>{e.preventDefault();const raw=$('#followup-input').value;if(raw)updateItem({next_followup:raw+':00+08:00',...(i.status==='done'||i.status==='paused'?{status:'open'}:{})});};$('#progress-form').onsubmit=e=>{e.preventDefault();const progress=$('#progress-input').value.trim();if(progress)updateItem({progress});};if(!$('#detail-dialog').open)$('#detail-dialog').showModal();}catch(e){showError(e.message);}}
async function updateItem(body){try{await api('/api/items/'+encodeURIComponent(selectedId),{method:'POST',body:JSON.stringify(body)});await refresh();await openDetail(selectedId);}catch(e){showError(e.message);}}
bindMemoryControls();
const harnessTarget=$('#harness-target');
const harnessSubmit=$('#harness-submit');
let harnessActive=null;
function displayHarnesses(settings){
  harnessActive=settings.target;
  harnessTarget.replaceChildren();
  for(const target of settings.options){
    const option=document.createElement('option');
    option.value=target.id;
    option.textContent=target.label+(target.configured?'':'（未配置）');
    option.disabled=!target.configured;
    option.selected=target.id===harnessActive;
    harnessTarget.append(option);
    if(option.selected)$('#harness-current').textContent='当前服务：'+target.label;
  }
  harnessSubmit.disabled=true;
}
async function loadHarnesses(){
  harnessSubmit.disabled=true;
  $('#harness-result').textContent='';
  try{displayHarnesses(await api('/api/harnesses'));}
  catch(error){$('#harness-result').textContent=error.message;}
}
harnessTarget.onchange=()=>{harnessSubmit.disabled=harnessTarget.value===harnessActive;};
$('#harness-form').onsubmit=async event=>{
  event.preventDefault();
  harnessSubmit.disabled=true;
  harnessTarget.disabled=true;
  $('#harness-result').textContent='正在检查所选服务…';
  try{
    const settings=await api('/api/harnesses',{method:'POST',body:JSON.stringify({target:harnessTarget.value})});
    displayHarnesses(settings);
    $('#harness-result').textContent='切换成功。';
    await refresh();
  }catch(error){
    $('#harness-result').textContent=error.message;
    harnessSubmit.disabled=harnessTarget.value===harnessActive;
  }finally{harnessTarget.disabled=false;}
};
$('#close-detail').onclick=()=>$('#detail-dialog').close();
document.querySelectorAll('[data-view]').forEach(b=>b.onclick=()=>setView(b.dataset.view));$('#search').oninput=render;$('#filter').onchange=render;
$('#pair-form').onsubmit=async e=>{e.preventDefault();showError('');try{const result=await api('/api/pair',{method:'POST',body:JSON.stringify({code:$('#pair-code').value.trim()})});token=result.token;localStorage.setItem('personal-agent-device-token',token);$('#pair-code').value='';await refresh(true);}catch(err){showError(err.message);}};
$('#disconnect').onclick=()=>{forgetDevice();messages=[];data={items:[],memories:[],deliveries:[],connection:{}};$('#detail-dialog').close();if(typeof resetInbox==='function')resetInbox();};
$('#chat-form').onsubmit=async event=>{
  event.preventDefault();
  const input=$('#chat-input');
  const text=input.value;
  if(activeChat || !text.trim())return;
  const sessionToken=token;
  const controller=new AbortController();
  activeChat=controller;
  $('#send').disabled=true;
  showError('');
  messages.push({role:'user',text});
  renderMessages();
  input.value='';
  const pending={role:'assistant',text:''};
  const isCurrent=()=>activeChat===controller&&token===sessionToken;
  const setProgress=p=>{
    if(!isCurrent())return;
    const label=stageLabels[p.stage]||'处理中';
    const sec=Number.isFinite(Number(p.elapsed_s))?Math.floor(Number(p.elapsed_s)):0;
    const statusText=sec>0?`正在处理：${label}（已用时 ${sec} 秒）…`:`正在处理：${label}…`;
    pending.text=statusText;
    if(!messages.includes(pending))messages.push(pending);
    renderMessages();
  };
  const clearPending=()=>{const i=messages.indexOf(pending);if(i>=0){messages.splice(i,1);renderMessages();}};
  try{
    const result=await apiChat({text,message_id:crypto.randomUUID()},setProgress,controller.signal);
    if(!isCurrent())return;
    clearPending();
    if(result.history_visible===false){
      messages.push({role:'assistant',text:result.reply});
      renderMessages();
    }else{
      await refresh(true);
    }
  }catch(error){
    if(!isCurrent())return;
    clearPending();
    if(error.status===401)forgetDevice();
    showError(error.message);
    if(token&&token===sessionToken){try{await refresh(true);}catch(_){}}
  }finally{
    if(activeChat===controller){activeChat=null;$('#send').disabled=false;}
  }
};
$('#chat-input').onkeydown=e=>{if(e.key==='Enter'&&(e.metaKey||e.ctrlKey)){$('#chat-form').requestSubmit();}};
async function loadModel(){try{const m=await api('/api/settings/model');if(m.base_url)$('#model-base').value=m.base_url;if(m.model)$('#model-name').value=m.model;$('#model-result').textContent=m.verified?'连接测试已通过。':m.configured?'已有配置，可以重新测试连接。':'还没有配置模型。';}catch(e){showError(e.message);}}
$('#model-form').onsubmit=async e=>{e.preventDefault();showError('');$('#model-submit').disabled=true;$('#model-result').textContent='正在保存并测试连接……';try{const body={base_url:$('#model-base').value.trim(),model:$('#model-name').value.trim()};if($('#model-key').value.trim())body.api_key=$('#model-key').value.trim();await api('/api/settings/model',{method:'POST',body:JSON.stringify(body)});$('#model-key').value='';await api('/api/settings/model/test',{method:'POST',body:'{}'});$('#model-result').textContent='连接测试通过。现在可以回到对话页，让助手理解你的事情。';await refresh();}catch(e){$('#model-result').textContent='连接尚未确认成功。'+e.message;}finally{$('#model-submit').disabled=false;}};
(async()=>{
  try{
    const health=await api('/health');
    localDevelopment=health.environment==='development';
    if(localDevelopment){
      document.title='个人助手 · 本地开发';
      $('[data-view="model"]').hidden=true;
    }
    showMode(health.mode);
    if(token)await refresh(true);else showPair();
  }catch(e){showPair();showError(e.message);}
})();
