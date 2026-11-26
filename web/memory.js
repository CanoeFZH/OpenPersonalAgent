'use strict';

const memoryOrigin = {explicit: '你要求记住的', learned: '从对话中记下', edited: '你已纠正'};
let editingMemory = null;

function renderMemories(state) {
  const enabled = state.memory_enabled !== false;
  $('#memory-enabled').checked = enabled;
  $('#memory-status').textContent = enabled
    ? '助手会记住你表达的长期偏好，在相关对话中参考。'
    : '记忆已暂停。你可以继续查看和管理已保存的内容。';
  const cards = state.memories.map(memory => {
    const channel = memory.source_channel === 'wechat' ? '微信' : '助手对话';
    const source = memory.source_text ? '<details><summary>查看来源原话</summary><p>' + escapeHtml(memory.source_text) + '</p></details>' : '';
    const id = escapeHtml(memory.id);
    return '<article class="memory-card"><div><p>' + escapeHtml(memory.text) + '</p><small>' +
      escapeHtml(memoryOrigin[memory.kind] || memoryOrigin.explicit) + ' · ' + channel + ' · ' +
      escapeHtml(formatDate(memory.updated_at || memory.created_at)) + '</small>' + source +
      '</div><div class="memory-actions"><button type="button" class="text-button" data-memory-edit="' + id +
      '">纠正</button><button type="button" class="text-button danger" data-memory-delete="' + id +
      '">删除</button></div></article>';
  });
  $('#memory-list').innerHTML = cards.join('') || '<div class="empty">还没有长期记忆。你可以在微信里说“我习惯先看结论”。</div>';
  document.querySelectorAll('[data-memory-edit]').forEach(button => {
    button.onclick = () => {
      const memory = state.memories.find(entry => entry.id === button.dataset.memoryEdit);
      if (!memory) return;
      editingMemory = memory.id;
      $('#memory-edit-text').value = memory.text;
      $('#memory-edit-error').hidden = true;
      $('#memory-dialog').showModal();
    };
  });
  document.querySelectorAll('[data-memory-delete]').forEach(button => {
    button.onclick = async () => {
      if (!confirm('删除这条长期记忆？相关的原始消息会保留。')) return;
      button.disabled = true;
      try {
        await api('/api/memories/' + encodeURIComponent(button.dataset.memoryDelete), {method: 'DELETE'});
        await refresh();
      } catch (error) { showError(error.message); }
      finally { button.disabled = false; }
    };
  });
}

function bindMemoryControls() {
  const dialog = $('#memory-dialog');
  const toggle = $('#memory-enabled');
  toggle.onchange = async () => {
    const enabled = toggle.checked;
    toggle.disabled = true;
    try {
      const state = await api('/api/settings/memory', {method: 'POST', body: JSON.stringify({enabled})});
      Object.assign(data, state);
      renderMemories(data);
    } catch (error) { toggle.checked = !enabled; showError(error.message); }
    finally { toggle.disabled = false; }
  };
  $('#memory-cancel').onclick = () => dialog.close();
  $('#memory-edit-form').onsubmit = async event => {
    event.preventDefault();
    const text = $('#memory-edit-text').value.trim();
    if (!text || !editingMemory || $('#memory-save').disabled) return;
    $('#memory-save').disabled = true;
    try {
      await api('/api/memories/' + encodeURIComponent(editingMemory), {method: 'POST', body: JSON.stringify({text})});
      dialog.close();
      await refresh();
    } catch (error) {
      if (dialog.open) {
        $('#memory-edit-error').textContent = error.message;
        $('#memory-edit-error').hidden = false;
      } else { showError(error.message); }
    } finally { $('#memory-save').disabled = false; }
  };
}
