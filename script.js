document.addEventListener('DOMContentLoaded', () => {
    const modelSelect = document.getElementById('model-select');
    const refreshBtn = document.getElementById('refresh-models');
    const statusDot = document.getElementById('connection-status');
    const statusText = document.getElementById('status-text');
    const chatForm = document.getElementById('chat-form');
    const chatInput = document.getElementById('user-input');
    const chatMessages = document.getElementById('chat-messages');
    const sendBtn = document.getElementById('send-btn');

    const wazuhUrl = document.getElementById('wazuh-url');
    const wazuhUser = document.getElementById('wazuh-user');
    const wazuhPass = document.getElementById('wazuh-pass');
    const wazuhSsl = document.getElementById('wazuh-ssl');
    const wazuhConnectBtn = document.getElementById('wazuh-connect-btn');
    const wazuhStatusDot = document.getElementById('wazuh-status-dot');
    const wazuhStatusText = document.getElementById('wazuh-status-text');

    const quickActionBtns = document.querySelectorAll('.quick-action-btn');

    let isProcessing = false;
    let chatHistory = [];

    const escapeHTML = (text) => {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    };

    // --- Model Discovery ---
    const fetchModels = async () => {
        try {
            statusDot.className = 'dot connecting';
            statusText.textContent = 'Connecting...';

            const response = await fetch('/api/models');
            const data = await response.json();

            if (data.models && data.models.length > 0) {
                modelSelect.innerHTML = '';
                data.models.forEach(model => {
                    const option = document.createElement('option');
                    option.value = model;
                    option.textContent = model;
                    modelSelect.appendChild(option);
                });
                statusDot.className = 'dot online';
                statusText.textContent = 'Ollama Online';
                sendBtn.disabled = false;
            } else {
                modelSelect.innerHTML = '<option value="" disabled selected>No models found</option>';
                statusDot.className = 'dot offline';
                statusText.textContent = 'No Models';
                sendBtn.disabled = true;
            }
        } catch (err) {
            statusDot.className = 'dot offline';
            statusText.textContent = 'Ollama Offline';
            sendBtn.disabled = true;
        }
    };

    // --- Wazuh Connection ---
    const checkWazuhStatus = async () => {
        try {
            const response = await fetch('/api/wazuh/status');
            const data = await response.json();
            updateWazuhUI(data.connected, data.message);
        } catch (err) {
            updateWazuhUI(false, 'Cannot check status');
        }
    };

    const updateWazuhUI = (connected, message) => {
        wazuhStatusDot.className = connected ? 'dot online' : 'dot offline';
        wazuhStatusText.textContent = message || (connected ? 'Connected' : 'Not connected');
        wazuhConnectBtn.textContent = connected ? 'Connected' : 'Connect';
        wazuhConnectBtn.classList.toggle('connected', connected);
    };

    const connectWazuh = async () => {
        const url = wazuhUrl.value.trim();
        const username = wazuhUser.value.trim();
        const password = wazuhPass.value.trim();
        const verifySsl = wazuhSsl.checked;

        if (!url) {
            wazuhStatusText.textContent = 'Enter indexer URL';
            wazuhStatusDot.className = 'dot offline';
            return;
        }

        wazuhStatusDot.className = 'dot connecting';
        wazuhStatusText.textContent = 'Connecting...';
        wazuhConnectBtn.disabled = true;

        try {
            const response = await fetch('/api/wazuh/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url, username, password, verify_ssl: verifySsl })
            });
            const data = await response.json();
            updateWazuhUI(data.connected, data.message);
        } catch (err) {
            updateWazuhUI(false, 'Connection failed');
        } finally {
            wazuhConnectBtn.disabled = false;
        }
    };

    wazuhConnectBtn.addEventListener('click', connectWazuh);

    // --- Chat ---
    const addMessage = (role, content = '') => {
        const welcome = chatMessages.querySelector('.welcome-message');
        if (welcome) welcome.remove();

        const messageDiv = document.createElement('div');
        messageDiv.className = `message ${role} glass-card animate-fade-in`;

        const contentDiv = document.createElement('div');
        contentDiv.className = 'message-content';
        if (content) {
            contentDiv.innerHTML = escapeHTML(content).replace(/\n/g, '<br>');
        }

        messageDiv.appendChild(contentDiv);
        chatMessages.appendChild(messageDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;

        return contentDiv;
    };

    const addThinking = () => {
        const welcome = chatMessages.querySelector('.welcome-message');
        if (welcome) welcome.remove();

        const div = document.createElement('div');
        div.className = 'message assistant glass-card animate-fade-in';
        div.id = 'thinking-indicator';

        const content = document.createElement('div');
        content.className = 'message-content thinking-content';
        content.innerHTML = `
            <div class="thinking-icon">
                <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/>
                    <path d="m9 12 2 2 4-4"/>
                </svg>
            </div>
            <span class="thinking-text">Investigating — querying Wazuh and analyzing security data</span>
            <span class="thinking-dots"><span>.</span><span>.</span><span>.</span></span>
        `;

        div.appendChild(content);
        chatMessages.appendChild(div);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    };

    const removeThinking = () => {
        const el = document.getElementById('thinking-indicator');
        if (el) el.remove();
    };

    const handleSubmit = async (e) => {
        if (e) e.preventDefault();
        const userInput = chatInput.value.trim();
        const selectedModel = modelSelect.value;

        if (!userInput || !selectedModel || isProcessing) return;

        addMessage('user', userInput);
        chatInput.value = '';
        chatInput.style.height = 'auto';

        const messages = [...chatHistory, { role: 'user', content: userInput }];
        chatHistory = messages;

        isProcessing = true;
        sendBtn.disabled = true;
        addThinking();

        try {
            const response = await fetch('/api/chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ model: selectedModel, messages })
            });

            if (!response.ok) throw new Error('Request failed');

            removeThinking();

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            const aiContentDiv = addMessage('assistant');
            let aiFullContent = '';

            while (true) {
                const { done, value } = await reader.read();
                if (done) break;

                const chunk = decoder.decode(value, { stream: true });
                aiFullContent += chunk;
                aiContentDiv.innerHTML = escapeHTML(aiFullContent).replace(/\n/g, '<br>');
                chatMessages.scrollTop = chatMessages.scrollHeight;
            }

            chatHistory.push({ role: 'assistant', content: aiFullContent });

        } catch (err) {
            removeThinking();
            addMessage('assistant', 'Error communicating with the server. Check that Ollama is running.');
        } finally {
            isProcessing = false;
            sendBtn.disabled = false;
        }
    };

    // Quick action buttons
    quickActionBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            if (!isProcessing) {
                chatInput.value = btn.dataset.prompt;
                handleSubmit();
            }
        });
    });

    // Auto-resize textarea
    chatInput.addEventListener('input', () => {
        chatInput.style.height = 'auto';
        chatInput.style.height = (chatInput.scrollHeight) + 'px';
    });

    // Enter to send
    chatInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            handleSubmit(e);
        }
    });

    chatForm.addEventListener('submit', handleSubmit);
    refreshBtn.addEventListener('click', fetchModels);

    fetchModels();
    checkWazuhStatus();
});
