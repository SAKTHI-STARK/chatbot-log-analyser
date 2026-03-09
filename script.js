document.addEventListener('DOMContentLoaded', () => {
    const modelSelect = document.getElementById('model-select');
    const refreshBtn = document.getElementById('refresh-models');
    const statusDot = document.getElementById('connection-status');
    const statusText = document.getElementById('status-text');
    const chatForm = document.getElementById('chat-form');
    const chatInput = document.getElementById('user-input');
    const chatMessages = document.getElementById('chat-messages');
    const sendBtn = document.getElementById('send-btn');

    let isProcessing = false;
    let chatHistory = [];

    // Helper: Escape HTML for security
    const escapeHTML = (text) => {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    };

    // 1. Model Discovery Logic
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
                statusText.textContent = 'No Models available';
                sendBtn.disabled = true;
            }
        } catch (err) {
            console.error('Failed to fetch models:', err);
            statusDot.className = 'dot offline';
            statusText.textContent = 'Ollama Offline';
            sendBtn.disabled = true;
        }
    };

    // 2. Chat Logic
    const addMessage = (role, content = '') => {
        const messageDiv = document.createElement('div');
        messageDiv.className = `message ${role} glass-card animate-fade-in`;

        const contentDiv = document.createElement('div');
        contentDiv.className = 'message-content';
        contentDiv.innerHTML = content ? escapeHTML(content).replace(/\n/g, '<br>') : '';

        messageDiv.appendChild(contentDiv);
        chatMessages.appendChild(messageDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;

        return contentDiv; // Return for streaming updates
    };

    const handleChatSubmit = async (e) => {
        e.preventDefault();
        const userInput = chatInput.value.trim();
        const selectedModel = modelSelect.value;

        if (!userInput || !selectedModel || isProcessing) return;

        // Add user message to UI
        addMessage('user', userInput);
        chatInput.value = '';
        chatInput.style.height = 'auto';

        const messages = [...chatHistory, { role: 'user', content: userInput }];
        chatHistory = messages;

        isProcessing = true;
        sendBtn.disabled = true;

        try {
            const response = await fetch('/api/chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ model: selectedModel, messages })
            });

            if (!response.ok) throw new Error('Network response was not ok');

            const reader = response.body.getReader();
            const decoder = new TextDecoder();

            // Create AI message container
            const aiContentDiv = addMessage('assistant');
            let aiFullContent = '';

            while (true) {
                const { done, value } = await reader.read();
                if (done) break;

                const chunk = decoder.decode(value, { stream: true });
                aiFullContent += chunk;

                // Update UI in real-time
                aiContentDiv.innerHTML = escapeHTML(aiFullContent).replace(/\n/g, '<br>');
                chatMessages.scrollTop = chatMessages.scrollHeight;
            }

            chatHistory.push({ role: 'assistant', content: aiFullContent });

        } catch (err) {
            console.error('Chat error:', err);
            addMessage('assistant', 'Sorry, I encountered an error communicating with Ollama.');
        } finally {
            isProcessing = false;
            sendBtn.disabled = false;
        }
    };

    // Auto-resize textarea
    chatInput.addEventListener('input', () => {
        chatInput.style.height = 'auto';
        chatInput.style.height = (chatInput.scrollHeight) + 'px';
    });

    // Enter to send (Shift + Enter for new line)
    chatInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            handleChatSubmit(e);
        }
    });

    // Event Listeners
    chatForm.addEventListener('submit', handleChatSubmit);
    refreshBtn.addEventListener('click', fetchModels);

    // Initial load
    fetchModels();
});
