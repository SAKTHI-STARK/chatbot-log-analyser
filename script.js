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
    const addMessage = (role, content) => {
        const messageDiv = document.createElement('div');
        messageDiv.className = `message ${role} glass-card animate-fade-in`;

        // Basic Markdown-ish line break handling
        const formattedContent = escapeHTML(content).replace(/\n/g, '<br>');

        messageDiv.innerHTML = `
            <div class="message-content">
                ${formattedContent}
            </div>
        `;

        chatMessages.appendChild(messageDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    };

    const handleChatSubmit = async (e) => {
        e.preventDefault();
        const userInput = chatInput.value.trim();
        const selectedModel = modelSelect.value;

        if (!userInput || !selectedModel || isProcessing) return;

        // Add user message to UI
        addMessage('user', userInput);
        chatInput.value = '';
        chatInput.style.height = 'auto'; // Reset height

        // Prepare API request
        const messages = [...chatHistory, { role: 'user', content: userInput }];
        chatHistory = messages;

        isProcessing = true;
        sendBtn.disabled = true;

        // Add a "Thinking..." indicator
        const typingIndicator = document.createElement('div');
        typingIndicator.className = 'message assistant glass-card typing-indicator-msg';
        typingIndicator.innerHTML = '<div class="typing-dots"><span>.</span><span>.</span><span>.</span></div>';
        chatMessages.appendChild(typingIndicator);
        chatMessages.scrollTop = chatMessages.scrollHeight;

        try {
            const response = await fetch('/api/chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ model: selectedModel, messages })
            });

            const data = await response.json();

            // Remove typing indicator
            chatMessages.removeChild(typingIndicator);

            if (data.message && data.message.content) {
                const aiContent = data.message.content;
                addMessage('assistant', aiContent);
                chatHistory.push({ role: 'assistant', content: aiContent });
            } else if (data.error) {
                addMessage('assistant', `Error: ${data.error}`);
            }
        } catch (err) {
            console.error('Chat error:', err);
            chatMessages.removeChild(typingIndicator);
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

    // Event Listeners
    chatForm.addEventListener('submit', handleChatSubmit);
    refreshBtn.addEventListener('click', fetchModels);

    // Initial load
    fetchModels();
});
