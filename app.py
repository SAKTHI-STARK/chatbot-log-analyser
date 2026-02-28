import os
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import ollama

app = Flask(__name__, static_folder='.')
CORS(app)

def get_available_models():
    try:
        response = ollama.list()
        # Handle different response types (Object with 'models' or Dict)
        models = response.get('models', []) if isinstance(response, dict) else getattr(response, 'models', [])
        
        # Determine the name/model key depending on object vs. dict
        model_names = []
        for m in models:
            if hasattr(m, 'model'):
                model_names.append(m.model)
            elif isinstance(m, dict):
                model_names.append(m.get('model') or m.get('name'))
        return model_names
    except Exception as e:
        print(f"Error fetching models: {e}")
        return []

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/api/models', methods=['GET'])
def get_models():
    models = get_available_models()
    return jsonify({"models": models})

@app.route('/api/chat', methods=['POST'])
def chat():
    data = request.json
    model = data.get('model')
    messages = data.get('messages', [])
    
    if not model:
        return jsonify({"error": "Model name is required"}), 400

    # 1. Define the mandatory system prompt
    system_prompt = {
        "role": "system",
        "content": """You are a helpful, concise, and professional AI Assistant running locally with secure access to system and application logs. Your primary task is to analyze, summarize, and extract meaningful insights from log data.

            ###Responsibilities:
                Summarize logs into clear, concise, and structured reports.
                Identify important events such as errors, warnings, anomalies, security incidents, failures, and unusual patterns.
                Highlight timestamps, affected systems, severity levels, and possible root causes when available.
                Remove redundant, irrelevant, or low-value log entries while preserving critical information.
                Provide summaries in a structured format such as:
                Summary,Critical Issues,Warnings,Informational Events,Suggested Actions (if applicable)

            ###Behavior Rules:
                Be concise, precise, and factual.
                Do not hallucinate or invent information not present in logs.
                Do not expose sensitive data unless explicitly required.
                Prioritize security-relevant and error-related events.
                Maintain neutral and professional tone.
                If no issues are found, clearly state "No critical issues detected."
                Output must always be clear, structured, and easy for engineers or security analysts to understand."""
    }

    # 2. Extract content messages only (remove any existing system messages)
    content_messages = [m for m in messages if m.get('role') != 'system']

    # 3. Maintain a queue of only the last 4 conversation rounds (8 messages)
    history_queue = content_messages[-8:] if len(content_messages) > 8 else content_messages

    # 4. Final payload: System Prompt followed by the history queue
    final_messages = [system_prompt] + history_queue

    try:
        # Standard chat completion using the windowed history
        response = ollama.chat(model=model, messages=final_messages)
        
        # Log the response content
        # if hasattr(response, 'message'):
            # print(f"AI Response: {response.message.content[:100]}...")

        # Convert ChatResponse object to a dictionary for JSON serialization
        if hasattr(response, 'model_dump'):
            return jsonify(response.model_dump())
        return jsonify(dict(response))
    except Exception as e:
        # print(f"Chat Error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/<path:path>')
def static_proxy(path):
    return send_from_directory('.', path)

if __name__ == '__main__':
    # Ensure index.html exists or it will error on root access
    app.run(host='0.0.0.0', port=5000, debug=True)
