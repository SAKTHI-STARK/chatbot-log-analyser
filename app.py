import os
import re
import json
import logging
from types import SimpleNamespace
from datetime import datetime, timezone, timedelta

import ollama
from dotenv import load_dotenv
from flask import Flask, request, jsonify, Response, send_from_directory
from flask_cors import CORS

from wazuh_client import WazuhClient
from prompts import build_system_prompt, WAZUH_SEARCH_TOOL

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder=".")
CORS(app)

wazuh = WazuhClient()

MAX_TOOL_ROUNDS = 3


def get_available_models():
    """Fetch models available in Ollama"""
    try:
        response = ollama.list()
        models = response.get("models", []) if isinstance(response, dict) else response.models
        return [m.get("model") if isinstance(m, dict) else m.model for m in models]
    except Exception as e:
        logger.error(f"Error fetching models: {e}")
        return []


def wazuh_is_configured():
    return "YOUR_WAZUH_INDEXER_IP" not in os.getenv("WAZUH_INDEXER_URL")


def get_latest_user_message(messages):
    """Extract latest user message"""
    for m in reversed(messages):
        if m.get("role") == "user":
            return m.get("content", "")
    return ""


def limit_query_size(query_body, max_size=10):
    query_body["size"] = min(query_body.get("size", max_size), max_size)
    if "sort" not in query_body:
        query_body["sort"] = [{"timestamp": {"order": "desc"}}]

    return query_body


def truncate_text(text, limit=3000):
    text = str(text)
    if len(text) > limit:
        return text[:limit] + "\n... (truncated)"
    return text


def get_current_time_str():
    """Get current time as a human-readable string with timezone."""
    ist = timezone(timedelta(hours=5, minutes=30))
    now = datetime.now(ist)
    return now.strftime("%Y-%m-%d %H:%M:%S %Z (IST)")


def handle_tool_call(tool_call):
    """Execute LLM tool calls"""

    func_name = tool_call.function.name
    args = tool_call.function.arguments

    logger.info(f"[Tool] {func_name}")
    logger.debug(f"[Tool Args] {json.dumps(args, indent=2)}")

    if func_name != "search_wazuh_logs":
        return f"Unknown tool: {func_name}"

    index = args.get("index", "wazuh-alerts-*")
    query_body = limit_query_size(args.get("query", {}))

    success, result = wazuh.search_logs(index, query_body)

    logger.info(f"[Wazuh Search] success={success}")

    return result


def execute_raw_search(args):
    """Execute a Wazuh search directly from parsed arguments dict."""
    index = args.get("index", "wazuh-alerts-*")
    query_body = limit_query_size(args.get("query", {}))

    success, result = wazuh.search_logs(index, query_body)
    logger.info(f"[Wazuh Direct Search] success={success}")
    return result


def extract_tool_call_from_text(content):
    """
    Fallback parser: some smaller models output tool calls as raw JSON text
    instead of structured tool_calls. This function detects and parses them.
    Returns (tool_name, arguments_dict) or None.
    """
    if not content:
        return None

    # Try to find JSON blocks that look like tool calls
    # Pattern 1: {"name": "search_wazuh_logs", "arguments": {...}}
    json_patterns = re.findall(r'\{[^{}]*"name"\s*:\s*"search_wazuh_logs"[^{}]*"arguments"\s*:\s*(\{.*?\})\s*\}', content, re.DOTALL)
    for match in json_patterns:
        try:
            args = json.loads(match)
            logger.info("[Fallback Parser] Extracted tool call from text (pattern 1)")
            return ("search_wazuh_logs", args)
        except json.JSONDecodeError:
            continue

    # Pattern 2: Look for any JSON with "index" and "query" keys (direct arguments)
    json_blocks = re.findall(r'```(?:json)?\s*(\{.*?\})\s*```', content, re.DOTALL)
    for block in json_blocks:
        try:
            parsed = json.loads(block)
            # Check if it looks like tool call wrapper
            if "name" in parsed and "arguments" in parsed and "search_wazuh_logs" in str(parsed.get("name", "")):
                args = parsed["arguments"]
                logger.info("[Fallback Parser] Extracted tool call from code block (wrapper)")
                return ("search_wazuh_logs", args)
            # Check if it looks like direct search arguments
            if "index" in parsed or "query" in parsed:
                logger.info("[Fallback Parser] Extracted search args from code block")
                return ("search_wazuh_logs", parsed)
        except json.JSONDecodeError:
            continue

    # Pattern 3: Find any JSON object with "index" and "query" anywhere in text
    all_json = re.findall(r'\{[\s\S]*?"(?:index|query)"[\s\S]*?\}', content)
    for block in all_json:
        # Try increasingly larger substrings to find valid JSON
        brace_count = 0
        end_idx = -1
        for i, ch in enumerate(block):
            if ch == '{':
                brace_count += 1
            elif ch == '}':
                brace_count -= 1
                if brace_count == 0:
                    end_idx = i
                    break
        if end_idx > 0:
            try:
                parsed = json.loads(block[:end_idx + 1])
                if "index" in parsed or "query" in parsed:
                    logger.info("[Fallback Parser] Extracted search args from raw text")
                    return ("search_wazuh_logs", parsed)
            except json.JSONDecodeError:
                pass

    return None


def run_llm_with_tools(model, messages):
    """Run LLM with tool calling (non-streaming, expects tool calls)"""

    response = ollama.chat(model=model, messages=messages, tools=[WAZUH_SEARCH_TOOL], stream=False) 

    msg = response.get("message", {}) if isinstance(response, dict) else response.message
    tool_calls = msg.get("tool_calls", []) if isinstance(msg, dict) else getattr(msg, "tool_calls", [])

    # --- Fallback: detect tool calls in text content for models that don't use structured tool_calls ---
    if not tool_calls:
        content = msg.get("content", "") if isinstance(msg, dict) else getattr(msg, "content", "")
        parsed = extract_tool_call_from_text(content)
        if parsed:
            func_name, args = parsed
            logger.info(f"[Fallback] Model output tool call as text, converting to structured call")
            # Create a synthetic tool call object
            synthetic_tc = SimpleNamespace(
                function=SimpleNamespace(name=func_name, arguments=args)
            )
            tool_calls = [synthetic_tc]
            # Clear the text content since it was actually a tool call, not a user-facing message
            if isinstance(msg, dict):
                msg["content"] = ""
            else:
                msg.content = ""

    return msg, tool_calls


def stream_final_response(model, messages):
    """Stream the final LLM response WITHOUT tools to prevent further tool calls."""

    def generate():
        try:
            # Do NOT pass tools here — this forces a text-only response
            stream = ollama.chat(model=model, messages=messages, stream=True)
            for chunk in stream:
                if isinstance(chunk, dict):
                    content = chunk.get("message", {}).get("content", "")
                else:
                    content = getattr(getattr(chunk, "message", None), "content", "")
                if content:
                    yield content
        except Exception as e:
            logger.error(e)
            yield f"Error: {str(e)}"

    return Response(generate(), mimetype="text/plain")


def msg_to_dict(msg, tool_calls):
    """Convert an Ollama message object to a dict for appending to history."""
    if isinstance(msg, dict):
        return msg
    return {
        'role': 'assistant',
        'content': getattr(msg, 'content', '') or '',
        'tool_calls': [
            {
                'function': {
                    'name': tc.function.name,
                    'arguments': tc.function.arguments
                }
            } for tc in tool_calls
        ]
    }


@app.route("/")
def index():
    return send_from_directory(".", "index.html")


@app.route("/api/models", methods=["GET"])
def get_models():
    return jsonify({"models": get_available_models()})


@app.route("/api/wazuh/status")
def wazuh_status():
    success, msg = wazuh.test_connection()
    return jsonify({"connected": success, "message": msg})


@app.route("/api/wazuh/config", methods=["POST"])
def update_wazuh_config():
    global wazuh

    data = request.json or {}

    os.environ["WAZUH_INDEXER_URL"] = data.get("url", "")
    os.environ["WAZUH_USERNAME"] = data.get("username", "")
    os.environ["WAZUH_PASSWORD"] = data.get("password", "")
    os.environ["WAZUH_VERIFY_SSL"] = str(data.get("verify_ssl", False)).lower()

    wazuh = WazuhClient()

    success, msg = wazuh.test_connection()

    return jsonify({"connected": success, "message": msg})


@app.route("/api/wazuh/indices")
def wazuh_indices():
    success, data = wazuh.get_indices()
    return jsonify({"indices": data}) if success else jsonify({"error": data}), 500


@app.route("/api/chat", methods=["POST"])
def chat():

    data = request.json or {}
    model = data.get("model")
    messages = data.get("messages", [])

    if not model:
        return jsonify({"error": "Model name required"}), 400

    if not wazuh_is_configured():
        return Response(
            "Wazuh Indexer is not configured. Please connect your Wazuh Indexer in the sidebar.",
            mimetype="text/plain"
        )

    # Build messages with dynamic time-aware system prompt
    current_time = get_current_time_str()
    system_prompt = build_system_prompt(current_time)

    history = messages[-8:]

    llm_messages = [
        {"role": "system", "content": system_prompt},
        *history
    ]

    # --- Tool call loop with max retries ---
    for round_num in range(MAX_TOOL_ROUNDS):
        msg, tool_calls = run_llm_with_tools(model, llm_messages)

        if not tool_calls:
            # No tool calls — LLM wants to respond directly.
            # If we already have tool results from previous rounds, stream final response.
            # If this is round 0 and no tool calls, the LLM chose not to use tools — just stream.
            break

        logger.info(f"[Tool Round {round_num + 1}/{MAX_TOOL_ROUNDS}] Processing {len(tool_calls)} tool call(s)")

        # Append the assistant's tool-calling message
        llm_messages.append(msg_to_dict(msg, tool_calls))

        # Execute each tool call and append results
        for tc in tool_calls:
            tool_result = handle_tool_call(tc)
            llm_messages.append({
                "role": "tool",
                "content": truncate_text(tool_result)
            })

    # --- Final response: stream WITHOUT tools to prevent further tool call generation ---
    return stream_final_response(model, llm_messages)


@app.route("/<path:path>")
def static_proxy(path):
    return send_from_directory(".", path)


if __name__ == "__main__":

    logger.info("Starting server http://0.0.0.0:5000")

    if wazuh_is_configured():
        success, msg = wazuh.test_connection()
        logger.info(f"Wazuh connection: {msg}")
    else:
        logger.warning("Wazuh indexer not configured")

    app.run(host="0.0.0.0", port=5000)