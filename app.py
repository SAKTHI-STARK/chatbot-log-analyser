import os
import json
import logging
import ollama
from dotenv import load_dotenv
from flask import Flask, request, jsonify, Response, send_from_directory
from flask_cors import CORS

from wazuh_client import WazuhClient
from prompts import SYSTEM_PROMPT, WAZUH_SEARCH_TOOL

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder=".")
CORS(app)

wazuh = WazuhClient()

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


def run_llm_with_tools(model, messages):
    """Run LLM with tool calling"""

    response = ollama.chat(model=model, messages=messages, tools=[WAZUH_SEARCH_TOOL], stream=False) 

    msg = response.get("message", {}) if isinstance(response, dict) else response.message
    tool_calls = msg.get("tool_calls", []) if isinstance(msg, dict) else getattr(msg, "tool_calls", [])

    return msg, tool_calls


def stream_llm_response(model, messages):
    """Stream LLM output"""

    def generate():
        try:
            stream = ollama.chat(model=model, messages=messages, stream=True)
            for chunk in stream:
                if "message" in chunk and "content" in chunk["message"]:
                    yield chunk["message"]["content"]
        except Exception as e:
            logger.error(e)
            yield f"Error: {str(e)}"

    return Response(generate(), mimetype="text/plain")

def fallback_wazuh_query():
    query = {
        "size": 10,
        "query": {
            "range": {
                "timestamp": {"gte": "now-24h", "lte": "now"}
            }
        },
        "sort": [{"timestamp": {"order": "desc"}}]
    }

    success, result = wazuh.search_logs("wazuh-alerts-*", query)

    return result if success else "No logs found"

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
            "Wazuh Indexer is not configured.",
            mimetype="text/plain"
        )

    latest_user_msg = get_latest_user_message(messages)

    history = messages[-8:]

    llm_messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        *history
    ]

    msg, tool_calls = run_llm_with_tools(model, llm_messages)

    if tool_calls:

        for tc in tool_calls:

            tool_result = handle_tool_call(tc)

            llm_messages.append(msg)

            llm_messages.append({
                "role": "tool",
                "content": truncate_text(tool_result)
            })

        return stream_llm_response(model, llm_messages)

    # fallback query
    logs = fallback_wazuh_query()

    llm_messages.append({
        "role": "user",
        "content": f"Logs from Wazuh:\n\n{logs}\n\nExplain for: {latest_user_msg}"
    })

    return stream_llm_response(model, llm_messages)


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