import os
import json
import logging
import requests
import urllib3
from dotenv import load_dotenv

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

class WazuhClient:
    """
    Client for interacting with the Wazuh OpenSearch Indexer.
    """
    def __init__(self, url=None, username=None, password=None):

        load_dotenv()

        self.url = (url or os.getenv("WAZUH_INDEXER_URL")).rstrip("/")
        self.username = username or os.getenv("WAZUH_USERNAME")
        self.password = password or os.getenv("WAZUH_PASSWORD")
        self.verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "True").lower() == "true"
        self.session = self._create_session()

    def _create_session(self):
        session = requests.Session()
        session.auth = (self.username, self.password)
        session.verify = self.verify_ssl
        session.headers.update({
            "Content-Type": "application/json"
        })

        return session

    def test_connection(self):
        try:
            resp = self.session.get(f"{self.url}/", timeout=10)
            logger.info(f"[Wazuh] Connection status: {resp.status_code}")

            if resp.status_code == 200:
                info = resp.json()
                cluster = info.get("cluster_name")
                version = info.get("version", {}).get("number")
                return True, f"Connected to '{cluster}' (v{version})"

            if resp.status_code == 401:
                return False, "Authentication failed — check username/password"
            
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"

        except requests.exceptions.SSLError:
            return False, "SSL Error — disable SSL verification if using self-signed certificates"

        except requests.exceptions.ConnectionError:
            return False, f"Cannot reach indexer at {self.url}"

        except Exception as e:
            logger.exception("Unexpected error while testing connection")
            return False, str(e)

    def search_logs(self, index, query_body):

        search_url = f"{self.url}/{index}/_search"
        logger.info(f"[Wazuh] Searching index: {index}")
        logger.debug(json.dumps(query_body, indent=2))

        try:

            resp = self.session.post(search_url, json=query_body, timeout=30)

            if resp.status_code == 401:
                return False, "Authentication failed"

            if resp.status_code != 200:
                return False, f"HTTP {resp.status_code}: {resp.text[:300]}"

            result = resp.json()

            hits, total_count = self._extract_hits(result)
            aggs = result.get("aggregations", {})

            filtered_hits = self._filter_hits(hits)

            if not filtered_hits and not aggs:
                return True, "No results found."

            formatted = self._format_results(filtered_hits, total_count, aggs)

            return True, formatted

        except requests.exceptions.ConnectionError:
            return False, f"Cannot reach Wazuh indexer at {self.url}"

        except Exception as e:
            logger.exception("Search query failed")
            return False, f"Search error: {str(e)}"

    def get_indices(self):

        try:
            resp = self.session.get(f"{self.url}/_cat/indices/wazuh-*?format=json&h=index,docs.count,store.size", timeout=10)

            if resp.status_code == 200:
                return True, resp.json()

            return False, f"HTTP {resp.status_code}"

        except Exception as e:
            logger.exception("Failed to list indices")
            return False, str(e)

    def _extract_hits(self, result):

        hits = result.get("hits", {}).get("hits", [])
        total = result.get("hits", {}).get("total", {})
        total_count = total.get("value", 0) if isinstance(total, dict) else total
        return hits, total_count

    def _filter_hits(self, hits):

        filtered = []
        for hit in hits:
            level = hit.get("_source", {}).get("rule", {}).get("level", 0)
            if level >= 10:
                filtered.append(hit)

        if not filtered:
            filtered = sorted(
                hits,
                key=lambda h: h.get("_source", {}).get("rule", {}).get("level", 0),
                reverse=True
            )

        return filtered[:5]

    def _format_results(self, hits, total_count, aggregations):

        lines = []

        lines.append("=== QUERY RESULTS ===")
        lines.append(f"Total matching documents: {total_count}")
        lines.append(f"Returned documents: {len(hits)}")

        if aggregations:

            lines.append("\n--- Aggregations ---")
            lines.append(json.dumps(aggregations, indent=2, default=str))

        if hits:

            lines.append("\n--- Documents ---")

            for i, hit in enumerate(hits, 1):
                src = hit.get("_source", {})
                lines.append(f"\n[Document #{i}]")

                self._append_basic_fields(lines, src)
                self._append_rule_fields(lines, src)
                self._append_network_fields(lines, src)
                self._append_misc_fields(lines, src)

        return "\n".join(lines)

    def _append_basic_fields(self, lines, src):
        timestamp = src.get("timestamp", src.get("@timestamp", "N/A"))
        lines.append(f"  timestamp: {timestamp}")

        agent = src.get("agent", {})

        if agent:
            lines.append(f"  agent.name: {agent.get('name','N/A')}")
            lines.append(f"  agent.ip: {agent.get('ip','N/A')}")
            lines.append(f"  agent.id: {agent.get('id','N/A')}")

    def _append_rule_fields(self, lines, src):

        rule = src.get("rule", {})

        if not rule:
            return

        lines.append(f"  rule.id: {rule.get('id','N/A')}")
        lines.append(f"  rule.level: {rule.get('level','N/A')}")
        lines.append(f"  rule.description: {rule.get('description','N/A')}")

        groups = rule.get("groups", [])

        if groups:
            lines.append(f"  rule.groups: {', '.join(groups)}")

    def _append_network_fields(self, lines, src):

        data = src.get("data", {})

        fields = [
            "srcip", "dstip",
            "srcport", "dstport",
            "srcuser", "dstuser",
            "protocol", "action",
            "status", "url",
            "command"
        ]

        for field in fields:

            if field in data:
                lines.append(f"  data.{field}: {data[field]}")

    def _append_misc_fields(self, lines, src):

        decoder = src.get("decoder", {})
        manager = src.get("manager", {})

        if decoder:
            lines.append(f"  decoder.name: {decoder.get('name','N/A')}")

        if manager:
            lines.append(f"  manager.name: {manager.get('name','N/A')}")

        location = src.get("location")

        if location:
            lines.append(f"  location: {location}")

        full_log = src.get("full_log")

        if full_log:
            preview = full_log[:150] + ("..." if len(full_log) > 150 else "")
            lines.append(f"  full_log: {preview}")