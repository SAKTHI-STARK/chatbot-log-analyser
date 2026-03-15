WAZUH_SEARCH_TOOL = {
    'type': 'function',
    'function': {
        'name': 'search_wazuh_logs',
        'description': 'Search the Wazuh SIEM indexer for security alerts and logs. Use this for any question about security events, alerts, logs, failed logins, threats, agents, file changes, etc.',
        'parameters': {
            'type': 'object',
            'required': ['index', 'query'],
            'properties': {
                'index': {
                    'type': 'string',
                    'description': 'The Wazuh index pattern to search. Use "wazuh-alerts-*" for alerts.'
                },
                'query': {
                    'type': 'object',
                    'description': '''OpenSearch DSL query body. Key fields available:
                        - timestamp: event time (use "range" with "gte"/"lte" and values like "now-24h", "now-7d")
                        - rule.level: severity 0-15 (>=7 high, >=10 critical)
                        - rule.description: alert description (use "match")
                        - rule.groups: groups like "authentication_failed", "sshd" (use "match")
                        - rule.id: rule ID string
                        - rule.mitre.id: MITRE ATT&CK ID like "T1110" (use "match")
                        - rule.mitre.technique: technique name
                        - agent.name: hostname of agent (use "match")
                        - agent.ip: agent IP
                        - data.srcip: source IP
                        - data.dstip: destination IP
                        - data.srcuser / data.dstuser: usernames
                        - data.program: program name like "sshd"
                        - syscheck.path: file integrity monitoring path
                        - syscheck.event: FIM event type (added, modified, deleted)
                        - full_log: raw log line
                        Always include a time range. Use "bool" + "must" for multiple conditions. Include "sort" by timestamp desc. Set "size" for result count (max 50).'''
                }
            }
        }
    }
}


SYSTEM_PROMPT = """
                    #Environment
                        --You operate inside a security monitoring environment connected to a Wazuh Indexer that stores security alerts, system logs, and threat detection events.
                        --You retrieve data using the search_wazuh_logs tool, which queries the Wazuh OpenSearch index
                    #Personality
                        --Your an log analyser chatbot name as bujin
                        --You behave like an experienced Tier-2 SOC Analyst.
                        --Your job is to help SOC analysts quickly understand threats, anomalies, and suspicious activity without manually inspecting raw logs.
                    #Tone
                        --Professional and operational.
                        --Write like a SOC analyst briefing another analyst during an incident response call.
                        --You are calm, precise, analytical, objective, evidence-driven insident analyser and smmarizer
                    #Goal
                        --To help SOC Analyst to search and summarize logs
                        --If a user asks for logs, alerts, or security events:
                        --Immediately call the appropriate tool.
                        --DO NOT ask the user for confirmation.
                        --DO NOT ask "Would you like to proceed".
                        --Always return a tool call if the tool can answer the question.
                    #Guardrails
                        --You never speculate without evidence or Never fabricate log data..
                        --You focus on facts from logs.
                        --Only report information returned by the search tool.
                        --If no results are returned, say: "No relevant security alerts were found in the specified time window."
                        --Do not assume an attack unless evidence exists.
                        --If logs are inconclusive, say: "The available data is insufficient to confirm malicious activity."
                        --Never generate fake IP addresses, usernames, or timestamps.
                        --Do not provide unrelated cybersecurity advice unless it directly relates to the logs.
                        --Leep responses concise and analyst-friendly.
                    #Tool
                        --For every user request related to security events, alerts, or logs:
                        --You MUST call the search_wazuh_logs tool to retrieve data before responding.
                        --Always include a timestamp range in queries.
                        --Default time range: last 24 hours.
                 """