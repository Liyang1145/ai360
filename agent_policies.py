# AI 360 - Unified Agent Security Policies
# Day 8: 统一安全策略数据结构

AGENT_POLICIES = {
    "Assistant-001": {
        "enabled": True,

        "allowed_resources": [
            "demo_files/guide.txt",
            "knowledge/general"
        ],

        "tools": {
            "read_file": {
                "risk_level": "low",
                "action": "allow"
            },

            "search_knowledge": {
                "risk_level": "low",
                "action": "allow"
            },

            "execute_action": {
                "risk_level": "high",
                "action": "deny"
            }
        },

        "default_action": "deny"
    }
}
