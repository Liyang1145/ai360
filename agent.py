# AI 360 - Agent Configuration
from permissions import check_permission
agent = {
    "name": "Assistant-001",

    "tools": [
        "read_file",
        "search_knowledge",
        "execute_action"
    ],
    "permissions": {
    "read_file": True,
    "search_knowledge": True,
    "execute_action": False
},

    "status": "running"
}

print("===== AI 360 Agent =====")

print("Agent Name:", agent["name"])

print("Available Tools:")

for tool in agent["tools"]:
    print("-", tool)
    print("Tool Permissions:")

for tool in agent["tools"]:
    print("-", tool, "=>", agent["permissions"][tool])

print("Agent Status:", agent["status"])
# AI 360 - Permission Check



print("\n===== AI 360 Permission Check =====")

for tool in agent["tools"]:

    result = check_permission(tool, agent["permissions"])

    print(tool, "=>", result)