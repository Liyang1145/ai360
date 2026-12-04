# AI 360 - API Simulation

import json

from permissions import check_permission


# 模拟 Agent 权限配置
permissions = {
    "read_file": True,
    "search_knowledge": True,
    "execute_action": False
}


# 模拟 Agent 发送的请求
request = {
    "agent_id": "Assistant-001",
    "tool_name": "execute_action",
    "action": "call"
}


print("===== AI 360 API =====")

print("收到 Agent 请求：")

print(json.dumps(request, indent=4, ensure_ascii=False))


# AI 360 检查权限
tool = request["tool_name"]

result = check_permission(tool, permissions)


# AI 360 返回响应
response = {
    "agent_id": request["agent_id"],
    "tool_name": tool,
    "decision": result
}


print("\nAI 360 返回响应：")

print(json.dumps(response, indent=4, ensure_ascii=False))