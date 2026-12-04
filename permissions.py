# AI 360 - Permission Module

def check_permission(tool_name, permissions):

    if permissions[tool_name] == True:
        return "允许"

    else:
        return "拒绝"