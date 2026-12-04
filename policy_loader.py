# AI 360 - Policy Loader
# Day 9: 安全策略加载模块

from agent_policies import AGENT_POLICIES
from policy_validator import validate_policy


def load_policies(policies=None):
    # 默认使用正式策略配置
    if policies is None:
        policies = AGENT_POLICIES

    # 检查整体配置
    if not isinstance(policies, dict) or not policies:
        raise ValueError("策略配置必须是非空字典")

    # 逐个检查 Agent 策略
    for agent_id, policy in policies.items():

        valid, message = validate_policy(
            agent_id, policy
        )

        if not valid:
            raise ValueError(
                f"Agent {agent_id} 策略无效: {message}"
            )

    # 全部通过才返回策略
    return policies


if __name__ == "__main__":
    try:
        policies = load_policies()
        print("正常测试: 策略加载成功")
        print("Agent 数量:", len(policies))

        # 模拟错误策略，验证是否拒绝
        invalid_policies = {
            "Test-Agent": {
                "enabled": "yes"
            }
        }

        try:
            load_policies(invalid_policies)
            print("异常测试失败: 错误策略被接受")

        except ValueError as error:
            print("异常测试: 成功拒绝无效策略")
            print("拒绝原因:", error)

    except ValueError as error:
        print("正式策略加载失败:", error)
