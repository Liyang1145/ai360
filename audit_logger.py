# AI 360 - Security Audit Logger
# Day 12 任务 1：结构化审计事件生成器

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


_LINK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")

def create_audit_event(
    agent_id,
    tool_name,
    resource,
    decision,
    executed,
    status,
    request_id=None,
    *,
    event_id=None,
    correlation_id=None
):
    """
    创建一条结构化审计事件。
    当前只生成数据，不写入文件。
    """

    event = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "agent_id": agent_id,
        "tool_name": tool_name,
        "resource": resource,
        "decision": decision,
        "executed": executed,
        "status": status
    }

    if request_id is not None:
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("request_id 必须是非空字符串")
        event["request_id"] = request_id

    # These are correlation metadata, never security authorizations.
    for field_name, identifier in (("event_id", event_id), ("correlation_id", correlation_id)):
        if identifier is not None:
            if not isinstance(identifier, str) or not _LINK_ID.fullmatch(identifier):
                raise ValueError(f"{field_name} must be a nonempty string of at most 128 characters")
            event[field_name] = identifier

    return event

def save_audit_event(event, log_path=None):
    """
    将审计事件追加保存到本地 JSONL 文件。
    """

    if not isinstance(event, dict):
        raise ValueError("审计事件必须是字典")

    if log_path is None:
        log_path = (
            Path(__file__).resolve().parent
            / "logs"
            / "audit.jsonl"
        )
    else:
        log_path = Path(log_path)

    # 创建日志目录
    log_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # 每个事件保存为一行 JSON
    json_line = json.dumps(
        event,
        ensure_ascii=False,
        allow_nan=False
    )

    with log_path.open(
        "a",
        encoding="utf-8"
    ) as file:
        file.write(json_line + "\n")
        # 本地模拟日志使用同步刷盘，减少缓冲导致的记录丢失风险。
        # 注意：不提供跨进程原子追加或停电后绝对持久性的保证。
        file.flush()
        os.fsync(file.fileno())

    return True


if __name__ == "__main__":

    # 测试 1：正常操作
    normal_event = create_audit_event(
        agent_id="Assistant-001",
        tool_name="read_file",
        resource="demo_files/guide.txt",
        decision="allow",
        executed=True,
        status="success"


    )

    print("正常操作审计记录：")
    print(json.dumps(
        normal_event,
        ensure_ascii=False,
        indent=4
    ))

    assert normal_event["decision"] == "allow"
    assert normal_event["executed"] is True
    assert normal_event["status"] == "success"

    print("测试 1 通过：正常操作记录正确")


    # 测试 2：越权资源被拒绝
    denied_event = create_audit_event(
        agent_id="Assistant-001",
        tool_name="read_file",
        resource="demo_files/secret.txt",
        decision="deny",
        executed=False,
        status="blocked"
    )

    print("\n拒绝操作审计记录：")
    print(json.dumps(
        denied_event,
        ensure_ascii=False,
        indent=4
    ))

    assert denied_event["decision"] == "deny"
    assert denied_event["executed"] is False
    assert denied_event["status"] == "blocked"

    print("测试 2 通过：拒绝操作记录正确")

    # 测试 3：时间字段存在
    assert normal_event["timestamp"]
    assert denied_event["timestamp"]

    print("测试 3 通过：时间字段正常")
    print("Day 12 任务 1：全部 3 项测试通过")
    # Day 12 任务 3：日志保存测试
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as temp_dir:

        test_log = Path(temp_dir) / "audit_test.jsonl"

        # 测试 4：正常审计事件保存
        save_audit_event(normal_event, test_log)

        lines = test_log.read_text(
            encoding="utf-8"
        ).splitlines()

        assert len(lines) == 1
        saved_event = json.loads(lines[0])
        assert saved_event["decision"] == "allow"

        print("测试 4 通过：正常审计事件保存成功")

        # 测试 5：拒绝事件追加保存
        save_audit_event(denied_event, test_log)

        lines = test_log.read_text(
            encoding="utf-8"
        ).splitlines()

        assert len(lines) == 2
        second_event = json.loads(lines[1])

        assert second_event["decision"] == "deny"
        assert second_event["status"] == "blocked"

        print("测试 5 通过：拒绝事件成功追加保存")

    print("Day 12 任务 3：全部 5 项测试通过")

