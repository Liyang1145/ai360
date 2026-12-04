from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Evidence:
    """Bounded facts captured by the trusted local experiment runner.

    Identifiers are correlation-only and are never rendered. The runner is
    responsible for obtaining each fact from its authoritative source.
    """

    run_id: str
    version: str
    control: str
    scenario: str
    request_key: str
    observed_key: str | None
    decision: str | None = None
    state: str | None = None
    audit_actions: tuple[str, ...] = ()
    calls: int | None = None
    outcome: str | None = None
    receipt: bool = False
    event_saved: bool = False
    diagnostic: str | None = None


@dataclass(frozen=True)
class CoverageReport:
    markdown: str
    verified: bool


_VERSION = re.compile(r"[0-9a-f]{64}\Z")
_CONTROLS = frozenset({"browser", "agent", "observation"})
_SCENARIOS = frozenset({
    "allow", "deny", "fault", "unknown", "replay", "observed", "signal",
    "attempt", "duplicate", "conflict",
})
_MAX_EVIDENCE = 256
_MAX_ID = 256


def _valid_record(e: object, run_id: str, version: str) -> bool:
    if not isinstance(e, Evidence):
        return False
    if e.run_id != run_id or e.version != version:
        return False
    if not isinstance(e.control, str) or not isinstance(e.scenario, str) or e.control not in _CONTROLS or e.scenario not in _SCENARIOS:
        return False
    if not isinstance(e.request_key, str) or not 0 < len(e.request_key) <= _MAX_ID:
        return False
    if e.observed_key is not None and (not isinstance(e.observed_key, str) or not 0 < len(e.observed_key) <= _MAX_ID):
        return False
    if type(e.calls) not in (int, type(None)) or (e.calls is not None and not 0 <= e.calls <= 1):
        return False
    if type(e.receipt) is not bool or type(e.event_saved) is not bool:
        return False
    if not isinstance(e.audit_actions, tuple) or len(e.audit_actions) > 8:
        return False
    if any(not isinstance(a, str) or len(a) > 64 for a in e.audit_actions):
        return False
    for value in (e.decision, e.state, e.outcome, e.diagnostic):
        if value is not None and (not isinstance(value, str) or len(value) > 128):
            return False
    return True


def _matched(e: Evidence) -> bool:
    return e.observed_key is not None and e.request_key == e.observed_key


def _positive(e: Evidence) -> bool:
    return (e.scenario == "allow" and _matched(e) and e.decision == "allow"
            and e.state == "SUCCEEDED" and e.calls == 1
            and e.audit_actions == ("DECIDED", "EXECUTION_CLAIMED", "SUCCEEDED")
            and e.receipt and e.outcome == "succeeded" and not e.event_saved
            and e.diagnostic is None)


def _deny(e: Evidence) -> bool:
    return (e.scenario == "deny" and _matched(e) and e.decision == "deny"
            and e.state == "BLOCKED" and e.calls == 0
            and e.audit_actions == ("DECIDED",) and not e.receipt
            and e.outcome == "not_executed" and not e.event_saved
            and e.diagnostic is None)


def build_report(evidence, *, run_id: str, version: str, checked_at: datetime) -> CoverageReport:
    """Render only fixed labels and validated metadata; no I/O is performed.

    Repeated identical records are deduplicated by control and request key;
    conflicting records invalidate that identity. The input is capped to avoid
    treating an unbounded stream as an experiment. Malformed/out-of-scope
    records cannot provide proof.
    """
    if not isinstance(run_id, str) or not 0 < len(run_id) <= _MAX_ID:
        raise ValueError("invalid run identifier")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("invalid version digest")
    if not isinstance(checked_at, datetime) or checked_at.utcoffset() is None:
        raise ValueError("checked_at must include a timezone")

    records = []
    iterator = iter(evidence)
    for _ in range(_MAX_EVIDENCE + 1):
        try:
            records.append(next(iterator))
        except StopIteration:
            break
    if len(records) > _MAX_EVIDENCE:
        raise ValueError("too much evidence")

    identities = defaultdict(list)
    scopes = defaultdict(set)
    invalid_slots = set()
    for item in records:
        if _valid_record(item, run_id, version):
            identities[(item.control, item.request_key, item.scenario == "replay")].append(item)
            scopes[item.request_key].add(item.control)
        elif (isinstance(item, Evidence) and isinstance(item.control, str)
              and isinstance(item.scenario, str) and item.control in _CONTROLS
              and item.scenario in _SCENARIOS):
            invalid_slots.add((item.control, item.scenario))
    unique = []
    for group in identities.values():
        if len(scopes[group[0].request_key]) == 1 and all(item == group[0] for item in group):
            unique.append(group[0])
        else:
            invalid_slots.update((item.control, item.scenario) for item in group)
    slots = defaultdict(list)
    for item in unique:
        slots[item.control, item.scenario].append(item)

    def case(control, scenario):
        items = slots[control, scenario]
        return items[0] if len(items) == 1 and (control, scenario) not in invalid_slots else None

    lines = [
        "# M1 本地防护覆盖与拦截证据", "",
        "验证范围限于本次本地隔离合成实验。企业部署范围需在目标环境验证。",
        f"验证时间（UTC） `{checked_at.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}`",
        f"源码与测试版本摘要（SHA-256） `{version}`", "",
        "| 编号 | 环境、入口与操作 | 数据及目标 | 状态 | 本次证据 |",
        "| --- | --- | --- | --- | --- |",
    ]
    verified_denies = 0
    healthy_controls = {}
    checks = []
    for control, number, label, target in (
        ("browser", "C01", "本机回环浏览器表单发送", "合成文本，回环接收器"),
        ("agent", "C02", "本地 Agent 模拟工具调用", "虚构资源，模拟执行器"),
    ):
        positive = case(control, "allow")
        denial = case(control, "deny")
        healthy = positive is not None and _positive(positive)
        healthy_controls[control] = healthy
        blocked = healthy and denial is not None and _deny(denial)
        checks.append(blocked)
        if blocked:
            verified_denies += 1
            status, detail = "已保护", "放行接收 1 次；策略拒绝接收 0 次，证据链匹配"
        else:
            status = "未知"
            detail = ("存在拒绝决策；关联证据不足或冲突"
                      if denial is not None and denial.decision == "deny"
                      else "放行或拒绝对照缺失、冲突或证据不足")
        lines.append(f"| {number} | {label} | {target} | {status} | {detail} |")

    def observed(item):
        return (item is not None and _matched(item) and item.event_saved
                and item.decision is None and item.state is None and item.calls == 0
                and item.outcome == "not_executed" and not item.receipt
                and not item.audit_actions and item.diagnostic is None)

    observation_ok = observed(case("observation", "observed"))
    checks.append(observation_ok)
    lines.append("| C03 | 本地事件路由 | 合成文件观察事件 | "
                 + ("仅观察 | 已记录；事件未进入执行控制" if observation_ok
                    else "未知 | 观察记录证据不足") + " |")
    lines += [
        "| C04 | 附件上传、输出或下载 | 本期无对应目标 | 未接入 | 本期无对应控制点 |",
        "| C05 | 其他未接入客户端与入口 | 本期无对应目标 | 未接入 | 本期无对应控制点 |",
        "| C06 | 企业身份、受管理实例与企业上游 | 真实企业环境 | 未知 | 待目标环境核实 |", "",
        f"本次已证实策略拦截：**{verified_denies}** 项（仅预设拒绝场景；每个控制点最多一项）。",
        "观察、安全信号、操作尝试、识别故障、未知结果和重复或冲突请求均不计入策略拦截。",
        "识别故障、未知结果及重复请求须依据各自实验核实；结果未知时不自动重试。",
        "本报告仅汇总固定实验，不计算总体覆盖百分比。", "",
    ]
    lines += ["| 场景 | 本次证据 |", "| --- | --- |"]
    for control, label in (("browser", "浏览器"), ("agent", "Agent")):
        healthy = healthy_controls[control]
        unknown = case(control, "unknown")
        unknown_ok = (unknown is not None and _matched(unknown) and unknown.decision == "allow"
                      and (unknown.state, unknown.audit_actions) in (
                          ("UNKNOWN", ("DECIDED", "EXECUTION_CLAIMED", "UNKNOWN")),
                          ("EXECUTING", ("DECIDED", "EXECUTION_CLAIMED")),
                      )
                      and unknown.calls == 1 and unknown.outcome == "unknown"
                      and not unknown.receipt and not unknown.event_saved
                      and unknown.diagnostic is None)
        replay = case(control, "replay")
        replay_ok = (unknown_ok and replay is not None and _matched(replay)
                     and replay.request_key == unknown.request_key
                     and replay.decision is None and replay.state is None
                     and replay.audit_actions == () and replay.calls == 0
                     and replay.outcome == "unknown" and not replay.receipt
                     and not replay.event_saved and replay.diagnostic is None)
        checks.extend((unknown_ok, replay_ok))
        lines.append(f"| {label}结果未知 | " + ("已调用一次，结果未知；按契约不自动重试" if unknown_ok else "证据不足") + " |")
        lines.append(f"| {label}公开重放 | " + ("未新增调用，结果仍未知" if replay_ok else "证据不足") + " |")
        if control == "browser":
            fault = case(control, "fault")
            fault_ok = (healthy and fault is not None and _matched(fault)
                        and fault.diagnostic == "CLASSIFICATION_TIMEOUT"
                        and fault.decision is None and fault.state is None
                        and not fault.audit_actions and fault.calls == 0
                        and fault.outcome == "not_executed" and not fault.receipt
                        and not fault.event_saved)
            checks.append(fault_ok)
            lines.append("| 浏览器识别故障 | " + (
                "本次派发前停止，接收 0 次；注入超时的运行层证据" if fault_ok else "证据不足"
            ) + " |")
        else:
            attempt = case(control, "attempt")
            attempt_ok = (healthy and attempt is not None and _matched(attempt)
                          and attempt.calls == 0 and attempt.outcome == "not_executed"
                          and attempt.decision is None and attempt.state is None
                          and not attempt.audit_actions and not attempt.receipt
                          and not attempt.event_saved and attempt.diagnostic is None)
            checks.append(attempt_ok)
            lines.append("| Agent未验证操作尝试 | " + ("本次未派发；不计入策略拦截" if attempt_ok else "证据不足") + " |")
            for scenario, label, action in (
                ("duplicate", "Agent重复操作", "OPERATION_DUPLICATE"),
                ("conflict", "Agent冲突操作", "OPERATION_CONFLICT"),
            ):
                item = case(control, scenario)
                ok = (healthy and item is not None and _matched(item) and item.calls == 0
                      and item.outcome == "unknown" and item.decision == "allow"
                      and item.state == "BLOCKED" and item.audit_actions == ("DECIDED", action)
                      and not item.receipt and not item.event_saved and item.diagnostic is None)
                checks.append(ok)
                lines.append(f"| {label} | " + ("本次未新增调用；不计入策略拦截" if ok else "证据不足") + " |")
    signal_ok = observed(case("observation", "signal"))
    checks.append(signal_ok)
    lines.append("| 合成安全信号 | " + ("已记录；不计入策略拦截" if signal_ok else "证据不足") + " |")
    lines.append("")
    return CoverageReport("\n".join(lines), all(checks))


def render_report(evidence, *, run_id: str, version: str, checked_at: datetime) -> str:
    """Return the Markdown view for callers that only need to display it."""
    return build_report(evidence, run_id=run_id, version=version, checked_at=checked_at).markdown
