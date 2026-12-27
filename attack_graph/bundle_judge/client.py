"""LLM 接入层：模型工厂、结构化 JSON 调用（带自校正）、原始输出度量与四值结论解析。"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from dataclasses import dataclass
from functools import cached_property
import hashlib
from typing import Any, Iterable

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI

import config_loader as cfg
from models import LlmBudget, LlmRequestLimit, short

_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


# --------------------------------------------------------------------------- #
# 原始输出度量（写 tmp 日志；失败不影响调用）
# --------------------------------------------------------------------------- #

_RAW_LOG_PATH: Path | None = None
_RAW_LOCK = threading.Lock()
_TRACE_RAW = False


def set_trace_raw(enabled: bool) -> None:
    """开启后，call_json 把本次原始输出文本放进返回字典的 `_raw_text`（仅观测用）。"""
    global _TRACE_RAW
    _TRACE_RAW = bool(enabled)


def set_raw_log(path: Path | None) -> None:
    """指定原始输出日志路径（每次运行一个文件；传 None 关闭）。"""
    global _RAW_LOG_PATH
    _RAW_LOG_PATH = Path(path) if path is not None else None


def _log_raw(role: str, prompt_chars: int, text: str, ms: float, usage: tuple[int, int],
             ok: bool = True, error: str = "") -> None:
    if _RAW_LOG_PATH is None:
        return
    record = {
        "ts": time.time(),
        "role": role,
        "prompt_chars": prompt_chars,
        "raw_chars": len(text or ""),
        "tokens_in": usage[0],
        "tokens_out": usage[1],
        "ms": round(ms, 1),
        "ok": ok,
        "error": short(error),
        "text_head": (text or "")[:cfg.diagnostic_keep()],
    }
    try:
        with _RAW_LOCK:
            with _RAW_LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001 - 度量是旁路，失败绝不能影响调用
        pass


class BudgetCallback(BaseCallbackHandler):
    """把**每一次** LLM 调用（不论走哪个节点、哪个子 agent）记进 LlmBudget。

    用 callback 而不是在每个调用点手写记账，是因为子 agent（如 researcher）内部的
    调用不可见；只有 callback 能统一拦到。
    """

    def __init__(self, budget: "LlmBudget", node: str = "llm") -> None:
        self.budget = budget
        self.default_node = node
        self._t0: dict[Any, float] = {}
        self._chars: dict[Any, int] = {}

    def _node_of(self, run_id: Any) -> str:
        with self.budget.request_lock:
            return self.budget.run_nodes.get(run_id, self.default_node)

    def on_chat_model_start(self, serialized: Any, messages: Any, *, run_id: Any, **kwargs: Any) -> None:
        self._t0[run_id] = time.perf_counter()
        # 记 prompt 大小：这是"为什么慢"的第一手指标（不依赖 provider 返回 token 数）
        try:
            chars = 0
            for batch in messages:
                for msg in batch:
                    content = getattr(msg, "content", "")
                    chars += len(content) if isinstance(content, str) else len(str(content))
            self._chars[run_id] = chars
        except Exception:  # noqa: BLE001
            self._chars[run_id] = 0
        name = (serialized or {}).get("name")
        if name:
            with self.budget.request_lock:
                self.budget.run_nodes[run_id] = self.default_node or str(name)

    def on_llm_end(self, response: Any, *, run_id: Any, **kwargs: Any) -> None:
        ms = (time.perf_counter() - self._t0.pop(run_id, time.perf_counter())) * 1000.0
        tin, tout = _usage(response)
        with self.budget.request_lock:
            node = self.budget.run_nodes.pop(run_id, self.default_node)
        self.budget.charge(node, tin, tout, ms, ok=True,
                           prompt_chars=self._chars.pop(run_id, 0),
                           out_chars=_output_chars(response))

    def on_llm_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        ms = (time.perf_counter() - self._t0.pop(run_id, time.perf_counter())) * 1000.0
        with self.budget.request_lock:
            node = self.budget.run_nodes.pop(run_id, self.default_node)
        self.budget.charge(node, 0, 0, ms, ok=False,
                           error=f"{type(error).__name__}: {error}",
                           prompt_chars=self._chars.pop(run_id, 0))


def make_model(*, temperature: float = 0.0, model_name: str | None = None) -> ChatOpenAI:
    """按当前环境与 navigator.toml 配置构造 OpenAI 兼容聊天模型客户端。"""
    base_url = cfg.llm_base_url()
    resolved_model = model_name or cfg.llm_model()
    default_headers: dict[str, str] = {}
    if "opencode.ai" in (base_url or ""):
        default_headers["x-opencode-session"] = "ses_tracesage_navigator"

    kwargs: dict[str, Any] = {
        "model": resolved_model,
        "temperature": temperature,
        "api_key": cfg.llm_api_key(),
        "base_url": base_url,
        # 网关（ALB）自己会在 ~60s 返 504，所以客户端超时不需要很长；
        # 重试交给下面的 _invoke_with_retry（带退避），不用 SDK 内置重试。
        "timeout": cfg.llm_timeout_seconds(),
        "max_retries": cfg.llm_sdk_retries(),
    }
    if default_headers:
        kwargs["default_headers"] = default_headers
    effort = cfg.reasoning_effort()
    if effort:
        kwargs["reasoning_effort"] = effort
    elif not cfg.thinking_enabled() and "deepseek" in resolved_model.lower():
        # DeepSeek 系列默认关闭思考模式；OpenAI 推理模型不支持 thinking=disabled。
        kwargs["extra_body"] = {"thinking": {"type": "disabled"}}
    return ChatOpenAI(**kwargs)


def _usage(response: Any) -> tuple[int, int]:
    meta = getattr(response, "usage_metadata", None) or {}
    if meta:
        return int(meta.get("input_tokens") or 0), int(meta.get("output_tokens") or 0)
    # callback 的 on_llm_end 拿到的是 LLMResult，token 在 generation.message 或 llm_output 里
    for batch in getattr(response, "generations", None) or []:
        for gen in batch:
            msg = getattr(gen, "message", None)
            meta = getattr(msg, "usage_metadata", None) or {}
            if meta:
                return int(meta.get("input_tokens") or 0), int(meta.get("output_tokens") or 0)
    llm_output = getattr(response, "llm_output", None) or {}
    meta = llm_output.get("token_usage") or llm_output.get("usage") or {}
    if meta:
        return (int(meta.get("prompt_tokens") or meta.get("input_tokens") or 0),
                int(meta.get("completion_tokens") or meta.get("output_tokens") or 0))
    meta = (getattr(response, "response_metadata", None) or {}).get("token_usage") or {}
    return int(meta.get("prompt_tokens") or 0), int(meta.get("completion_tokens") or 0)


def _output_chars(response: Any) -> int:
    """本次调用的**原始输出字符数**（含被丢弃的散文/代码块；用于回答"输出花在哪"）。"""
    total = 0
    for batch in getattr(response, "generations", None) or []:
        for gen in batch:
            text = getattr(gen, "text", None)
            if text is None:
                message = getattr(gen, "message", None)
                text = getattr(message, "content", "") if message is not None else ""
            total += len(text if isinstance(text, str) else str(text))
    return total


def _content(response: Any) -> str:
    content = response.content
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # 多段 content（部分网关返回 list[dict]）
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and "text" in item:
                parts.append(str(item["text"]))
        return "\n".join(parts)
    return str(content)


def extract_json(text: str) -> dict[str, Any] | None:
    """宽松 JSON 提取：优先代码块，其次第一个平衡大括号片段。"""
    candidates: list[str] = []
    for match in _FENCE.finditer(text):
        candidates.append(match.group(1).strip())
    candidates.append(text.strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        start = candidate.find("{")
        if start < 0:
            continue
        depth = 0
        in_str = False
        escape = False
        for idx in range(start, len(candidate)):
            ch = candidate[idx]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(candidate[start : idx + 1])
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        break
    return None


_RATE_LIMIT_HINT = re.compile(r"429|rate[ _-]?limit|too many requests|请求过于频繁", re.IGNORECASE)
_RETRY_AFTER = re.compile(r"retryAfterSeconds['\"]?\s*:\s*([0-9.]+)")


def _is_rate_limit(exc: BaseException) -> bool:
    return bool(_RATE_LIMIT_HINT.search(f"{type(exc).__name__}: {exc}"))


def _retry_after_seconds(exc: BaseException) -> float | None:
    """网关给的 `retryAfterSeconds`（有就听它的）。"""
    match = _RETRY_AFTER.search(str(exc))
    return float(match.group(1)) if match else None


def _invoke_with_retry(
    model: ChatOpenAI,
    messages: list[Any],
    *,
    max_retries: Any = None,
    base_delay: Any = None,
    config: dict[str, Any] | None = None,
    request_budget: LlmBudget | None = None,
) -> Any:
    """带退避的调用。**限流（429）单独给更长的等待与更多次重试**，其余错误按指数退避。

    实测教训：网关有限流（`{'limit': 20, 'retryAfterSeconds': 3}`），而 judge 的并行扇出会瞬时打满；
    原先只退避 2/4/8s 就放弃并让节点降级，会把整轮跑测打成“半瘫”。限流不该降级，该等。
    `max_retries` 与 `base_delay` 省略时取参数文件里的值（`llm.plain_retries` / `llm.plain_retry_base_seconds`）。
    记时/记账交给 BudgetCallback（若 config 里带了）。
    """
    max_retries = cfg.llm_plain_retries() if max_retries is None else int(max_retries)
    base_delay = (cfg.llm_plain_retry_base_seconds() if base_delay is None
                  else float(base_delay))
    rate_limit_waits = cfg.llm_rate_limit_waits()
    wait_start = cfg.llm_rate_limit_wait_start_seconds()
    wait_max = cfg.llm_rate_limit_wait_max_seconds()
    last: Exception | None = None
    plain = 0       # 普通传输错误次数
    limited = 0     # 限流次数
    while True:
        if request_budget is not None:
            request_budget.reserve_request()
        try:
            return model.invoke(messages, config=config)
        except Exception as exc:  # noqa: BLE001 - 统一按传输错误处理，交给上层降级
            last = exc
            if _is_rate_limit(exc):
                limited += 1
                if limited > rate_limit_waits:
                    break
                wait = max(_retry_after_seconds(exc) or 0.0, min(wait_max, wait_start * limited))
                print(
                    f"[LLM_RETRY] kind=rate_limit attempt={limited}/{rate_limit_waits} "
                    f"wait={wait:.1f}s err={type(exc).__name__}: {short(str(exc), 160)}",
                    flush=True,
                )
            else:
                plain += 1
                if plain > max_retries:
                    break
                wait = base_delay * (2 ** (plain - 1))
                print(
                    f"[LLM_RETRY] kind=transport attempt={plain}/{max_retries} "
                    f"wait={wait:.1f}s err={type(exc).__name__}: {short(str(exc), 160)}",
                    flush=True,
                )
            time.sleep(wait)
    raise last  # type: ignore[misc]


def call_json(
    model: ChatOpenAI,
    system: str,
    user: str,
    *,
    max_retries: Any = None,
    config: dict[str, Any] | None = None,
    role: str = "judge",
    request_budget: LlmBudget | None = None,
    trace_raw: bool | None = None,
) -> dict[str, Any]:
    """要求模型只输出 JSON；解析失败回灌自校正；**传输失败降级不抛异常**。

    `max_retries` 省略时取参数文件里的值（`llm.format_retries`）。
    token/耗时记账由 `BudgetCallback` 完成（通过 `config` 里的 callbacks 传递）；
    原始输出长度与文本样本写进 `set_raw_log()` 指定的 JSONL（见模块开头）。
    """
    max_retries = cfg.llm_format_retries() if max_retries is None else int(max_retries)
    include_raw = _TRACE_RAW if trace_raw is None else bool(trace_raw)
    messages = [SystemMessage(content=system), HumanMessage(content=user)]
    prompt_chars = len(system) + len(user)
    last_error = "未知错误"
    for _attempt in range(max_retries + 1):
        t0 = time.perf_counter()
        try:
            response = _invoke_with_retry(model, messages, config=config, request_budget=request_budget)
        except LlmRequestLimit:
            raise
        except Exception as exc:  # noqa: BLE001 - 降级：返回失败标记，由调用方决定如何退化
            _log_raw(role, prompt_chars, "", (time.perf_counter() - t0) * 1000.0, (0, 0),
                     ok=False, error=f"{type(exc).__name__}: {exc}")
            return {"_raw_ok": False, "_error": f"{type(exc).__name__}: {short(exc)}", "_transport": True}
        text = _content(response)
        _log_raw(role, prompt_chars, text, (time.perf_counter() - t0) * 1000.0, _usage(response))
        parsed = extract_json(text)
        if parsed is not None:
            parsed.setdefault("_raw_ok", True)
            if include_raw:
                parsed["_raw_text"] = text
            return parsed
        last_error = "输出不是合法 JSON"
        messages = [
            SystemMessage(content=system),
            HumanMessage(content=user),
            HumanMessage(content=cfg.render_prompt(
                "output_repair.md", ERROR=last_error,
                REASON_MAX_CHARS=str(cfg.reason_max_chars()))),
        ]
    return {"_raw_ok": False, "_error": last_error, "_transport": False}


# ==== 束级四值结论解析 ====

BUNDLE_VERDICTS = ("all", "none", "mixed", "unknown")

def parse_bundle_verdicts(result: dict[str, Any], valid_ids: set[str]
                          ) -> tuple[dict[str, dict[str, Any]], int]:
    """按编号收束级结论；重复/越界/缺失/非法结论都算没给结论，绝不当成无关。"""
    verdicts: dict[str, dict[str, Any]] = {}
    invalid = 0
    for row in result.get("verdicts") or []:
        if not isinstance(row, dict):
            invalid += 1
            continue
        bid = str(row.get("id") or "").strip()
        verdict = str(row.get("verdict") or "").strip().lower()
        if bid not in valid_ids or bid in verdicts or verdict not in BUNDLE_VERDICTS:
            invalid += 1
            continue
        verdicts[bid] = row
    return verdicts, invalid


# ==== 离线轨迹重放与断点续跑 ====

INPUT_PROTOCOL = "triplet-v1"


def request_sha256(model: str, system: str, listing: str) -> str:
    """计算单批模型请求的稳定 SHA-256 指纹，供轨迹重放与断点续跑核对。"""
    request = json.dumps([model, system, listing], ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(request).hexdigest()


def bundle_key(level: int, members: Iterable[Any]) -> tuple[int, tuple[tuple[Any, ...], ...]]:
    """生成与并发/批号无关的束唯一键：(层级, 排序后的成员三元组集合)。"""
    triples = sorted(tuple(member) for member in members)
    if any(len(triple) not in (3, 5) for triple in triples):
        raise ValueError("判定成员必须是三元组或附有两端实例标识的三元组")
    return int(level), tuple(triples)


@dataclass(frozen=True)
class _RecordedBundle:
    ok: bool
    row: dict[str, Any] | None
    error: str = ""
    guarded: bool = False


def _extract_batch_verdicts(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """恢复经过引用校验的正式判定。"""
    raw_verdicts = result.get("verdicts")
    if isinstance(raw_verdicts, dict):
        return {str(k): dict(v) for k, v in raw_verdicts.items() if isinstance(v, dict)}
    return {}


_GUARD_KEYS = ("checked_none", "checked_all", "recall_downgraded", "precision_downgraded")


def _guard_counts(result: dict[str, Any]) -> dict[str, int] | None:
    """保留完整批次的核验记录，缺失或损坏的计数不能当作零。"""
    counts = result.get("_rule_guard_stats")
    if not isinstance(counts, dict):
        return None
    keys = _GUARD_KEYS + tuple(k for k in ("recheck_none", "recheck_all", "bad_witness") if k in counts)
    if any(type(counts.get(k)) is not int or counts[k] < 0 for k in keys):
        return None
    return {k: counts[k] for k in keys}


class TraceReplay:
    """从 `.trace.jsonl` 加载束级大模型判定缓存并执行零调用重放。"""

    def __init__(
        self,
        trace_path: str | Path,
        entries: dict[tuple, _RecordedBundle],
        *,
        first_bundles: dict[tuple, int],
        member_positions: dict[tuple, int],
        scenario: str = "",
        batches: int = 0,
        strict: bool = True,
        by_group: dict[tuple, _RecordedBundle] | None = None,
        by_member: dict[tuple, str] | None = None,
        guard_by_batch: dict[tuple, dict[str, int]] | None = None,
    ) -> None:
        self.trace_path = str(Path(trace_path).resolve())
        self._entries = entries
        self._first_bundles = first_bundles
        self._member_positions = member_positions
        self.scenario = scenario
        self.recorded_batches = batches
        self.strict = strict
        self._by_group = by_group if by_group is not None else self._build_group_index(entries)
        self._by_member = by_member if by_member is not None else self._build_member_index(self._by_group)
        self._lock = threading.Lock()
        self.replayed_batches = 0
        self.replayed_items = 0
        self.exact_batches = 0
        self.relaxed_batches = 0
        self.relaxed_items = 0
        self.unmatched_items = 0
        self.extra_members = 0
        self.unmatched_members = 0
        self._guard_by_batch = guard_by_batch or {}
        self.replayed_guard_stats: dict[str, int] = {}
        self.replayed_guard_batches = 0
        self.missing_guard_batches = 0

    @staticmethod
    def _build_group_index(entries: dict[tuple, _RecordedBundle]) -> dict[tuple, _RecordedBundle]:
        by_group: dict[tuple, _RecordedBundle] = {}
        for (_fp, group), rec in entries.items():
            prev = by_group.get(group)
            if prev is None or (not prev.ok and rec.ok) or (prev.ok == rec.ok):
                by_group[group] = rec
        return by_group

    @staticmethod
    def _build_member_index(by_group: dict[tuple, _RecordedBundle]) -> dict[tuple, str]:
        by_member: dict[tuple, str] = {}
        for (level, members), rec in sorted(by_group.items(), key=lambda pair: pair[0][0]):
            if not rec.ok or not rec.row:
                continue
            verdict = str(rec.row.get("verdict") or "").strip().lower()
            if verdict not in ("all", "none", "mixed"):
                continue
            for member in members:
                if verdict in ("all", "none") or member not in by_member:
                    by_member[member] = verdict
        return by_member

    @classmethod
    def from_file(cls, trace_path: str | Path, *, expected_scenario: str,
                  expected_model: str, successful_only: bool = False,
                  strict: bool | None = None) -> "TraceReplay":
        """解析 `.trace.jsonl` 文件并构建束键索引；场景不匹配或文件缺失时立即报错。"""
        path = Path(trace_path)
        if not path.is_file():
            raise FileNotFoundError(f"trace 重放文件不存在：{path}")

        entries = {}
        first_items = {}
        guard_by_batch = {}
        trace_scenario = ""
        batches = 0
        seen_batches: set[tuple[str, tuple[tuple[int, tuple[tuple[Any, ...], ...]], ...]]] = set()

        with path.open("r", encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, 1):
                line = raw_line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("input_protocol") != INPUT_PROTOCOL:
                    raise ValueError(f"判定轨迹协议不兼容：{path}:{line_no}")
                if rec.get("model") != expected_model:
                    raise ValueError(f"判定轨迹模型不匹配：{path}:{line_no}")
                rec_scenario = str(rec.get("scenario") or "")
                if rec_scenario:
                    if not trace_scenario:
                        trace_scenario = rec_scenario
                    elif rec_scenario != trace_scenario:
                        raise ValueError(f"trace 文件第 {line_no} 行场景名不一致：{rec_scenario} != {trace_scenario}")
                if rec_scenario != expected_scenario:
                    raise ValueError(f"trace 场景不匹配：{rec_scenario} != {expected_scenario}")

                if rec.get("kind") == "detail":
                    continue

                items = rec.get("items") or []
                fingerprint = rec.get("request_sha256")
                if not isinstance(fingerprint, str) or len(fingerprint) != 64:
                    raise ValueError(f"判定轨迹缺少请求指纹：{path}:{line_no}")
                result = rec.get("result") or {}
                ok = bool(result.get("ok", True))
                include_result = ok or not successful_only
                batch_groups = tuple(
                    bundle_key(int(item["level"]), tuple(tuple(member) for member in item.get("members") or ()))
                    for item in items
                )
                batch_sig = (fingerprint, batch_groups)
                if include_result and (not successful_only or batch_sig not in seen_batches):
                    batches += 1
                    seen_batches.add(batch_sig)
                error = str(result.get("error") or "")
                verdicts = _extract_batch_verdicts(result) if ok else {}
                guarded = bool(
                    "_rule_guard_stats" in result
                    or result.get("_replay_guarded")
                    or any(isinstance(v, dict) and v.get("_rule_guard") for v in verdicts.values())
                )
                if include_result and ok:
                    counts = _guard_counts(result)
                    if counts is None:
                        guard_by_batch.pop(batch_sig, None)
                    else:
                        guard_by_batch[batch_sig] = counts

                for item, group in zip(items, batch_groups):
                    bid = str(item.get("id") or "")
                    level = int(item["level"])
                    members = tuple(tuple(member) for member in item.get("members") or ())
                    key = (fingerprint, group)
                    if level == 0:
                        if not bid.startswith("B") or not bid[1:].isdigit():
                            raise ValueError(f"首层束编号无效或重复：{path}:{line_no} {bid}")
                        existing = first_items.get(bid)
                        if existing is not None:
                            if not successful_only or existing != (group, members):
                                raise ValueError(f"首层束编号无效或重复：{path}:{line_no} {bid}")
                        else:
                            first_items[bid] = (group, members)
                    if not include_result:
                        continue
                    row = verdicts.get(bid)
                    entries[key] = _RecordedBundle(
                        ok=ok,
                        row=(dict(row) if isinstance(row, dict) else None),
                        error=error,
                        guarded=guarded,
                    )

        if not entries:
            raise ValueError(f"trace 文件中未包含任何束级判定记录：{path}")
        first_bundles = {}
        member_positions = {}
        for bid in sorted(first_items, key=lambda bid: int(bid[1:])):
            group, members = first_items[bid]
            if group in first_bundles or not members:
                raise ValueError(f"首层束为空或重复：{path} {bid}")
            first_bundles[group] = len(first_bundles)
            for member in members:
                if member in member_positions:
                    raise ValueError(f"首层束成员重复：{path} {bid}")
                member_positions[member] = len(member_positions)
        use_strict = True if strict is None else bool(strict)
        return cls(path, entries, first_bundles=first_bundles, member_positions=member_positions,
                   scenario=trace_scenario, batches=batches, strict=use_strict, guard_by_batch=guard_by_batch)

    def order_members(self, triples: set[tuple]) -> list[tuple]:
        """恢复束内部成员顺序；放宽模式下容许规则变动带来的成员增删。"""
        if triples != self._member_positions.keys():
            if self.strict:
                raise RuntimeError("重放首层候选集合与轨迹不一致")
            self.extra_members = len(triples - self._member_positions.keys())
            self.unmatched_members = len(self._member_positions.keys() - triples)
            return sorted(
                triples,
                key=lambda t: (0, self._member_positions[t]) if t in self._member_positions else (1, t),
            )
        return sorted(triples, key=self._member_positions.__getitem__)

    def order_first_bundles(self, bundles: dict) -> list:
        """首层编号表示原始调度顺序；放宽模式下对新增或成员变化的束按确定性顺序追加。"""
        groups = {bundle_key(0, members): key for key, members in bundles.items()}
        if groups.keys() != self._first_bundles.keys():
            if self.strict:
                raise RuntimeError("重放首层候选分组与轨迹不一致")
            known = [groups[group] for group in self._first_bundles if group in groups]
            known_set = set(known)
            extras = [key for key in sorted(bundles.keys(), key=repr) if key not in known_set]
            return known + extras
        return [groups[group] for group in self._first_bundles]

    def _synthesize_from_members(self, item: dict[str, Any]) -> dict[str, Any] | None:
        members = [tuple(m) for m in (item.get("members") or ())]
        if not members:
            return None
        seen = [self._by_member[m] for m in members if m in self._by_member]
        if not seen:
            return None
        if len(seen) < len(members):
            if len(members) > 1:
                return {"id": item["id"], "verdict": "mixed",
                        "reason": "按成员复用历史判定（含新增边，继续细化）"}
            return None
        uniq = set(seen)
        if uniq == {"all"}:
            return {"id": item["id"], "verdict": "all",
                    "reason": "按成员复用历史判定（全部确认）"}
        if uniq == {"none"}:
            return {"id": item["id"], "verdict": "none",
                    "reason": "按成员复用历史判定（全部排除）"}
        return {"id": item["id"], "verdict": "mixed",
                "reason": "按成员复用历史判定（结论混杂，继续细化）"}

    def judge_batch(self, items: list[dict[str, Any]], fingerprint: str) -> dict[str, Any]:
        """按当前批内每个束的 `(level, members)` 从缓存恢复结论，并将编号重映射为当前 `item['id']`。"""
        verdicts: dict[str, dict[str, Any]] = {}
        batch_relaxed = False
        all_guarded = bool(items)
        groups = []
        relaxed_here = 0
        unmatched_here = 0
        for item in items:
            group = bundle_key(int(item["level"]), item.get("members") or ())
            groups.append(group)
            cached = self._entries.get((fingerprint, group))
            if cached is None:
                if self.strict:
                    raise RuntimeError(
                        f"trace 重放未命中束：level={item['level']}, size={item.get('size')}, "
                        f"sample={list(item.get('members') or ())[:2]}"
                    )
                cached = self._by_group.get(group)
                if cached is not None:
                    batch_relaxed = True
                    relaxed_here += 1
                else:
                    synth = self._synthesize_from_members(item)
                    batch_relaxed = True
                    all_guarded = False
                    if synth is not None:
                        relaxed_here += 1
                        verdicts[item["id"]] = synth
                    else:
                        unmatched_here += 1
                    continue
            if not cached.guarded:
                all_guarded = False
            if not cached.ok:
                with self._lock:
                    self.replayed_batches += 1
                    if batch_relaxed:
                        self.relaxed_batches += 1
                        self.relaxed_items += relaxed_here
                    else:
                        self.exact_batches += 1
                return {"ok": False, "error": cached.error or "trace recorded failure", "calls": 1, "_replayed": True}
            if cached.row is not None:
                row = dict(cached.row)
                row["id"] = item["id"]
                verdicts[item["id"]] = row

        # 束级判定可单独复用，但历史核验次数只能归属于原请求的完整批次。
        reuse_guard = all_guarded and not batch_relaxed
        history = self._guard_by_batch.get((fingerprint, tuple(groups))) if reuse_guard else None
        with self._lock:
            self.replayed_batches += 1
            self.replayed_items += len(items)
            if history is not None:
                self.replayed_guard_batches += 1
                for key, count in history.items():
                    field = "guard_" + key
                    self.replayed_guard_stats[field] = self.replayed_guard_stats.get(field, 0) + count
            elif reuse_guard:
                self.missing_guard_batches += 1
            if batch_relaxed:
                self.relaxed_batches += 1
                self.relaxed_items += relaxed_here
                self.unmatched_items += unmatched_here
            else:
                self.exact_batches += 1
        return {
            "ok": True,
            "verdicts": verdicts,
            "invalid": 0,
            "calls": 1,
            "_replayed": True,
            "_replay_relaxed": batch_relaxed,
            "_replay_guarded": reuse_guard,
            **({"_rule_guard_stats": dict(history)} if history is not None else {}),
        }


class TraceResume(TraceReplay):
    """Continue an interrupted run, retaining only successful exact-request results."""

    live_model: Any

    @cached_property
    def _recorded_groups(self) -> set[tuple]:
        return {group for _, group in self._entries}

    def has_batch(self, items: list[dict[str, Any]], fingerprint: str) -> bool:
        groups = {bundle_key(int(item["level"]), item.get("members") or ()) for item in items}
        if all((fingerprint, group) in self._entries for group in groups):
            return True
        if groups & self._recorded_groups:
            raise RuntimeError("续跑批次包含已判定的束，但请求指纹不一致，停止以避免重复调用")
        return False
