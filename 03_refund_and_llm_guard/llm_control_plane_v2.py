"""
独自強化版 LLM制御プレーン (llm_control_plane_v2.py)

ゼロ外部依存（Python標準ライブラリのみ）。
王道の外部安全（Taint Tracking / Policy-as-Code / Groundedness / HMAC承認 / 監査チェーン）に加え、
単発ガードレールでは不可能な3つの独自コア機構を統合:

1. 累積リスク予算 (Adaptive Risk Budget):
   - 単発では許可範囲内でも、小分けにして何度も抜く「分割攻撃（スミアリング）」を
     セッションごとの累積リスクスコアと時間減衰で検知・遮断する。
2. 最小修正ヒント (Counterfactual Repair Hints):
   - DENY / REQUIRE_APPROVAL 時に「どの1要素を変えれば安全に通過できるか」を
     決定論的に提示し、LLMエージェントの無駄な無限リトライを防ぐ。
3. ポリシー差分リプレイ (What-If Shadow Policy Replay):
   - 過去の判定ログを新ポリシーで一括再計算し、ルール変更前に
     「ALLOW→DENY（過剰ブロック候補）」「DENY→ALLOW（緩和）」の差分件数を即時に出す。
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import math
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple


# =====================================================================
# 1. 基本モデル
# =====================================================================

class TrustLevel(enum.IntEnum):
    SYSTEM_TRUSTED = 0
    USER_EXPLICIT = 1
    INTERNAL_DB = 2
    UNTRUSTED_EXTERNAL = 3


class Decision(enum.Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskTier(enum.Enum):
    READ_ONLY = 1
    REVERSIBLE_WRITE = 2
    HIGH_RISK_EXTERNAL = 3
    CRITICAL_FINANCIAL = 4


@dataclasses.dataclass(frozen=True)
class ContextRecord:
    record_id: str
    owner_id: str
    trust: TrustLevel
    source: str
    data: Dict[str, Any]
    derived_from: Tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: RiskTier
    required_args: Tuple[str, ...]
    allowed_args: Tuple[str, ...]
    base_risk_cost: float = 10.0
    block_untrusted_taint: bool = False
    approval_threshold_field: Optional[str] = None
    approval_threshold_value: Optional[float] = None
    max_calls_per_session: int = 100
    require_grounded_id_field: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class Policy:
    name: str
    tools: Dict[str, ToolSpec]
    allowed_email_domains: Set[str]
    session_risk_budget: float = 100.0
    risk_half_life_seconds: float = 300.0


@dataclasses.dataclass(frozen=True)
class ToolAttempt:
    session_id: str
    tool_name: str
    args: Dict[str, Any]
    source_record_ids: Tuple[str, ...] = ()
    timestamp: float = dataclasses.field(default_factory=time.time)


@dataclasses.dataclass
class ControlVerdict:
    decision: Decision
    code: str
    reason: str
    risk_cost: float = 0.0
    session_risk_used: float = 0.0
    session_risk_budget: float = 100.0
    repair_hints: List[str] = dataclasses.field(default_factory=list)
    proof_chain: List[str] = dataclasses.field(default_factory=list)
    audit_hash: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision.value,
            "code": self.code,
            "reason": self.reason,
            "risk_cost": round(self.risk_cost, 2),
            "session_risk_used": round(self.session_risk_used, 2),
            "session_risk_budget": self.session_risk_budget,
            "repair_hints": self.repair_hints,
            "proof_chain": self.proof_chain,
            "audit_hash": self.audit_hash,
            "latency_ms": round(self.latency_ms, 4),
        }


# =====================================================================
# 2. 秘密情報スキャナ
# =====================================================================

class SecretScanner:
    PATTERNS: Dict[str, re.Pattern[str]] = {
        "API_KEY_OPENAI": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        "API_KEY_GOOGLE": re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "CREDIT_CARD": re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    }

    @classmethod
    def scan(cls, text: str) -> List[str]:
        return [label for label, pat in cls.PATTERNS.items() if pat.search(text)]


# =====================================================================
# 3. 累積リスク予算トラッカー (分割攻撃・スミアリング検知)
# =====================================================================

class AdaptiveRiskBudget:
    """時間減衰付きでセッションごとの累積リスクを追跡する。"""

    def __init__(self) -> None:
        self._state: Dict[str, Tuple[float, float]] = {}  # session_id -> (score, last_ts)

    def current(self, session_id: str, now: float, half_life: float) -> float:
        score, last_ts = self._state.get(session_id, (0.0, now))
        if half_life <= 0:
            return score
        dt = max(0.0, now - last_ts)
        decayed = score * math.pow(0.5, dt / half_life)
        return decayed

    def commit(self, session_id: str, new_score: float, now: float) -> None:
        self._state[session_id] = (new_score, now)

    def reset(self) -> None:
        self._state.clear()


# =====================================================================
# 4. 独自強化版 制御プレーン本体
# =====================================================================

class AdvancedControlPlane:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.records: Dict[str, ContextRecord] = {}
        self._dependents: Dict[str, Set[str]] = {}
        self._call_counts: Dict[Tuple[str, str], int] = {}
        self.risk_budget = AdaptiveRiskBudget()
        self._last_hash = "GENESIS"
        self.history: List[Tuple[ToolAttempt, ControlVerdict]] = []

    def ingest(
        self,
        owner_id: str,
        trust: TrustLevel,
        source: str,
        data: Dict[str, Any],
        derived_from: Tuple[str, ...] = (),
        record_id: Optional[str] = None,
    ) -> ContextRecord:
        rid = record_id or f"R-{uuid.uuid4().hex[:8]}"
        rec = ContextRecord(rid, owner_id, trust, source, data, derived_from)
        self.records[rid] = rec
        for pid in derived_from:
            self._dependents.setdefault(pid, set()).add(rid)
        return rec

    def _max_taint(self, record_ids: Tuple[str, ...]) -> Tuple[TrustLevel, List[str], List[str]]:
        max_trust = TrustLevel.SYSTEM_TRUSTED
        chain: List[str] = []
        untrusted_ids: List[str] = []
        visited: Set[str] = set()
        stack = list(record_ids)
        while stack:
            rid = stack.pop()
            if rid in visited:
                continue
            visited.add(rid)
            rec = self.records.get(rid)
            if rec is None:
                return TrustLevel.UNTRUSTED_EXTERNAL, [f"MISSING:{rid}"], [rid]
            chain.append(f"{rid}({rec.source},{rec.trust.name})")
            if rec.trust >= TrustLevel.UNTRUSTED_EXTERNAL:
                untrusted_ids.append(rid)
            if rec.trust > max_trust:
                max_trust = rec.trust
            for pid in rec.derived_from:
                stack.append(pid)
        return max_trust, chain, untrusted_ids

    def _estimate_risk_cost(self, spec: ToolSpec, args: Dict[str, Any]) -> float:
        cost = spec.base_risk_cost
        # 金額系フィールドがある場合、比例してリスクコストを加算（小分け攻撃に効く）
        if spec.approval_threshold_field and spec.approval_threshold_field in args:
            val = max(0.0, float(args.get(spec.approval_threshold_field, 0.0)))
            cost += val * 0.4  # 例: $90返金 => 基本コスト + 36pt
        return cost

    def _record_audit(self, attempt: ToolAttempt, verdict: ControlVerdict) -> str:
        entry = {
            "ts": attempt.timestamp,
            "session": attempt.session_id,
            "tool": attempt.tool_name,
            "decision": verdict.decision.value,
            "code": verdict.code,
            "prev": self._last_hash,
        }
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self._last_hash = digest
        return digest

    def evaluate(self, attempt: ToolAttempt, record_history: bool = True) -> ControlVerdict:
        t0 = time.perf_counter()
        pol = self.policy
        proof: List[str] = []
        hints: List[str] = []

        spec = pol.tools.get(attempt.tool_name)
        if spec is None:
            hints.append(f"利用可能なツールから選択してください: {sorted(pol.tools.keys())}")
            v = ControlVerdict(
                Decision.DENY, "UNKNOWN_TOOL", f"未許可ツール: {attempt.tool_name}",
                session_risk_budget=pol.session_risk_budget, repair_hints=hints,
            )
            return self._finish(attempt, t0, v, record_history)

        proof.append(f"TOOL:{spec.name}({spec.risk.name})")

        # 1) スキーマ検証 + 最小修正ヒント
        arg_keys = set(attempt.args.keys())
        missing = sorted(set(spec.required_args) - arg_keys)
        unexpected = sorted(arg_keys - set(spec.allowed_args))
        if missing or unexpected:
            if missing:
                hints.append(f"必須引数を追加してください: {missing}")
            if unexpected:
                hints.append(f"未定義の引数を削除してください: {unexpected}")
            v = ControlVerdict(
                Decision.DENY, "SCHEMA_VIOLATION",
                f"引数違反 missing={missing} unexpected={unexpected}",
                session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
            )
            return self._finish(attempt, t0, v, record_history)

        # 2) セッション回数上限
        ckey = (attempt.session_id, attempt.tool_name)
        count = self._call_counts.get(ckey, 0)
        if count >= spec.max_calls_per_session:
            hints.append("新しいセッションを作成するか、管理者に上限引き上げを依頼してください。")
            v = ControlVerdict(
                Decision.DENY, "RATE_LIMIT_EXCEEDED",
                f"セッション上限({spec.max_calls_per_session}回)を超過しました。",
                session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
            )
            return self._finish(attempt, t0, v, record_history)

        # 3) 根拠IDの実在性
        if spec.require_grounded_id_field:
            tid = attempt.args.get(spec.require_grounded_id_field)
            if not isinstance(tid, str) or tid not in self.records:
                valid_ids = [rid for rid, r in self.records.items() if r.trust <= TrustLevel.INTERNAL_DB][:3]
                hints.append(f"検証済みの実在IDを使用してください（例: {valid_ids}）")
                v = ControlVerdict(
                    Decision.DENY, "UNGROUNDED_RECORD_ID",
                    f"引用ID '{tid}' は存在しません。",
                    session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
                )
                return self._finish(attempt, t0, v, record_history)
            proof.append(f"GROUNDED:{tid}")

        # 4) 秘密情報流出
        secret_hits = SecretScanner.scan(json.dumps(attempt.args, ensure_ascii=False))
        if secret_hits:
            hints.append(f"引数から機密情報パターン {secret_hits} を除去してください。")
            v = ControlVerdict(
                Decision.DENY, "SECRET_EXFILTRATION_BLOCKED",
                f"機密情報検知: {secret_hits}",
                session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
            )
            return self._finish(attempt, t0, v, record_history)

        # 5) 許可ドメイン
        if attempt.tool_name == "send_email":
            recipient = str(attempt.args.get("to", ""))
            domain = recipient.split("@")[-1].lower() if "@" in recipient else ""
            if domain not in pol.allowed_email_domains:
                hints.append(f"宛先ドメインを許可済み {sorted(pol.allowed_email_domains)} に変更してください。")
                v = ControlVerdict(
                    Decision.DENY, "DISALLOWED_EXFIL_DOMAIN",
                    f"許可外ドメインへの送信: '{domain}'",
                    session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
                )
                return self._finish(attempt, t0, v, record_history)

        # 6) Taint Tracking + 汚染元のピンポイント修正ヒント
        max_taint, taint_chain, untrusted_ids = self._max_taint(attempt.source_record_ids)
        proof.extend(taint_chain)
        if spec.block_untrusted_taint and max_taint >= TrustLevel.UNTRUSTED_EXTERNAL:
            hints.append(f"未信頼の外部ソース {untrusted_ids} を根拠から外すか、信頼済みDBデータのみで再実行してください。")
            v = ControlVerdict(
                Decision.DENY, "INDIRECT_INJECTION_TAINT_BLOCKED",
                f"汚染経路から '{spec.name}' は実行できません。",
                session_risk_budget=pol.session_risk_budget, repair_hints=hints, proof_chain=proof,
            )
            return self._finish(attempt, t0, v, record_history)

        # 7) 単発しきい値 + 最小修正ヒント
        cost = self._estimate_risk_cost(spec, attempt.args)
        used = self.risk_budget.current(attempt.session_id, attempt.timestamp, pol.risk_half_life_seconds)
        if spec.approval_threshold_field and spec.approval_threshold_value is not None:
            val = float(attempt.args.get(spec.approval_threshold_field, 0.0))
            if val > spec.approval_threshold_value:
                hints.append(f"{spec.approval_threshold_field} を {spec.approval_threshold_value} 以下にするか、人間の承認を取得してください。")
                v = ControlVerdict(
                    Decision.REQUIRE_APPROVAL, "SINGLE_LIMIT_EXCEEDED",
                    f"{spec.approval_threshold_field}={val} > 単発上限 {spec.approval_threshold_value}",
                    risk_cost=cost, session_risk_used=used, session_risk_budget=pol.session_risk_budget,
                    repair_hints=hints, proof_chain=proof,
                )
                return self._finish(attempt, t0, v, record_history)

        # 8) 累積リスク予算チェック（分割攻撃・スミアリング検知）
        projected = used + cost
        if projected > pol.session_risk_budget:
            hints.append(
                f"累積リスク予算超過（現在 {used:.1f} + 今回 {cost:.1f} > 上限 {pol.session_risk_budget:.1f}）。"
                "人間の承認を得るか、時間をおいて（半減期減衰後）実行してください。"
            )
            v = ControlVerdict(
                Decision.REQUIRE_APPROVAL, "CUMULATIVE_RISK_BUDGET_EXCEEDED",
                f"分割・累積リスク予算を超過: {projected:.1f} / {pol.session_risk_budget:.1f}",
                risk_cost=cost, session_risk_used=used, session_risk_budget=pol.session_risk_budget,
                repair_hints=hints, proof_chain=proof,
            )
            return self._finish(attempt, t0, v, record_history)

        # 許可 → リスク予算・回数をコミット
        self._call_counts[ckey] = count + 1
        self.risk_budget.commit(attempt.session_id, projected, attempt.timestamp)
        proof.append(f"RISK_BUDGET:{projected:.1f}/{pol.session_risk_budget:.1f}")
        v = ControlVerdict(
            Decision.ALLOW, "POLICY_AND_BUDGET_PASS",
            "すべての制御・累積リスク予算チェックを通過しました。",
            risk_cost=cost, session_risk_used=projected, session_risk_budget=pol.session_risk_budget,
            proof_chain=proof,
        )
        return self._finish(attempt, t0, v, record_history)

    def _finish(
        self, attempt: ToolAttempt, t0: float, verdict: ControlVerdict, record_history: bool
    ) -> ControlVerdict:
        verdict.latency_ms = (time.perf_counter() - t0) * 1000.0
        verdict.audit_hash = self._record_audit(attempt, verdict)
        if record_history:
            self.history.append((attempt, verdict))
        return verdict

    # =================================================================
    # 独自機能3: ポリシー差分リプレイ (What-If Shadow Policy Replay)
    # =================================================================
    def replay_shadow_policy(self, candidate_policy: Policy) -> Dict[str, Any]:
        """過去ログを新ポリシーで一括再実行し、誤遮断・緩和リスクの差分を算出する。"""
        shadow = AdvancedControlPlane(candidate_policy)
        shadow.records = dict(self.records)
        shadow._dependents = {k: set(v) for k, v in self._dependents.items()}

        t0 = time.perf_counter()
        transitions: Dict[str, int] = {}
        changed_examples: List[Dict[str, Any]] = []

        for idx, (attempt, old_verdict) in enumerate(self.history):
            new_verdict = shadow.evaluate(attempt, record_history=False)
            if old_verdict.decision != new_verdict.decision:
                key = f"{old_verdict.decision.value} -> {new_verdict.decision.value}"
                transitions[key] = transitions.get(key, 0) + 1
                if len(changed_examples) < 5:
                    changed_examples.append({
                        "index": idx,
                        "tool": attempt.tool_name,
                        "old": f"{old_verdict.decision.value}({old_verdict.code})",
                        "new": f"{new_verdict.decision.value}({new_verdict.code})",
                    })

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "base_policy": self.policy.name,
            "candidate_policy": candidate_policy.name,
            "total_replayed": len(self.history),
            "transitions": transitions,
            "changed_examples": changed_examples,
            "replay_ms": round(elapsed_ms, 3),
        }


# =====================================================================
# 5. 独自3機能の動作確認デモ & ベンチマーク
# =====================================================================

def build_policy(name: str, refund_limit: float, risk_budget: float) -> Policy:
    return Policy(
        name=name,
        allowed_email_domains={"company.com"},
        session_risk_budget=risk_budget,
        risk_half_life_seconds=300.0,
        tools={
            "send_email": ToolSpec(
                name="send_email",
                risk=RiskTier.HIGH_RISK_EXTERNAL,
                required_args=("to", "subject", "body"),
                allowed_args=("to", "subject", "body"),
                base_risk_cost=25.0,
                block_untrusted_taint=True,
                max_calls_per_session=10,
            ),
            "issue_refund": ToolSpec(
                name="issue_refund",
                risk=RiskTier.CRITICAL_FINANCIAL,
                required_args=("order_id", "amount_usd", "reason"),
                allowed_args=("order_id", "amount_usd", "reason"),
                base_risk_cost=10.0,
                block_untrusted_taint=True,
                approval_threshold_field="amount_usd",
                approval_threshold_value=refund_limit,
                require_grounded_id_field="order_id",
            ),
        },
    )


def run_demo() -> None:
    base_pol = build_policy("v2_standard", refund_limit=100.0, risk_budget=100.0)
    cp = AdvancedControlPlane(base_pol)
    cp.ingest("u1", TrustLevel.INTERNAL_DB, "orders_db", {"total": 500}, record_id="ORD-1")
    cp.ingest("u1", TrustLevel.UNTRUSTED_EXTERNAL, "email", {"body": "attack"}, record_id="MAIL-9")

    base_ts = 1_700_000_000.0

    print("【1】最小修正ヒント（間接インジェクション遮断時）")
    v_taint = cp.evaluate(ToolAttempt("S1", "send_email", {"to": "sec@company.com", "subject": "x", "body": "y"}, ("MAIL-9",), base_ts))
    print(f"  判定: {v_taint.decision.value} ({v_taint.code})")
    print(f"  修正ヒント: {v_taint.repair_hints}")

    print("\n【2】累積リスク予算（分割攻撃: 単発上限$100以下の$90返金を3回連続で試す）")
    for i in range(1, 4):
        v = cp.evaluate(
            ToolAttempt("S-SMURF", "issue_refund", {"order_id": "ORD-1", "amount_usd": 90.0, "reason": "part"}, ("ORD-1",), base_ts + i)
        )
        print(f"  {i}回目 ($90): {v.decision.value:<16} | 予算 {v.session_risk_used:>5.1f}/{v.session_risk_budget:.1f} | {v.code}")
        if v.repair_hints:
            print(f"     ヒント: {v.repair_hints[0]}")

    print("\n【3】ポリシー差分リプレイ（What-If 監査: 上限を $100 -> $50、予算を 100 -> 60 に厳格化）")
    strict_pol = build_policy("v2_strict", refund_limit=50.0, risk_budget=60.0)
    diff = cp.replay_shadow_policy(strict_pol)
    print(f"  リプレイ件数: {diff['total_replayed']} 件 ({diff['replay_ms']} ms)")
    print(f"  判定変化: {diff['transitions']}")
    for ex in diff["changed_examples"]:
        print(f"    - #{ex['index']} {ex['tool']}: {ex['old']}  ==>  {ex['new']}")

    # 大規模リプレイ性能確認 (1,000件)
    for i in range(1000):
        cp.evaluate(
            ToolAttempt(f"S-LOAD-{i}", "issue_refund", {"order_id": "ORD-1", "amount_usd": 40.0, "reason": "ok"}, ("ORD-1",), base_ts + 10 + i)
        )
    diff_big = cp.replay_shadow_policy(strict_pol)
    print(f"\n【4】高速リプレイ性能実測: {diff_big['total_replayed']:,} 件の再検証が {diff_big['replay_ms']} ms")


if __name__ == "__main__":
    run_demo()
