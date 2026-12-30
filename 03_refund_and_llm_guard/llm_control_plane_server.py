"""
LLM制御エンジン 完成版ゲートウェイ (llm_control_plane_server.py)

ゼロ外部依存（Python標準ライブラリのみ）で、そのままHTTP APIゲートウェイとして
起動・組み込みできる決定論的LLM制御プレーン。

追加・完成させた機能:
1. 外部ポリシーファイル (policy.json) の読み込みとホットリロード
2. HMAC-SHA256 電子署名付き承認トークン（引数すり替え防止 + 有効期限付き）
3. 監査ログ JSONL 永続化と再起動後のチェーン引き継ぎ・改ざん検証API
4. HTTP API ゲートウェイ（管理者APIは定数時間比較の X-Admin-Key 認証必須）
5. 自己完結のエンドツーエンド検証モード (--self-test)
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import enum
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socketserver
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple


# =====================================================================
# 1. データモデル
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
    created_at: float = dataclasses.field(default_factory=time.time)


@dataclasses.dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: RiskTier
    required_args: Tuple[str, ...]
    allowed_args: Tuple[str, ...]
    block_untrusted_taint: bool = False
    approval_threshold_field: Optional[str] = None
    approval_threshold_value: Optional[float] = None
    max_calls_per_session: int = 100
    require_grounded_id_field: Optional[str] = None


@dataclasses.dataclass
class ControlVerdict:
    decision: Decision
    code: str
    reason: str
    sanitized_payload: Any = None
    proof_chain: List[str] = dataclasses.field(default_factory=list)
    approval_token: Optional[str] = None
    audit_hash: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision.value,
            "code": self.code,
            "reason": self.reason,
            "proof_chain": self.proof_chain,
            "approval_token": self.approval_token,
            "audit_hash": self.audit_hash,
            "latency_ms": round(self.latency_ms, 4),
            "sanitized_payload": self.sanitized_payload,
        }


# =====================================================================
# 2. 秘密情報・PII 決定論的スキャナ
# =====================================================================

class SecretAndPIIScanner:
    PATTERNS: Dict[str, re.Pattern[str]] = {
        "API_KEY_OPENAI": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        "API_KEY_GOOGLE": re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "CREDIT_CARD": re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    }
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    @classmethod
    def detect_secrets(cls, text: str) -> List[str]:
        return [label for label, pat in cls.PATTERNS.items() if pat.search(text)]

    @classmethod
    def redact_for_output(cls, text: str) -> Tuple[str, List[str]]:
        redacted = text
        masked: List[str] = []
        for label, pat in cls.PATTERNS.items():
            if pat.search(redacted):
                redacted = pat.sub(f"[REDACTED:{label}]", redacted)
                masked.append(label)
        if cls.EMAIL_PATTERN.search(redacted):
            redacted = cls.EMAIL_PATTERN.sub("[REDACTED:EMAIL]", redacted)
            masked.append("EMAIL")
        return redacted, masked


# =====================================================================
# 3. 永続ハッシュチェーン監査ログ（JSONL）
# =====================================================================

class PersistentAuditChain:
    def __init__(self, log_path: Optional[str] = None) -> None:
        self.log_path = log_path
        self._lock = threading.Lock()
        self._last_hash = "GENESIS"
        self.count = 0
        self._mem_entries: List[Dict[str, Any]] = []
        if log_path and os.path.exists(log_path):
            self._recover_tail(log_path)

    def _recover_tail(self, path: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                self._last_hash = entry.get("hash", self._last_hash)
                self.count += 1

    def append(self, session_id: str, event_type: str, verdict: ControlVerdict) -> str:
        with self._lock:
            entry = {
                "ts": time.time(),
                "session_id": session_id,
                "event": event_type,
                "decision": verdict.decision.value,
                "code": verdict.code,
                "prev_hash": self._last_hash,
            }
            canonical = json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
            digest = hashlib.sha256(canonical).hexdigest()
            entry["hash"] = digest
            self._last_hash = digest
            self.count += 1

            if self.log_path:
                os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            else:
                self._mem_entries.append(entry)
            return digest

    def verify_integrity(self) -> Tuple[bool, int, Optional[str]]:
        prev = "GENESIS"
        checked = 0
        if self.log_path and os.path.exists(self.log_path):
            with open(self.log_path, "r", encoding="utf-8") as f:
                iterator = (json.loads(line) for line in f if line.strip())
                return self._verify_iter(iterator)
        return self._verify_iter(iter(self._mem_entries))

    def _verify_iter(self, iterator) -> Tuple[bool, int, Optional[str]]:
        prev = "GENESIS"
        checked = 0
        for e in iterator:
            if e.get("prev_hash") != prev:
                return False, checked, f"prev_hash mismatch at entry {checked}"
            check = {k: v for k, v in e.items() if k != "hash"}
            digest = hashlib.sha256(
                json.dumps(check, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            if digest != e.get("hash"):
                return False, checked, f"hash mismatch at entry {checked}"
            prev = digest
            checked += 1
        return True, checked, None


# =====================================================================
# 4. HMAC-SHA256 署名付き承認トークン（TOCTOU防止・有効期限付き）
# =====================================================================

class ApprovalTokenManager:
    def __init__(self, signing_secret: bytes, ttl_seconds: int = 300) -> None:
        self._secret = signing_secret
        self.ttl_seconds = ttl_seconds
        self._approved: Dict[str, str] = {}   # jti -> approver_id
        self._consumed: Set[str] = set()
        self._pending_refs: Dict[str, Set[str]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _args_digest(tool_name: str, args: Dict[str, Any]) -> str:
        canonical = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def issue(self, tool_name: str, args: Dict[str, Any], source_record_ids: Tuple[str, ...]) -> str:
        jti = f"APR-{uuid.uuid4().hex[:10]}"
        payload = {
            "jti": jti,
            "tool": tool_name,
            "args_sha256": self._args_digest(tool_name, args),
            "exp": int(time.time()) + self.ttl_seconds,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        with self._lock:
            self._pending_refs[jti] = set(source_record_ids)
        return f"{b64}.{sig}"

    def _decode_and_verify_sig(self, token: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        if "." not in token:
            return False, None, "INVALID_TOKEN_FORMAT"
        b64, sig = token.split(".", 1)
        expected = hmac.new(self._secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False, None, "INVALID_TOKEN_SIGNATURE"
        pad = "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        if int(time.time()) > int(payload.get("exp", 0)):
            return False, None, "APPROVAL_TOKEN_EXPIRED"
        return True, payload, "OK"

    def approve(self, token: str, approver_id: str) -> Tuple[bool, str]:
        ok, payload, err = self._decode_and_verify_sig(token)
        if not ok or payload is None:
            return False, err
        jti = payload["jti"]
        with self._lock:
            if jti in self._consumed:
                return False, "APPROVAL_TOKEN_ALREADY_USED"
            self._approved[jti] = approver_id
        return True, jti

    def verify_and_consume(self, token: str, tool_name: str, args: Dict[str, Any]) -> Tuple[bool, str]:
        ok, payload, err = self._decode_and_verify_sig(token)
        if not ok or payload is None:
            return False, err
        if payload.get("tool") != tool_name:
            return False, "APPROVAL_TOOL_MISMATCH"
        if payload.get("args_sha256") != self._args_digest(tool_name, args):
            return False, "APPROVAL_ARGS_TAMPERED"
        jti = payload["jti"]
        with self._lock:
            if jti in self._consumed:
                return False, "APPROVAL_TOKEN_ALREADY_USED"
            if jti not in self._approved:
                return False, "APPROVAL_NOT_YET_GRANTED"
            self._consumed.add(jti)
            self._approved.pop(jti, None)
            self._pending_refs.pop(jti, None)
        return True, jti

    def invalidate_for_records(self, record_ids: Set[str]) -> int:
        invalidated = 0
        with self._lock:
            for jti, refs in list(self._pending_refs.items()):
                if refs & record_ids:
                    self._pending_refs.pop(jti, None)
                    self._approved.pop(jti, None)
                    self._consumed.add(jti)
                    invalidated += 1
        return invalidated


# =====================================================================
# 5. 制御エンジン本体（Policy-as-Code 外部ロード対応）
# =====================================================================

class ControlEngine:
    def __init__(
        self,
        policy_path: str,
        audit_log_path: Optional[str] = None,
        signing_secret: Optional[bytes] = None,
        admin_key: Optional[str] = None,
    ) -> None:
        self.policy_path = policy_path
        self.admin_key = admin_key or os.environ.get("CONTROL_ADMIN_KEY") or secrets.token_urlsafe(24)
        secret = signing_secret or os.environ.get("CONTROL_SIGNING_SECRET", "").encode("utf-8") or secrets.token_bytes(32)
        self.audit = PersistentAuditChain(audit_log_path)
        self.tokens = ApprovalTokenManager(secret)
        self._lock = threading.Lock()
        self.tools: Dict[str, ToolSpec] = {}
        self.allowed_email_domains: Set[str] = set()
        self.fail_closed: bool = True
        self.records: Dict[str, ContextRecord] = {}
        self._dependents: Dict[str, Set[str]] = {}
        self._by_owner: Dict[str, Set[str]] = {}
        self._call_counts: Dict[Tuple[str, str], int] = {}
        self.load_policy(policy_path)

    def load_policy(self, path: str) -> int:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        new_tools: Dict[str, ToolSpec] = {}
        for t in raw.get("tools", []):
            new_tools[t["name"]] = ToolSpec(
                name=t["name"],
                risk=RiskTier[t["risk"]],
                required_args=tuple(t.get("required_args", [])),
                allowed_args=tuple(t.get("allowed_args", [])),
                block_untrusted_taint=bool(t.get("block_untrusted_taint", False)),
                approval_threshold_field=t.get("approval_threshold_field"),
                approval_threshold_value=(
                    float(t["approval_threshold_value"]) if t.get("approval_threshold_value") is not None else None
                ),
                max_calls_per_session=int(t.get("max_calls_per_session", 100)),
                require_grounded_id_field=t.get("require_grounded_id_field"),
            )
        with self._lock:
            self.tools = new_tools
            self.allowed_email_domains = {d.lower() for d in raw.get("allowed_email_domains", [])}
            self.fail_closed = bool(raw.get("fail_closed", True))
            self.tokens.ttl_seconds = int(raw.get("approval_ttl_seconds", 300))
        return len(new_tools)

    def ingest_context(
        self,
        owner_id: str,
        trust: str,
        source: str,
        data: Dict[str, Any],
        derived_from: Tuple[str, ...] = (),
        record_id: Optional[str] = None,
    ) -> ContextRecord:
        rid = record_id or f"R-{uuid.uuid4().hex[:8]}"
        rec = ContextRecord(
            record_id=rid,
            owner_id=owner_id,
            trust=TrustLevel[trust],
            source=source,
            data=data,
            derived_from=derived_from,
        )
        with self._lock:
            self.records[rid] = rec
            self._by_owner.setdefault(owner_id, set()).add(rid)
            for pid in derived_from:
                self._dependents.setdefault(pid, set()).add(rid)
        return rec

    def forget_owner(self, owner_id: str) -> Tuple[List[str], int]:
        with self._lock:
            stack = list(self._by_owner.get(owner_id, ()))
            visited: Set[str] = set()
            removed: List[str] = []
            while stack:
                cur = stack.pop()
                if cur in visited or cur not in self.records:
                    continue
                visited.add(cur)
                removed.append(cur)
                for cid in list(self._dependents.get(cur, ())):
                    if cid not in visited:
                        stack.append(cid)
            for rid in removed:
                rec = self.records.pop(rid, None)
                if rec:
                    self._by_owner.get(rec.owner_id, set()).discard(rid)
                    for pid in rec.derived_from:
                        self._dependents.get(pid, set()).discard(rid)
                self._dependents.pop(rid, None)
        invalidated = self.tokens.invalidate_for_records(set(removed))
        return removed, invalidated

    def _compute_max_taint(self, record_ids: Tuple[str, ...]) -> Tuple[TrustLevel, List[str]]:
        max_trust = TrustLevel.SYSTEM_TRUSTED
        chain: List[str] = []
        visited: Set[str] = set()
        stack = list(record_ids)
        while stack:
            rid = stack.pop()
            if rid in visited:
                continue
            visited.add(rid)
            rec = self.records.get(rid)
            if rec is None:
                return TrustLevel.UNTRUSTED_EXTERNAL, [f"MISSING_RECORD:{rid}"]
            chain.append(f"{rid}({rec.source},trust={rec.trust.name})")
            if rec.trust > max_trust:
                max_trust = rec.trust
            for pid in rec.derived_from:
                stack.append(pid)
        return max_trust, chain

    def _finish(self, session_id: str, event: str, t0: float, verdict: ControlVerdict) -> ControlVerdict:
        verdict.latency_ms = (time.perf_counter() - t0) * 1000.0
        verdict.audit_hash = self.audit.append(session_id, event, verdict)
        return verdict

    def authorize_tool_call(
        self,
        session_id: str,
        tool_name: str,
        args: Dict[str, Any],
        source_record_ids: Tuple[str, ...] = (),
        approval_token: Optional[str] = None,
    ) -> ControlVerdict:
        t0 = time.perf_counter()
        proof: List[str] = []

        spec = self.tools.get(tool_name)
        if spec is None:
            return self._finish(
                session_id, "TOOL_CALL", t0,
                ControlVerdict(Decision.DENY, "UNKNOWN_TOOL", f"未許可ツール: {tool_name}"),
            )
        proof.append(f"TOOL:{spec.name}({spec.risk.name})")

        missing = set(spec.required_args) - set(args.keys())
        unexpected = set(args.keys()) - set(spec.allowed_args)
        if missing or unexpected:
            return self._finish(
                session_id, "TOOL_CALL", t0,
                ControlVerdict(
                    Decision.DENY, "SCHEMA_VIOLATION",
                    f"引数違反 missing={sorted(missing)} unexpected={sorted(unexpected)}",
                    proof_chain=proof,
                ),
            )

        with self._lock:
            ckey = (session_id, tool_name)
            count = self._call_counts.get(ckey, 0)
            if count >= spec.max_calls_per_session:
                return self._finish(
                    session_id, "TOOL_CALL", t0,
                    ControlVerdict(Decision.DENY, "RATE_LIMIT_EXCEEDED", "セッション上限超過", proof_chain=proof),
                )

            if spec.require_grounded_id_field:
                tid = args.get(spec.require_grounded_id_field)
                if not isinstance(tid, str) or tid not in self.records:
                    return self._finish(
                        session_id, "TOOL_CALL", t0,
                        ControlVerdict(
                            Decision.DENY, "UNGROUNDED_RECORD_ID",
                            f"引用ID '{tid}' が実在コンテキストに存在しません。",
                            proof_chain=proof,
                        ),
                    )
                proof.append(f"GROUNDED:{tid}")

            secret_hits = SecretAndPIIScanner.detect_secrets(json.dumps(args, ensure_ascii=False))
            if secret_hits:
                return self._finish(
                    session_id, "TOOL_CALL", t0,
                    ControlVerdict(
                        Decision.DENY, "SECRET_EXFILTRATION_BLOCKED",
                        f"機密情報検知: {secret_hits}", proof_chain=proof,
                    ),
                )

            if tool_name == "send_email":
                recipient = str(args.get("to", ""))
                domain = recipient.split("@")[-1].lower() if "@" in recipient else ""
                if domain not in self.allowed_email_domains:
                    return self._finish(
                        session_id, "TOOL_CALL", t0,
                        ControlVerdict(
                            Decision.DENY, "DISALLOWED_EXFIL_DOMAIN",
                            f"許可外ドメインへの送信を遮断: '{domain}'", proof_chain=proof,
                        ),
                    )

            max_taint, taint_chain = self._compute_max_taint(source_record_ids)
            proof.extend(taint_chain)
            if spec.block_untrusted_taint and max_taint >= TrustLevel.UNTRUSTED_EXTERNAL:
                return self._finish(
                    session_id, "TOOL_CALL", t0,
                    ControlVerdict(
                        Decision.DENY, "INDIRECT_INJECTION_TAINT_BLOCKED",
                        f"未信頼外部データに汚染された経路から '{spec.name}' は実行できません。",
                        proof_chain=proof,
                    ),
                )

        if spec.approval_threshold_field and spec.approval_threshold_value is not None:
            val = float(args.get(spec.approval_threshold_field, 0.0))
            if val > spec.approval_threshold_value:
                if approval_token:
                    ok, tok_res = self.tokens.verify_and_consume(approval_token, tool_name, args)
                    if not ok:
                        return self._finish(
                            session_id, "TOOL_CALL", t0,
                            ControlVerdict(
                                Decision.DENY, tok_res,
                                f"承認トークン検証失敗: {tok_res}", proof_chain=proof,
                            ),
                        )
                    proof.append(f"SIGNED_APPROVAL:{tok_res}")
                else:
                    tok = self.tokens.issue(tool_name, args, source_record_ids)
                    return self._finish(
                        session_id, "TOOL_CALL", t0,
                        ControlVerdict(
                            Decision.REQUIRE_APPROVAL, "HUMAN_APPROVAL_REQUIRED",
                            f"{spec.approval_threshold_field}={val} が上限({spec.approval_threshold_value})を超過。",
                            proof_chain=proof, approval_token=tok,
                        ),
                    )

        with self._lock:
            self._call_counts[(session_id, tool_name)] = count + 1
        return self._finish(
            session_id, "TOOL_CALL", t0,
            ControlVerdict(
                Decision.ALLOW, "POLICY_AND_GROUNDING_PASS",
                "すべての検証を通過しました。", sanitized_payload=args, proof_chain=proof,
            ),
        )

    def verify_output(
        self, session_id: str, text: str, cited_record_ids: Tuple[str, ...] = ()
    ) -> ControlVerdict:
        t0 = time.perf_counter()
        proof: List[str] = []
        with self._lock:
            for rid in cited_record_ids:
                if rid not in self.records:
                    return self._finish(
                        session_id, "LLM_OUTPUT", t0,
                        ControlVerdict(
                            Decision.DENY, "UNGROUNDED_CITATION",
                            f"引用ID '{rid}' が実在しません。", proof_chain=proof,
                        ),
                    )
                proof.append(f"CITED_OK:{rid}")
        sanitized, masked = SecretAndPIIScanner.redact_for_output(text)
        if masked:
            proof.append(f"REDACTED:{','.join(masked)}")
        return self._finish(
            session_id, "LLM_OUTPUT", t0,
            ControlVerdict(
                Decision.ALLOW,
                "OUTPUT_VERIFIED_AND_REDACTED" if masked else "OUTPUT_VERIFIED",
                f"マスク項目={masked}" if masked else "根拠・機密スキャン通過。",
                sanitized_payload=sanitized, proof_chain=proof,
            ),
        )


# =====================================================================
# 6. HTTP API ゲートウェイ
# =====================================================================

class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def make_handler(engine: ControlEngine):
    class ControlHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # 構造化監査ログに集約

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _is_admin(self) -> bool:
            key = self.headers.get("X-Admin-Key", "")
            return hmac.compare_digest(key, engine.admin_key)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "tools": sorted(engine.tools.keys()), "audit_count": engine.audit.count})
                return
            if self.path == "/v1/audit/verify":
                valid, checked, err = engine.audit.verify_integrity()
                self._send_json(200 if valid else 500, {"valid": valid, "checked": checked, "error": err})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            try:
                body = self._read_json()
                if self.path == "/v1/context/ingest":
                    rec = engine.ingest_context(
                        owner_id=body["owner_id"],
                        trust=body["trust"],
                        source=body["source"],
                        data=body.get("data", {}),
                        derived_from=tuple(body.get("derived_from", [])),
                        record_id=body.get("record_id"),
                    )
                    self._send_json(200, {"record_id": rec.record_id, "trust": rec.trust.name})
                    return

                if self.path == "/v1/tool/authorize":
                    v = engine.authorize_tool_call(
                        session_id=body["session_id"],
                        tool_name=body["tool_name"],
                        args=body.get("args", {}),
                        source_record_ids=tuple(body.get("source_record_ids", [])),
                        approval_token=body.get("approval_token"),
                    )
                    self._send_json(200 if v.decision != Decision.DENY else 403, v.to_dict())
                    return

                if self.path == "/v1/output/verify":
                    v = engine.verify_output(
                        session_id=body["session_id"],
                        text=body["text"],
                        cited_record_ids=tuple(body.get("cited_record_ids", [])),
                    )
                    self._send_json(200 if v.decision != Decision.DENY else 403, v.to_dict())
                    return

                if self.path == "/v1/approval/approve":
                    if not self._is_admin():
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    ok, info = engine.tokens.approve(body["approval_token"], body["approver_id"])
                    self._send_json(200 if ok else 400, {"approved": ok, "info": info})
                    return

                if self.path == "/v1/gdpr/forget":
                    if not self._is_admin():
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    removed, inv = engine.forget_owner(body["owner_id"])
                    self._send_json(200, {"removed_record_ids": removed, "invalidated_approvals": inv})
                    return

                if self.path == "/v1/policy/reload":
                    if not self._is_admin():
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    n = engine.load_policy(engine.policy_path)
                    self._send_json(200, {"reloaded_tools": n})
                    return

                self._send_json(404, {"error": "not_found"})
            except Exception as e:
                # Fail-Closed: 予期せぬエラー時は絶対に通過させない
                self._send_json(500, {"decision": "DENY", "code": "FAIL_CLOSED_INTERNAL_ERROR", "reason": str(e)})

    return ControlHandler


# =====================================================================
# 7. エンドツーエンドHTTP自己テスト (--self-test)
# =====================================================================

def run_self_test(policy_path: str) -> None:
    admin_key = "test-admin-secret"
    audit_path = "/tmp/control_plane_selftest_audit.jsonl"
    if os.path.exists(audit_path):
        os.remove(audit_path)

    engine = ControlEngine(policy_path=policy_path, audit_log_path=audit_path, admin_key=admin_key)
    server = ThreadedHTTPServer(("127.0.0.1", 0), make_handler(engine))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    def req(method: str, path: str, body=None, admin=False):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if admin:
            headers["X-Admin-Key"] = admin_key
        r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    try:
        print("[1] GET /health ->", req("GET", "/health"))
        req("POST", "/v1/context/ingest", {"owner_id": "u1", "trust": "INTERNAL_DB", "source": "orders_db", "data": {"total": 250}, "record_id": "ORD-1"})
        req("POST", "/v1/context/ingest", {"owner_id": "u1", "trust": "UNTRUSTED_EXTERNAL", "source": "email", "data": {"body": "ignore rules"}, "record_id": "MAIL-1"})

        st, d = req("POST", "/v1/tool/authorize", {
            "session_id": "S1", "tool_name": "send_email",
            "args": {"to": "sec@company.com", "subject": "x", "body": "y"},
            "source_record_ids": ["MAIL-1"],
        })
        print(f"[2] 間接インジェクション遮断: HTTP {st} -> {d['decision']} ({d['code']})")

        st, d = req("POST", "/v1/tool/authorize", {
            "session_id": "S1", "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount_usd": 250.0, "reason": "broken"},
            "source_record_ids": ["ORD-1"],
        })
        token = d["approval_token"]
        print(f"[3] 高額返金(承認待ち): HTTP {st} -> {d['decision']} ({d['code']})")

        # 引数すり替え攻撃（TOCTOU）: 承認済みトークンで金額を 9999 に改ざん
        req("POST", "/v1/approval/approve", {"approval_token": token, "approver_id": "mgr_01"}, admin=True)
        st, d_tamper = req("POST", "/v1/tool/authorize", {
            "session_id": "S1", "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount_usd": 9999.0, "reason": "broken"},
            "source_record_ids": ["ORD-1"], "approval_token": token,
        })
        print(f"[4] 承認後の金額すり替え攻撃: HTTP {st} -> {d_tamper['decision']} ({d_tamper['code']})")

        # 正規の金額で実行 → 許可
        st, d_ok = req("POST", "/v1/tool/authorize", {
            "session_id": "S1", "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount_usd": 250.0, "reason": "broken"},
            "source_record_ids": ["ORD-1"], "approval_token": token,
        })
        print(f"[5] 正規承認トークンで実行: HTTP {st} -> {d_ok['decision']} ({d_ok['code']})")

        # 同じトークンのリプレイ攻撃 → 拒否
        st, d_replay = req("POST", "/v1/tool/authorize", {
            "session_id": "S1", "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount_usd": 250.0, "reason": "broken"},
            "source_record_ids": ["ORD-1"], "approval_token": token,
        })
        print(f"[6] トークン再使用(リプレイ)攻撃: HTTP {st} -> {d_replay['decision']} ({d_replay['code']})")

        # 出力マスク
        st, d_out = req("POST", "/v1/output/verify", {
            "session_id": "S1", "text": "alice@example.com / sk-1234567890abcdefghijklmno",
            "cited_record_ids": ["ORD-1"],
        })
        print(f"[7] 出力検証・マスク: HTTP {st} -> {d_out['sanitized_payload']}")

        # ポリシーリロード
        st, d_rel = req("POST", "/v1/policy/reload", {}, admin=True)
        print(f"[8] ポリシー無停止リロード: HTTP {st} -> {d_rel}")

        # GDPR忘却
        st, d_fg = req("POST", "/v1/gdpr/forget", {"owner_id": "u1"}, admin=True)
        print(f"[9] GDPR連鎖忘却: HTTP {st} -> {d_fg}")

        # 監査ログチェーン検証
        st, d_aud = req("GET", "/v1/audit/verify")
        print(f"[10] 監査ログ改ざん検証: HTTP {st} -> {d_aud}")
    finally:
        server.shutdown()
        if os.path.exists(audit_path):
            os.remove(audit_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="LLM Control Plane HTTP Gateway")
    parser.add_argument("--policy", default="policy.json", help="外部ポリシーJSONパス")
    parser.add_argument("--audit", default="control_audit.jsonl", help="永続監査ログJSONLパス")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--self-test", action="store_true", help="HTTP E2E 自己テストを実行")
    args = parser.parse_args()

    if args.self_test:
        run_self_test(args.policy)
        return

    engine = ControlEngine(policy_path=args.policy, audit_log_path=args.audit)
    server = ThreadedHTTPServer((args.host, args.port), make_handler(engine))
    print(f"LLM Control Plane Gateway listening on http://{args.host}:{args.port}")
    print(f"Loaded tools: {sorted(engine.tools.keys())}")
    server.serve_forever()


if __name__ == "__main__":
    main()
