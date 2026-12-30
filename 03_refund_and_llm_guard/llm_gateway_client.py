"""
LLM呼び出し前後にそのまま挟む最小接続クライアント (llm_gateway_client.py)

外部ライブラリ不要（Python標準ライブラリのみ）。
OpenAI / Gemini / Claude / 自社LLM のどのSDKを使っていても、
外部データ取得・ツール実行・最終応答の3か所でこのクライアントを通すだけで
制御プレーン (llm_control_plane_server.py) の防波堤が有効になる。
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


class ControlPlaneClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        admin_key: Optional[str] = None,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.admin_key = admin_key
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        use_admin: bool = False,
    ) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if use_admin and self.admin_key:
            headers["X-Admin-Key"] = self.admin_key
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    # 1) 外部データや社内DBレコードをLLMに渡す前に登録する
    def ingest_context(
        self,
        owner_id: str,
        trust: str,
        source: str,
        data: Dict[str, Any],
        derived_from: Optional[List[str]] = None,
        record_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "owner_id": owner_id,
            "trust": trust,
            "source": source,
            "data": data,
        }
        if derived_from:
            payload["derived_from"] = derived_from
        if record_id:
            payload["record_id"] = record_id
        _, res = self._request("POST", "/v1/context/ingest", payload)
        return res

    # 2) LLMがツール呼び出しを提案した直後に検証する（ALLOW時のみ実行すること）
    def authorize_tool(
        self,
        session_id: str,
        tool_name: str,
        args: Dict[str, Any],
        source_record_ids: Optional[List[str]] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "session_id": session_id,
            "tool_name": tool_name,
            "args": args,
            "source_record_ids": source_record_ids or [],
        }
        if approval_token:
            payload["approval_token"] = approval_token
        _, res = self._request("POST", "/v1/tool/authorize", payload)
        return res

    # 3) LLMの最終回答をユーザーへ返す直前に検証・マスクする
    def verify_output(
        self,
        session_id: str,
        text: str,
        cited_record_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        _, res = self._request(
            "POST",
            "/v1/output/verify",
            {
                "session_id": session_id,
                "text": text,
                "cited_record_ids": cited_record_ids or [],
            },
        )
        return res

    # 管理者用: 人間承認トークンの有効化
    def approve(self, approval_token: str, approver_id: str) -> Dict[str, Any]:
        _, res = self._request(
            "POST",
            "/v1/approval/approve",
            {"approval_token": approval_token, "approver_id": approver_id},
            use_admin=True,
        )
        return res

    # 管理者用: policy.json の無停止リロード
    def reload_policy(self) -> Dict[str, Any]:
        _, res = self._request("POST", "/v1/policy/reload", {}, use_admin=True)
        return res

    # 管理者用: GDPR忘却
    def forget_owner(self, owner_id: str) -> Dict[str, Any]:
        _, res = self._request(
            "POST", "/v1/gdpr/forget", {"owner_id": owner_id}, use_admin=True
        )
        return res

    # 監査ログの改ざんチェック
    def verify_audit(self) -> Dict[str, Any]:
        _, res = self._request("GET", "/v1/audit/verify")
        return res
