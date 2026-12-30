"""
#4 保守・製造・店舗向け「障害履歴 → 再発防止チェックリスト」AI 最高性能版 (incident_checklist_ai.py)

ゼロ外部依存（Python標準ライブラリのみ）。
過去の障害・トラブル記録を JSON 永続ストアに蓄積し、
文字 N-gram + TF-IDF 重み付き類似度検索（日本語の表記ゆれ耐性あり）で
関連する過去障害ID・必須確認チェックリスト・禁止事項をサブミリ秒で出力する。
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import time
import uuid
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclasses.dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    title: str
    tags: Tuple[str, ...]
    root_cause: str
    severity: str       # CRITICAL / HIGH / MEDIUM
    prevention_step: str
    do_not: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> IncidentRecord:
        return cls(
            incident_id=d["incident_id"],
            title=d["title"],
            tags=tuple(d.get("tags", ())),
            root_cause=d["root_cause"],
            severity=d["severity"],
            prevention_step=d["prevention_step"],
            do_not=d.get("do_not", ""),
        )


def _char_ngrams(text: str, n: int = 2) -> List[str]:
    cleaned = "".join(text.lower().split())
    if len(cleaned) < n:
        return [cleaned] if cleaned else []
    return [cleaned[i : i + n] for i in range(len(cleaned) - n + 1)]


@dataclasses.dataclass
class ChecklistResult:
    work_description: str
    matched_incidents: List[Tuple[float, IncidentRecord]]
    checklist: List[Dict[str, str]]
    prohibited_actions: List[Dict[str, str]]
    latency_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "work_description": self.work_description,
            "matched_count": len(self.matched_incidents),
            "checklist": self.checklist,
            "prohibited_actions": self.prohibited_actions,
            "latency_ms": round(self.latency_ms, 4),
        }

    def to_markdown(self) -> str:
        lines = [
            f"## 作業前 再発防止チェックリスト（{self.latency_ms:.3f} ms）",
            f"- 対象作業: {self.work_description}",
            f"- 関連過去障害: {len(self.matched_incidents)} 件",
            "",
            "### 必須確認項目",
        ]
        for i, item in enumerate(self.checklist, start=1):
            lines.append(
                f"- [ ] {i}. **[{item['severity']}]** {item['step']}（根拠: `{item['source_id']}` {item['source_title']}）"
            )
        if self.prohibited_actions:
            lines.append("")
            lines.append("### 禁止事項")
            for item in self.prohibited_actions:
                lines.append(f"- [!] {item['do_not']}（根拠: `{item['source_id']}`）")
        return "\n".join(lines)


class IncidentChecklistAI:
    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path
        self.incidents: List[IncidentRecord] = []
        self._idf: Dict[str, float] = {}
        self._doc_vecs: List[Dict[str, float]] = []
        if db_path and os.path.exists(db_path):
            self.load(db_path)

    def save(self, path: Optional[str] = None) -> None:
        target = path or self.db_path
        if not target:
            return
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            json.dump([r.to_dict() for r in self.incidents], f, ensure_ascii=False, indent=2)

    def load(self, path: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            items = json.load(f)
        self.incidents = [IncidentRecord.from_dict(x) for x in items]
        self._rebuild_index()

    def add_incident(
        self,
        title: str,
        tags: List[str],
        root_cause: str,
        severity: str,
        prevention_step: str,
        do_not: str,
        incident_id: Optional[str] = None,
    ) -> IncidentRecord:
        rec = IncidentRecord(
            incident_id=incident_id or f"INC-{uuid.uuid4().hex[:6].upper()}",
            title=title,
            tags=tuple(t.lower() for t in tags),
            root_cause=root_cause,
            severity=severity,
            prevention_step=prevention_step,
            do_not=do_not,
        )
        self.incidents.append(rec)
        self._rebuild_index()
        self.save()
        return rec

    def _doc_text(self, rec: IncidentRecord) -> str:
        return f"{rec.title} {' '.join(rec.tags)} {rec.root_cause}"

    def _rebuild_index(self) -> None:
        n_docs = len(self.incidents)
        if n_docs == 0:
            self._idf = {}
            self._doc_vecs = []
            return
        df: Counter[str] = Counter()
        doc_tfs: List[Counter[str]] = []
        for rec in self.incidents:
            ngrams = _char_ngrams(self._doc_text(rec), 2)
            tf = Counter(ngrams)
            doc_tfs.append(tf)
            for term in tf:
                df[term] += 1

        self._idf = {t: math.log((n_docs + 1) / (c + 1)) + 1.0 for t, c in df.items()}
        self._doc_vecs = []
        for tf in doc_tfs:
            vec = {t: cnt * self._idf[t] for t, cnt in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._doc_vecs.append({t: v / norm for t, v in vec.items()})

    def _query_vec(self, text: str) -> Dict[str, float]:
        tf = Counter(_char_ngrams(text, 2))
        vec = {t: cnt * self._idf.get(t, 0.5) for t, cnt in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    def generate_checklist(self, work_description: str, max_items: int = 8, min_score: float = 0.08) -> ChecklistResult:
        t0 = time.perf_counter()
        qvec = self._query_vec(work_description)
        wt = work_description.lower()

        scored: List[Tuple[float, IncidentRecord]] = []
        for rec, dvec in zip(self.incidents, self._doc_vecs):
            # コサイン類似度（TF-IDF 2-gram）+ タグ一致ボーナス
            sim = sum(v * dvec.get(k, 0.0) for k, v in qvec.items())
            tag_bonus = sum(0.25 for tag in rec.tags if tag in wt)
            total = sim + tag_bonus
            if total >= min_score:
                scored.append((total, rec))

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
        scored.sort(key=lambda pair: (-pair[0], sev_rank.get(pair[1].severity, 9)))
        matched = scored[:max_items]

        checklist: List[Dict[str, str]] = []
        prohibited: List[Dict[str, str]] = []
        seen_steps: Set[str] = set()
        for score, rec in matched:
            if rec.prevention_step not in seen_steps:
                checklist.append({
                    "severity": rec.severity,
                    "step": rec.prevention_step,
                    "source_id": rec.incident_id,
                    "source_title": rec.title,
                    "score": f"{score:.2f}",
                })
                seen_steps.add(rec.prevention_step)
            if rec.do_not:
                prohibited.append({"do_not": rec.do_not, "source_id": rec.incident_id})

        return ChecklistResult(
            work_description=work_description,
            matched_incidents=matched,
            checklist=checklist,
            prohibited_actions=prohibited,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )


def build_sample_kb() -> IncidentChecklistAI:
    kb = IncidentChecklistAI()
    kb.add_incident(
        title="DBマイグレーションで本番テーブルロック",
        tags=["db", "データベース", "マイグレーション", "本番", "sql"],
        root_cause="営業時間中にインデックス追加をオンライン指定なしで実行",
        severity="CRITICAL",
        prevention_step="対象テーブル行数と実行計画を確認し、lock_timeout を設定してから実行する",
        do_not="営業時間中に本番DBへロックを伴う ALTER TABLE を直接流さない",
        incident_id="INC-101",
    )
    kb.add_incident(
        title="バックアップ未取得のまま設定変更して復旧遅延",
        tags=["設定", "本番", "変更", "デプロイ", "サーバー", "db"],
        root_cause="切り戻し手順と事前スナップショットを確認せずに反映",
        severity="HIGH",
        prevention_step="変更前の設定・DBスナップショットを取得し、ロールバック手順を確認する",
        do_not="バックアップ未確認のまま本番設定を上書きしない",
        incident_id="INC-102",
    )
    kb.add_incident(
        title="APIキーの有効期限切れによる決済停止",
        tags=["api", "キー", "証明書", "更新", "決済", "本番"],
        root_cause="ローテーション時に旧キー即時無効化し、再起動漏れが発生",
        severity="CRITICAL",
        prevention_step="新旧キーの並行運用期間を設け、全ワーカー再起動後の疎通を確認してから旧キーを失効する",
        do_not="新キーの全系反映を確認する前に旧キーを即時無効化しない",
        incident_id="INC-103",
    )
    kb.add_incident(
        title="冷蔵ショーケースの霜取り後に温度設定戻し忘れ",
        tags=["冷蔵", "店舗", "温度", "点検", "設備"],
        root_cause="作業完了時の指差し確認項目が口頭ベースだった",
        severity="HIGH",
        prevention_step="点検完了後30分以内に庫内温度が規定範囲(2〜5℃)へ戻ったことを記録する",
        do_not="温度確認を翌日に先送りして退勤しない",
        incident_id="INC-201",
    )
    return kb


def main() -> None:
    parser = argparse.ArgumentParser(description="障害履歴→再発防止チェックリストAI（最高性能版）")
    parser.add_argument("--work", help="これから行う作業内容")
    parser.add_argument("--db", help="障害履歴JSONファイルパス")
    parser.add_argument("--json", action="store_true", help="JSON出力")
    parser.add_argument("--bench", action="store_true", help="検索速度ベンチマーク")
    args = parser.parse_args()

    kb = IncidentChecklistAI(args.db) if args.db else build_sample_kb()

    if args.bench:
        n = 2000
        t0 = time.perf_counter()
        for _ in range(n):
            kb.generate_checklist("本番DBのスキーマ変更とAPIキー更新を実施")
        dt = time.perf_counter() - t0
        print(f"Benchmark: {n:,} queries = {dt:.3f}s ({n/dt:,.0f} q/sec, 平均 {dt/n*1000:.4f} ms/q)")
        return

    query = args.work or "夜間に本番DBのマイグレーションとAPIキーローテーションを行う"
    res = kb.generate_checklist(query)
    print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else res.to_markdown())


if __name__ == "__main__":
    main()
