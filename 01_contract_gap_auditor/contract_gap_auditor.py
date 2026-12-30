"""
契約書・見積書・仕様書「漏れ・矛盾・地雷条項」監査エンジン (contract_gap_auditor.py)

完全オフライン・ゼロ外部依存（Python標準ライブラリのみ）で動作し、
機密文書を外部クラウドへ一切送らずに以下を決定論的・根拠行番号付きで高速監査する。

主要機能:
1. 必須条項の「抜け漏れ」検出 (Gap Analysis) — 12項目
2. 金額・計算・消費税・日付・納期の「内部矛盾」検出 (Consistency Check)
3. 片務的・危険な「地雷条項」の検出 (Risk Clause Detection)
4. 旧版 / 新版の「改悪・差分」検出 (Revision Diff)
5. 総合リスクスコア (0-100 / Rank A-D) と修正依頼ドラフトの自動生成
6. 単体で閲覧できる美しい HTML 監査レポート出力 (--html) & JSON 出力 (--json)
7. 自己検証デモ (--demo) & スループット計測 (--bench)
"""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import hashlib
import html
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple


# =====================================================================
# 1. データモデル
# =====================================================================

@dataclasses.dataclass(frozen=True)
class Finding:
    finding_id: str
    severity: str       # CRITICAL / HIGH / MEDIUM / LOW
    category: str       # MISSING_CLAUSE / INCONSISTENCY / RISK_CLAUSE / DIFF_RISK
    title: str
    detail: str
    line_no: Optional[int]
    excerpt: str
    suggestion: str
    score_penalty: int

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class AuditReport:
    source_name: str
    doc_sha256: str
    risk_score: int      # 0 (安全) 〜 100 (極めて危険)
    rank: str            # A / B / C / D
    findings: List[Finding]
    extracted_amounts: List[Tuple[int, str, int]]
    extracted_deadlines: List[Tuple[int, str]]
    missing_clauses: List[str]
    request_email_draft: str
    audit_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_name": self.source_name,
            "doc_sha256": self.doc_sha256,
            "risk_score": self.risk_score,
            "rank": self.rank,
            "audit_ms": round(self.audit_ms, 3),
            "counts": {
                "total": len(self.findings),
                "CRITICAL": sum(1 for f in self.findings if f.severity == "CRITICAL"),
                "HIGH": sum(1 for f in self.findings if f.severity == "HIGH"),
                "MEDIUM": sum(1 for f in self.findings if f.severity == "MEDIUM"),
                "LOW": sum(1 for f in self.findings if f.severity == "LOW"),
            },
            "missing_clauses": self.missing_clauses,
            "extracted_amounts": [
                {"line": ln, "label": lbl, "value_yen": val}
                for ln, lbl, val in self.extracted_amounts
            ],
            "extracted_deadlines": [
                {"line": ln, "text": txt} for ln, txt in self.extracted_deadlines
            ],
            "findings": [f.to_dict() for f in self.findings],
            "request_email_draft": self.request_email_draft,
        }


# =====================================================================
# 2. 監査ルール定義（必須条項・地雷条項）
# =====================================================================

REQUIRED_CLAUSES: List[Tuple[str, re.Pattern[str], str, int, str]] = [
    ("損害賠償の上限", re.compile(r"(損害賠償.{0,20}(上限|限度|を超えない)|賠償責任.{0,20}(上限|限度))"), "HIGH", 18, "損害賠償責任の上限（例：直近12か月の支払総額まで）を明記してください。"),
    ("支払条件・支払期日", re.compile(r"(支払(い|期日|条件|方法)|振込|請求書発行後)"), "HIGH", 15, "支払期日・支払方法・振込手数料の負担者を明記してください。"),
    ("検収条件・みなし検収", re.compile(r"(検収|受入検査|みなし検収)"), "MEDIUM", 10, "納入後の検収期間（例：10営業日）と、連絡がない場合のみなし検収規定を追加してください。"),
    ("解除・中途解約条件", re.compile(r"(解除|中途解約|契約終了)"), "HIGH", 12, "催告解除・即時解除事由および中途解約時の精算ルールを明記してください。"),
    ("秘密保持義務", re.compile(r"(秘密保持|守秘義務|機密情報|NDA)"), "MEDIUM", 10, "秘密情報の定義・例外・契約終了後の存続期間を定めてください。"),
    ("知的財産権の帰属", re.compile(r"(知的財産|著作権|特許|権利の帰属)"), "HIGH", 14, "成果物および既存ノウハウ（バックグラウンドIP）の権利帰属を明確化してください。"),
    ("再委託の可否", re.compile(r"(再委託|下請)"), "LOW", 5, "再委託の事前承諾の要否と責任範囲を記載してください。"),
    ("反社会的勢力の排除", re.compile(r"(反社会的勢力|暴力団)"), "MEDIUM", 8, "反社会的勢力の排除条項（表明保証・解除権）を追加してください。"),
    ("不可抗力・免責", re.compile(r"(不可抗力|天災|自然災害)"), "LOW", 4, "災害・障害等の不可抗力時の履行遅延免責を記載してください。"),
    ("準拠法・管轄裁判所", re.compile(r"(準拠法|専属的合意管轄|管轄裁判所)"), "MEDIUM", 8, "紛争時の準拠法および第一審の専属的合意管轄裁判所を定めてください。"),
    ("契約不適合責任（瑕疵）", re.compile(r"(契約不適合|瑕疵担保|不具合.{0,10}修正|無償修補)"), "MEDIUM", 9, "納品後の不具合修補期間（例：納品後3か月）と範囲を明記してください。"),
    ("個人情報・データ保護", re.compile(r"(個人情報|プライバシー|データ保護|安全管理措置)"), "MEDIUM", 8, "個人情報の取り扱い・目的外利用禁止・漏えい時通知を記載してください。"),
]

RISK_RULES: List[Tuple[str, str, int, re.Pattern[str], str, str]] = [
    (
        "R_UNLIMITED_LIABILITY", "CRITICAL", 25,
        re.compile(r"(一切の損害|すべての損害|上限.{0,5}ない|無制限.{0,8}賠償|間接損害.{0,8}含む)"),
        "賠償責任の上限がない・または間接損害まで含む条項",
        "直接かつ通常の損害に限定し、受託金額・直近12か月報酬等を上限に設定する修正を交渉してください。",
    ),
    (
        "R_IP_FULL_TRANSFER", "HIGH", 16,
        re.compile(r"(一切の権利.{0,10}無償で譲渡|著作者人格権.{0,8}行使しない|すべての知的財産権.{0,10}甲に帰属)"),
        "知的財産権の無償・包括的譲渡リスク",
        "対価支払完了後の移転とし、既存の汎用ライブラリ・ノウハウ（乙の背景IP）は除外してください。",
    ),
    (
        "R_AUTO_RENEWAL_LOCK", "MEDIUM", 10,
        re.compile(r"(自動的に更新|自動更新|中途解約.{0,8}(できない|不可)|解約.{0,8}認めない)"),
        "自動更新・中途解約制限のリスク",
        "更新通知期限を短縮（例：30日前）し、違約金または合理的予告期間で解約可能にしてください。",
    ),
    (
        "R_UNILATERAL_CHANGE", "HIGH", 15,
        re.compile(r"(甲.{0,24}一方的|いつでも.{0,20}(変更|解除)|乙の承諾なく.{0,20}(変更|減額))"),
        "相手方の一方的な変更・減額・解除権限",
        "仕様・金額・期間の重要変更は双方の書面合意を必須とするよう修正してください。",
    ),
    (
        "R_NO_ACCEPTANCE_LIMIT", "HIGH", 12,
        re.compile(r"(甲が.{0,8}合格とするまで|無期限.{0,6}検収|瑕疵.{0,10}(永久|期限なし))"),
        "検収完了や修補責任に明確な期限がないリスク",
        "客観的な検収基準と期限（例：10営業日・みなし検収）および修補期間の上限を設けてください。",
    ),
    (
        "R_LONG_WARRANTY", "MEDIUM", 8,
        re.compile(r"(契約不適合.{0,15}(2年|3年|5年|２年|３年|５年)|瑕疵.{0,15}(2年|3年|5年))"),
        "契約不適合責任（瑕疵）期間が過長（2年以上）",
        "一般的なIT・業務委託の水準（検収後3〜12か月）への短縮を検討してください。",
    ),
]


# =====================================================================
# 3. 金額・日付抽出ヘルパ
# =====================================================================

AMOUNT_RE = re.compile(
    r"([一-龥ぁ-んァ-ヶA-Za-z0-9（）():：\s]{0,16}?)(?:金\s*)?([0-9][0-9,]*(?:\.[0-9]+)?)\s*(万円|億円|円)"
)
DEADLINE_RE = re.compile(r"(?:20[0-9]{2}[年/-][0-9]{1,2}[月/-][0-9]{1,2}日?)")
PAYMENT_DAYS_RE = re.compile(r"(?:請求書発行|納品|月末締め)[^0-9\n]{0,10}([0-9]+)\s*日(?:以内|後)")


def _parse_yen(num_str: str, unit: str) -> int:
    val = float(num_str.replace(",", ""))
    if unit == "億円":
        return int(round(val * 100_000_000))
    if unit == "万円":
        return int(round(val * 10_000))
    return int(round(val))


def extract_amounts(lines: List[str]) -> List[Tuple[int, str, int]]:
    out: List[Tuple[int, str, int]] = []
    for idx, line in enumerate(lines, start=1):
        for m in AMOUNT_RE.finditer(line):
            label = m.group(1).strip()
            yen = _parse_yen(m.group(2), m.group(3))
            out.append((idx, label, yen))
    return out


def extract_deadlines(lines: List[str]) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        for m in DEADLINE_RE.finditer(line):
            out.append((idx, m.group(0)))
    return out


# =====================================================================
# 4. 監査エンジン本体
# =====================================================================

class ContractGapAuditor:
    """決定論的・完全ローカルの契約書/見積書/仕様書監査エンジン。"""

    def audit_text(self, text: str, source_name: str = "document.txt") -> AuditReport:
        t0 = time.perf_counter()
        doc_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        lines = text.splitlines()
        findings: List[Finding] = []
        seq = 1

        def add_finding(
            severity: str, category: str, title: str, detail: str,
            line_no: Optional[int], excerpt: str, suggestion: str, penalty: int,
        ) -> None:
            nonlocal seq
            findings.append(
                Finding(
                    finding_id=f"G-{seq:03d}",
                    severity=severity,
                    category=category,
                    title=title,
                    detail=detail,
                    line_no=line_no,
                    excerpt=excerpt.strip()[:120],
                    suggestion=suggestion,
                    score_penalty=penalty,
                )
            )
            seq += 1

        # 1) 必須条項の「抜け漏れ」検出
        missing_clauses: List[str] = []
        for name, pat, sev, pen, sug in REQUIRED_CLAUSES:
            if not pat.search(text):
                missing_clauses.append(name)
                add_finding(
                    sev, "MISSING_CLAUSE", f"必須条項の欠落: {name}",
                    f"文書全体に「{name}」に関する明確な規定が見当たりません。",
                    None, "（該当記載なし）", sug, pen,
                )

        # 2) 片務的・危険な地雷条項の検出
        for _rid, sev, pen, pat, title, sug in RISK_RULES:
            for idx, line in enumerate(lines, start=1):
                if pat.search(line):
                    add_finding(
                        sev, "RISK_CLAUSE", title,
                        f"第{idx}行にリスクの高い表現を検出しました。",
                        idx, line, sug, pen,
                    )

        # 3) 金額・消費税・小計/合計の内部矛盾チェック
        amounts = extract_amounts(lines)
        subtotals: List[Tuple[int, int, str]] = []
        taxes: List[Tuple[int, int, str]] = []
        totals: List[Tuple[int, int, str]] = []
        contract_fees: List[Tuple[int, int, str]] = []

        for ln, lbl, yen in amounts:
            line = lines[ln - 1]
            if "小計" in lbl or "小計" in line:
                subtotals.append((ln, yen, line))
            elif "消費税" in lbl or "税額" in lbl:
                taxes.append((ln, yen, line))
            elif "合計" in lbl or "総額" in lbl:
                totals.append((ln, yen, line))
            if any(k in line for k in ("委託料", "契約金額", "報酬額", "見積金額")):
                if "小計" not in line and "消費税" not in line:
                    contract_fees.append((ln, yen, line))

        # 3-a) 小計 + 消費税 != 合計
        if subtotals and taxes and totals:
            s_ln, s_val, _ = subtotals[0]
            tx_ln, tx_val, _ = taxes[0]
            t_ln, t_val, t_line = totals[0]
            if s_val + tx_val != t_val:
                add_finding(
                    "CRITICAL", "INCONSISTENCY", "合計金額の計算不一致",
                    f"小計({s_val:,}円, L{s_ln}) + 消費税({tx_val:,}円, L{tx_ln}) = {s_val+tx_val:,}円 に対し、合計が {t_val:,}円 (L{t_ln}) になっています（差額 {t_val - (s_val + tx_val):+,}円）。",
                    t_ln, t_line, "小計・消費税・合計の計算根拠を確認し、全箇所の数値を統一してください。", 28,
                )
            # 10%消費税の整合チェック（±2円許容）
            expected_tax = int(round(s_val * 0.10))
            if abs(tx_val - expected_tax) > 2:
                add_finding(
                    "HIGH", "INCONSISTENCY", "消費税額(10%)の計算不一致",
                    f"小計 {s_val:,}円 の10%は {expected_tax:,}円 ですが、記載税額は {tx_val:,}円 (L{tx_ln}) です。",
                    tx_ln, lines[tx_ln - 1], "軽減税率等の対象でない限り、10%税額へ修正または内訳を明記してください。", 15,
                )

        # 3-b) 本文の委託料・契約金額同士の食い違い
        unique_fees = sorted({val for _, val, _ in contract_fees})
        if len(unique_fees) > 1:
            detail_parts = ", ".join(f"{v:,}円(L{ln})" for ln, v, _ in contract_fees)
            add_finding(
                "CRITICAL", "INCONSISTENCY", "文書内の契約金額・委託料が不一致",
                f"複数の異なる金額が記載されています: {detail_parts}",
                contract_fees[-1][0], contract_fees[-1][2],
                "本文と別紙/見積表のどちらが正本かを確定し、税抜・税込表記も含めて統一してください。", 25,
            )

        # 3-c) 税込・税抜の混在チェック
        has_tax_in = bool(re.search(r"税込|消費税を含", text))
        has_tax_ex = bool(re.search(r"税抜|税別|消費税を除", text))
        if has_tax_in and has_tax_ex:
            add_finding(
                "MEDIUM", "INCONSISTENCY", "「税込」と「税抜」の表記混在",
                "同一文書内に税込表現と税抜表現の両方が存在します。",
                None, "税込 / 税抜 が混在", "すべての金額表示を「税抜（別途消費税）」または「税込」に統一してください。", 8,
            )

        # 4) 納期・日付の矛盾チェック
        deadlines = extract_deadlines(lines)
        delivery_dates = [(ln, d, lines[ln - 1]) for ln, d in deadlines if "納期" in lines[ln - 1] or "納入" in lines[ln - 1]]
        unique_delivery = sorted({d for _, d, _ in delivery_dates})
        if len(unique_delivery) > 1:
            info = ", ".join(f"{d}(L{ln})" for ln, d, _ in delivery_dates)
            add_finding(
                "HIGH", "INCONSISTENCY", "納期の記載が複数箇所で不一致",
                f"異なる納期が記載されています: {info}",
                delivery_dates[-1][0], delivery_dates[-1][2],
                "最終合意の納期1つに統一し、マイルストーン日付と混同されないよう明記してください。", 18,
            )

        # 5) 支払サイト過長チェック (60日超)
        for idx, line in enumerate(lines, start=1):
            for m in PAYMENT_DAYS_RE.finditer(line):
                days = int(m.group(1))
                if days > 60:
                    add_finding(
                        "MEDIUM", "RISK_CLAUSE", f"支払サイトが長い（{days}日）",
                        f"第{idx}行の支払条件が {days}日 となっており、資金繰り・下請法観点での確認が必要です。",
                        idx, line, "支払期日を月末締め翌月末（30〜45日程度）または最大60日以内に短縮するよう交渉してください。", 10,
                    )

        # 6) スコア算出 & ランク判定
        raw_score = sum(f.score_penalty for f in findings)
        risk_score = min(100, raw_score)
        if risk_score <= 15:
            rank = "A"
        elif risk_score <= 35:
            rank = "B"
        elif risk_score <= 60:
            rank = "C"
        else:
            rank = "D"

        # 重要度順にソート
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda f: (sev_order.get(f.severity, 9), -f.score_penalty))

        draft = self._build_request_email(source_name, rank, risk_score, findings)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return AuditReport(
            source_name=source_name,
            doc_sha256=doc_hash,
            risk_score=risk_score,
            rank=rank,
            findings=findings,
            extracted_amounts=amounts,
            extracted_deadlines=deadlines,
            missing_clauses=missing_clauses,
            request_email_draft=draft,
            audit_ms=elapsed_ms,
        )

    def compare_revisions(self, old_text: str, new_text: str) -> List[Dict[str, Any]]:
        """旧版と新版を比較し、リスクが増えた変更点を抽出する。"""
        old_rep = self.audit_text(old_text, "old_version")
        new_rep = self.audit_text(new_text, "new_version")

        old_titles = {f.title for f in old_rep.findings}
        changes: List[Dict[str, Any]] = []

        # 新たに出現したリスク・矛盾
        for f in new_rep.findings:
            if f.title not in old_titles:
                changes.append({
                    "type": "NEW_RISK_ADDED",
                    "severity": f.severity,
                    "title": f.title,
                    "detail": f.detail,
                    "excerpt": f.excerpt,
                })

        # 金額の変動
        old_nums = [v for _, _, v in old_rep.extracted_amounts]
        new_nums = [v for _, _, v in new_rep.extracted_amounts]
        if old_nums != new_nums:
            changes.append({
                "type": "AMOUNT_CHANGED",
                "severity": "HIGH",
                "title": "金額項目に変更あり",
                "detail": f"旧版の数値 {old_nums} -> 新版の数値 {new_nums}",
                "excerpt": "",
            })

        # 統一diffのサマリ行
        diff_lines = [
            ln for ln in difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), lineterm="")
            if (ln.startswith("+") or ln.startswith("-")) and not (ln.startswith("+++") or ln.startswith("---"))
        ]
        if diff_lines:
            changes.append({
                "type": "TEXT_DIFF_SUMMARY",
                "severity": "INFO",
                "title": f"テキスト差分 {len(diff_lines)} 行",
                "detail": " / ".join(diff_lines[:6]),
                "excerpt": "",
            })
        return changes

    @staticmethod
    def _build_request_email(source_name: str, rank: str, score: int, findings: List[Finding]) -> str:
        top = [f for f in findings if f.severity in ("CRITICAL", "HIGH")][:6]
        if not top:
            return f"件名: {source_name} の確認結果\n\n重大な不整合・欠落は確認されませんでした。このまま進行可能です。"
        bullets = "\n".join(
            f"{i}. 【{f.title}】"
            + (f"（該当: 第{f.line_no}行）" if f.line_no else "")
            + f"\n   ・状況: {f.detail}\n   ・ご提案: {f.suggestion}"
            for i, f in enumerate(top, start=1)
        )
        return (
            f"件名: {source_name} のご確認・修正のお願い（監査ランク {rank} / リスクスコア {score}）\n\n"
            f"お世話になっております。ご共有いただいた「{source_name}」を確認いたしました。\n"
            f"締結前に以下の重要項目についてすり合わせ・修正をお願いできますでしょうか。\n\n"
            f"{bullets}\n\n"
            f"お手数ですが、ご確認のほどよろしくお願いいたします。"
        )


# =====================================================================
# 5. HTMLレポート出力（依存ゼロ・そのまま共有可能）
# =====================================================================

def render_html_report(report: AuditReport, diff_items: Optional[List[Dict[str, Any]]] = None) -> str:
    color_map = {"CRITICAL": "#b91c1c", "HIGH": "#c2410c", "MEDIUM": "#a16207", "LOW": "#1d4ed8", "INFO": "#334155"}
    rank_color = {"A": "#15803d", "B": "#0369a1", "C": "#b45309", "D": "#b91c1c"}.get(report.rank, "#334155")

    rows = []
    for f in report.findings:
        c = color_map.get(f.severity, "#334155")
        loc = f"L{f.line_no}" if f.line_no else "文書全体"
        rows.append(
            f"<tr>"
            f"<td><span class='badge' style='background:{c}'>{html.escape(f.severity)}</span></td>"
            f"<td>{html.escape(loc)}</td>"
            f"<td><strong>{html.escape(f.title)}</strong><div class='sub'>{html.escape(f.detail)}</div>"
            f"<div class='excerpt'>{html.escape(f.excerpt)}</div></td>"
            f"<td>{html.escape(f.suggestion)}</td>"
            f"</tr>"
        )

    diff_html = ""
    if diff_items:
        drows = "".join(
            f"<li><strong>[{html.escape(d['severity'])}] {html.escape(d['title'])}</strong> — {html.escape(d['detail'])}</li>"
            for d in diff_items
        )
        diff_html = f"<section><h2>旧版 → 新版 差分リスク検出</h2><ul>{drows}</ul></section>"

    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>監査レポート - {html.escape(report.source_name)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:24px; line-height:1.55; }}
  .wrap {{ max-width: 1040px; margin: 0 auto; background:#fff; border:1px solid #e2e8f0; border-radius:12px; padding:28px; box-shadow:0 1px 3px rgba(0,0,0,0.05); }}
  .head {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #e2e8f0; padding-bottom:16px; margin-bottom:20px; }}
  .score {{ text-align:right; }}
  .rank {{ display:inline-block; font-size:28px; font-weight:800; color:#fff; background:{rank_color}; padding:4px 16px; border-radius:8px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:14px; }}
  th, td {{ border-bottom:1px solid #e2e8f0; padding:10px; vertical-align:top; text-align:left; }}
  th {{ background:#f1f5f9; font-weight:600; }}
  .badge {{ color:#fff; font-size:11px; font-weight:700; padding:3px 7px; border-radius:4px; white-space:nowrap; }}
  .sub {{ color:#475569; margin-top:4px; }}
  .excerpt {{ margin-top:4px; font-family:monospace; font-size:12px; background:#f8fafc; padding:4px 6px; border-radius:4px; color:#334155; }}
  pre {{ background:#0f172a; color:#f8fafc; padding:16px; border-radius:8px; overflow:auto; white-space:pre-wrap; font-size:13px; }}
  .meta {{ font-size:12px; color:#64748b; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1 style="margin:0 0 6px 0;font-size:22px;">契約書・見積書 ギャップ監査レポート</h1>
      <div class="meta">対象: {html.escape(report.source_name)} / 処理時間: {report.audit_ms:.3f} ms / SHA-256: {report.doc_sha256[:16]}...</div>
    </div>
    <div class="score">
      <div class="rank">ランク {report.rank}</div>
      <div class="meta" style="margin-top:4px;">リスクスコア: {report.risk_score} / 100（検出 {len(report.findings)} 件）</div>
    </div>
  </div>
  <section>
    <h2>検出された漏れ・矛盾・地雷条項</h2>
    <table>
      <thead><tr><th>重要度</th><th>位置</th><th>指摘内容 / 根拠抜粋</th><th>修正提案</th></tr></thead>
      <tbody>{''.join(rows) if rows else '<tr><td colspan="4">問題は検出されませんでした。</td></tr>'}</tbody>
    </table>
  </section>
  {diff_html}
  <section style="margin-top:24px;">
    <h2>そのまま送れる確認・修正依頼ドラフト</h2>
    <pre>{html.escape(report.request_email_draft)}</pre>
  </section>
</div>
</body>
</html>
"""


# =====================================================================
# 6. CLI / デモ / ベンチマーク
# =====================================================================

SAMPLE_V1 = """業務委託基本契約書（案 v1）
第1条（業務内容）
乙は甲に対し、Webシステム開発業務を提供する。納期は2026年6月30日とする。
第2条（委託料）
本件の委託料は 1,000,000円（税抜）とする。
見積明細：
  小計: 1,000,000円
  消費税: 100,000円
  合計: 1,100,000円（税込）
第3条（支払条件）
支払期日は請求書発行後30日以内とする。
第4条（秘密保持）
甲及び乙は業務上知り得た秘密情報を第三者に漏えいしない。
第5条（準拠法）
本契約は日本法に準拠し、東京地方裁判所を専属的合意管轄とする。
"""

SAMPLE_V2 = """業務委託基本契約書（先方修正版 v2）
第1条（業務内容）
乙は甲に対し、Webシステム開発業務を提供する。納期は2026年5月31日とする。
納入完了日は2026年6月30日を目安とする。
第2条（委託料）
本件の委託料は 1,200,000円（税抜）とする。
見積明細：
  小計: 1,000,000円
  消費税: 80,000円
  合計: 1,150,000円（税込）
第3条（支払条件）
支払期日は請求書発行後90日以内とする。
第4条（損害賠償）
乙が本契約に違反した場合、一切の損害（間接損害を含む）を賠償する責任を負う。
第5条（知的財産権）
本業務で生じたすべての知的財産権は甲に帰属し、著作者人格権を行使しない。
第6条（契約変更・更新）
甲はいつでも本契約の条件を一方的に変更でき、本契約は自動的に更新される。
第7条（秘密保持）
甲及び乙は業務上知り得た秘密情報を第三者に漏えいしない。
第8条（準拠法）
本契約は日本法に準拠し、東京地方裁判所を専属的合意管轄とする。
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="契約書・見積書・仕様書 ギャップ監査AI")
    parser.add_argument("file", nargs="?", help="監査対象テキストファイルパス")
    parser.add_argument("--compare", help="旧版ファイルパス（新版との改悪差分を検出）")
    parser.add_argument("--html", help="HTML監査レポート出力先パス")
    parser.add_argument("--json", action="store_true", help="JSON形式で標準出力")
    parser.add_argument("--demo", action="store_true", help="内蔵サンプルで自己検証デモ")
    parser.add_argument("--bench", action="store_true", help="処理性能ベンチマーク")
    args = parser.parse_args()

    auditor = ContractGapAuditor()

    if args.bench:
        n = 500
        t0 = time.perf_counter()
        for _ in range(n):
            auditor.audit_text(SAMPLE_V2, "bench.txt")
        dt = time.perf_counter() - t0
        print(f"Benchmark: {n} 文書監査 = {dt:.3f}s ({n/dt:,.1f} docs/sec, 平均 {dt/n*1000:.3f} ms/doc)")
        return

    if args.demo or not args.file:
        rep = auditor.audit_text(SAMPLE_V2, "sample_contract_v2.txt")
        diffs = auditor.compare_revisions(SAMPLE_V1, SAMPLE_V2)
        if args.html:
            with open(args.html, "w", encoding="utf-8") as f:
                f.write(render_html_report(rep, diffs))
        if args.json:
            print(json.dumps({"report": rep.to_dict(), "diff": diffs}, ensure_ascii=False, indent=2))
            return
        print(f"=== 監査結果: ランク {rep.rank} / スコア {rep.risk_score}/100 ({rep.audit_ms:.3f} ms) ===")
        for f in rep.findings:
            loc = f"L{f.line_no}" if f.line_no else "全体"
            print(f"  [{f.severity:<8}] ({loc:>4}) {f.title} — {f.detail}")
        print("\n=== 旧版→新版 差分検出 ===")
        for d in diffs:
            print(f"  [{d['severity']:<4}] {d['title']} — {d['detail']}")
        return

    with open(args.file, "r", encoding="utf-8") as f:
        text = f.read()
    rep = auditor.audit_text(text, args.file)
    diffs = None
    if args.compare:
        with open(args.compare, "r", encoding="utf-8") as f:
            old_text = f.read()
        diffs = auditor.compare_revisions(old_text, text)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(render_html_report(rep, diffs))
    if args.json:
        out = rep.to_dict()
        if diffs is not None:
            out["diff"] = diffs
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"=== 監査結果: ランク {rep.rank} / スコア {rep.risk_score}/100 ({rep.audit_ms:.3f} ms) ===")
        for f in rep.findings:
            loc = f"L{f.line_no}" if f.line_no else "全体"
            print(f"  [{f.severity:<8}] ({loc:>4}) {f.title}")
        print("\n" + rep.request_email_draft)


if __name__ == "__main__":
    main()
