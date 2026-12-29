"""Self-contained Arabic HTML report. Works offline and prints well."""

from __future__ import annotations

import re
from datetime import datetime
from html import escape

from .diff import ScanDiff
from .models import SEVERITIES, Finding, ScanResult

SEVERITY_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلومة"}
CONFIDENCE_AR = {"confirmed": "مؤكدة", "potential": "محتملة، بناءً على رقم الإصدار"}

_LATIN_RUN = re.compile(r"\u200e?(?:[A-Za-z0-9$\-/]|\.(?=[a-z]))[\x21-\x7e]*(?: [\x21-\x7e]+)*")


def _mixed(text: str) -> str:
    """Escape Arabic text and isolate the English runs so commands keep their order."""
    parts, last = [], 0
    for match in _LATIN_RUN.finditer(text):
        run = match.group().lstrip("\u200e")
        body = run.rstrip(".,:;")
        parts += [escape(text[last:match.start()]), f'<bdi dir="ltr">{escape(body)}</bdi>', escape(run[len(body):])]
        last = match.end()
    return "".join(parts) + escape(text[last:])


def _ltr(text: object) -> str:
    return f'<bdi dir="ltr">{escape(str(text))}</bdi>'


def _link(url: str) -> str:
    if not url.startswith("https://"):
        return _ltr(url)
    return f'<a href="{escape(url)}" rel="noreferrer">{_ltr(url.removeprefix("https://"))}</a>'


def _local_time(value: str) -> str:
    return _ltr(datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M UTC"))


def _verdict(result: ScanResult) -> str:
    counts = result.counts()
    if not result.hosts:
        return "مفيش أجهزة ردّت. راجع نطاق الفحص أو استخدم ‎--skip-discovery."
    if counts["critical"]:
        return "فيه ثغرات حرجة لازم تتصلّح النهارده."
    if counts["high"]:
        return "فيه ثغرات عالية الخطورة محتاجة إصلاح قريب."
    if counts["medium"] or counts["low"]:
        return "مفيش ثغرات خطيرة ظاهرة، بس فيه تحسينات مطلوبة."
    return "الفحص ملقاش مشاكل من اللي بيغطيها."


def _group(findings: list[Finding]) -> list[list[Finding]]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        groups.setdefault((finding.id, finding.title_ar), []).append(finding)
    return list(groups.values())


def _issue(group: list[Finding]) -> str:
    first = group[0]
    rows = "".join(
        f"<tr><td>{_ltr(f'{f.host}:{f.port}/{f.transport}')}</td><td>{_ltr(f.evidence)}</td></tr>" for f in group
    )
    refs = "".join(f"<li>{_link(u)}</li>" for u in first.refs)
    score = f" <span>CVSS {first.cvss}</span>" if first.cvss is not None else ""
    return f"""
<details class="issue {first.severity}" data-severity="{first.severity}"{" open" if first.severity in ("critical", "high") else ""}>
<summary><span class="tag">{SEVERITY_AR[first.severity]}</span><strong>{_mixed(first.title_ar)}</strong></summary>
<div class="body">
<p class="meta">{_ltr(first.id)} <span>{CONFIDENCE_AR[first.confidence]}</span>{score}</p>
<h4>ليه ده خطر</h4><p>{_mixed(first.why_ar)}</p>
<h4>الإصلاح</h4><p>{_mixed(first.fix_ar)}</p>
<h4>الدليل</h4><div class="scroll"><table><thead><tr><th>المكان</th><th>اللي ظهر في الفحص</th></tr></thead><tbody>{rows}</tbody></table></div>
{f"<h4>مراجع</h4><ul>{refs}</ul>" if refs else ""}
</div></details>"""


def _priorities(groups: list[list[Finding]]) -> str:
    urgent = [g for g in groups if g[0].severity in ("critical", "high")][:5]
    if not urgent:
        return ""
    items = "".join(
        f"<li><strong>{_mixed(g[0].title_ar)}</strong><br>{'، '.join(dict.fromkeys(_ltr(f'{f.host}:{f.port}') for f in g))}</li>"
        for g in urgent
    )
    return f"<section><h2>ابدأ بدول</h2><ol class='first'>{items}</ol></section>"


def _changes(diff: ScanDiff | None) -> str:
    if diff is None:
        return ""
    blocks = "".join(
        f"<h3>{label} ({len(items)})</h3><ul>"
        + "".join(f"<li>{_mixed(f.title_ar)}: {_ltr(f'{f.host}:{f.port}')}</li>" for f in items) + "</ul>"
        for label, items in (
            ("جديدة", diff.new), ("اتصلّحت", diff.fixed), ("لسه موجودة", diff.remaining),
            ("مش مؤكد إنها اتصلّحت، لأن الفحص الجديد ماوصلش للجهاز أو المنفذ", diff.unverified),
        ) if items
    )
    return f"<section><h2>التغيير عن الفحص السابق</h2>{blocks or '<p>مفيش تغيير.</p>'}</section>"


def _inventory(result: ScanResult) -> str:
    rows = "".join(
        f"<tr><td>{_ltr(h.ip)}{f'<br>{_ltr(h.name)}' if h.name else ''}</td><td>{_ltr(f'{s.port}/{s.transport}')}</td>"
        f"<td>{_ltr(s.name)}</td><td>{_ltr(' '.join(filter(None, (s.product, s.version))) or '-')}</td></tr>"
        for h in result.hosts for s in h.services
    )
    if not rows:
        return "<p>مفيش خدمات مفتوحة ظهرت على المنافذ اللي اتفحصت.</p>"
    return f'<div class="scroll"><table><thead><tr><th>الجهاز</th><th>المنفذ</th><th>الخدمة</th><th>البرنامج</th></tr></thead><tbody>{rows}</tbody></table></div>'


_CSS = """
:root{--bg:#f4f6f5;--card:#fff;--ink:#17211e;--soft:#53625d;--line:#d5dcd9;--accent:#0b6b57;
--critical:#a3123a;--high:#b8480b;--medium:#8a6400;--low:#2a6496;--info:#5b6663}
@media(prefers-color-scheme:dark){:root{--bg:#111816;--card:#1a2320;--ink:#e6edea;--soft:#a3b1ac;--line:#33403b;--accent:#5cc7ab;
--critical:#ff7d9c;--high:#ff9d63;--medium:#e3bb4d;--low:#7db8ea;--info:#a9b5b1}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.8 "Segoe UI","Noto Sans Arabic","Geeza Pro",Tahoma,sans-serif}
main{max-width:900px;margin:auto;padding:40px 20px 80px}h1{font-size:2rem;margin:0;line-height:1.4}h2{margin:44px 0 12px;font-size:1.4rem}
h3{margin:20px 0 4px;font-size:1.05rem}h4{margin:16px 0 2px;font-size:.95rem;color:var(--accent)}p{margin:4px 0}a{color:var(--accent)}
.lead{font-size:1.2rem;margin-top:8px}.muted,.meta{color:var(--soft);font-size:.92rem}.meta span{margin-inline-start:14px}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}.counts button{flex:1 1 110px;font:inherit;color:inherit;text-align:start;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;cursor:pointer}
.counts b{display:block;font-size:1.8rem;line-height:1.3;color:var(--c)}.counts button[aria-pressed=false]{opacity:.45}
.critical{--c:var(--critical)}.high{--c:var(--high)}.medium{--c:var(--medium)}.low{--c:var(--low)}.info{--c:var(--info)}
.issue{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:10px 0}.issue[hidden]{display:none}
summary{cursor:pointer;padding:12px 16px}summary:focus-visible,button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.tag{display:inline-block;min-width:74px;margin-inline-end:12px;color:var(--c);font-weight:700}.body{padding:0 16px 16px}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.92rem}th,td{text-align:start;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
td bdi,li bdi{overflow-wrap:anywhere}section>.scroll{background:var(--card);border:1px solid var(--line);border-radius:8px}.first li{margin-bottom:10px}
@media print{body{background:#fff;font-size:12pt}.issue{break-inside:avoid}main{padding:0;max-width:none}}
"""

_JS = """
document.querySelectorAll('.counts button').forEach(function(b){b.addEventListener('click',function(){
var on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',on);
document.querySelectorAll('.issue[data-severity="'+b.dataset.severity+'"]').forEach(function(i){i.hidden=!on})})});
addEventListener('beforeprint',function(){document.querySelectorAll('.issue').forEach(function(i){i.open=true})});
"""


def render_html(result: ScanResult, diff: ScanDiff | None = None) -> str:
    counts, groups = result.counts(), _group(result.findings)
    buttons = "".join(
        f'<button class="{s}" data-severity="{s}" aria-pressed="true"><b>{counts[s]}</b>{SEVERITY_AR[s]}</button>' for s in SEVERITIES
    )
    notes = "".join(f"<li>{_ltr(n)}</li>" for n in result.notes)
    udp = "، و SNMP على UDP 161" if result.udp else ""
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير فحص الشبكة</title><style>{_CSS}</style></head><body><main>
<h1>تقرير فحص الشبكة</h1>
<p class="lead">{_verdict(result)}</p>
<p class="muted">النطاق: {_ltr(", ".join(result.targets))}<br>بدأ {_local_time(result.started)} وخلص {_local_time(result.finished)}<br>
{result.addresses_scanned} عنوان اتفحص، و{len(result.hosts)} جهاز ردّ، و{len(result.ports)} منفذ TCP لكل جهاز{udp}.</p>
<div class="counts" aria-label="اضغط لإخفاء أو إظهار درجة الخطورة">{buttons}</div>
{_priorities(groups)}
{_changes(diff)}
<section><h2>كل النتائج</h2>{"".join(map(_issue, groups)) or "<p>مفيش نتائج.</p>"}</section>
<section><h2>الأجهزة والخدمات</h2>{_inventory(result)}</section>
<section><h2>حدود الفحص</h2><ul>
<li>الأداة بتكشف مشاكل محددة ومش بديل عن اختبار اختراق كامل. عدم ظهور ثغرة مش معناه إنها مش موجودة.</li>
<li>النتائج «المحتملة» مبنية على رقم الإصدار بس. اتأكد منها على الجهاز نفسه قبل ما تبلّغ عنها.</li>
<li>الأداة مش بتخمّن كلمات سر ومش بتستغل الثغرات.</li>
<li>التقرير ده فيه معلومات حساسة عن الشبكة، فابعته لصاحبها بس.</li>{notes}</ul></section>
<p class="muted">Haris {escape(result.tool_version)}</p>
</main><script>{_JS}</script></body></html>
"""
