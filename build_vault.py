#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 rounds.json 渲染成「密码加密」的单文件 index.html。

- 内容（文字 + 图表）整体用 AES-256-GCM 加密，密钥由密码经 PBKDF2-SHA256 派生。
- 仓库里只有密文，没有明文 HTML、也没有明文 PNG。
- 浏览器首次输入密码后，把派生密钥存 localStorage；之后每次自动刷新都免密直接解密。
- 页面本身每 60 分钟自动重新加载。

用法：
  python3 build_vault.py                 # 使用默认密码
  python3 build_vault.py "新密码"          # 换密码
"""
import base64, glob, io, json, os, sys, datetime, shutil, re
from html import escape as html_escape
from hashlib import pbkdf2_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

ROOT = os.path.dirname(os.path.abspath(__file__))
CHARTS = "/home/user/Doubao/chats/38458604022537986/K线图_双形态雷达"
ARCHIVE_DIR = os.path.join(ROOT, "archive")
REPO = "StudentOfKraft/echo"          # 公开仓库（历史快照链接用）
MAX_ARCHIVE = 20                      # 快照只保留最新 20 个；旧快照可在 Git 历史中找回
DEFAULT_PW = "Radar@2026"
ITER = 250000
SALT = bytes.fromhex("9f1c3a72d84be6055137af92c0de48b1")   # 固定盐（不随轮次变化，保证旧密钥仍可用）
IV = os.urandom(12)                                        # 每版随机 IV

CSS = """
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--tx:#e8ecf3;--dim:#9aa4b5;--up:#d94b4b;--dn:#28a07a;--s:#7aa2f7;--a:#e0af68;--b:#9ece6a;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);font-family:"Noto Serif CJK SC","Songti SC",Georgia,serif;line-height:1.65}
.wrap{max-width:1180px;margin:0 auto;padding:34px 20px 72px}
h1{font-size:26px;margin:0 0 6px;letter-spacing:.5px}
.sub{color:var(--dim);font-size:14px;margin-bottom:22px}
.bar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
.chip{background:#12161c;border:1px solid var(--line);border-radius:999px;padding:6px 14px;font-size:13px;color:var(--dim)}
.chip b{color:var(--tx);font-weight:600}
.live{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:#12161c;border:1px solid var(--line);border-left:3px solid #9ece6a;border-radius:8px;padding:9px 14px;margin-bottom:24px;font-size:13px;color:var(--dim)}
.dot{width:8px;height:8px;border-radius:50%;background:#9ece6a;box-shadow:0 0 0 3px rgba(158,206,106,.15)}
.live b{color:var(--tx)}
.verdict{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--s);border-radius:10px;padding:16px 20px;margin-bottom:26px;font-size:15px;white-space:pre-wrap}
h2{font-size:19px;margin:34px 0 4px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.tag{font-size:12px;padding:3px 9px;border-radius:5px;font-weight:600;letter-spacing:.5px}
.tag.s{background:rgba(122,162,247,.15);color:var(--s);border:1px solid rgba(122,162,247,.4)}
.tag.a{background:rgba(224,175,104,.15);color:var(--a);border:1px solid rgba(224,175,104,.4)}
.tag.b{background:rgba(158,206,106,.15);color:var(--b);border:1px solid rgba(158,206,106,.4)}
.meta{color:var(--dim);font-size:13.5px;margin:0 0 14px}
.head{color:var(--tx);font-size:14.5px;margin:4px 0 6px;line-height:1.65}
.head b{color:var(--tx);font-weight:600}
.reson{color:var(--dim);font-size:13.5px;margin:0 0 8px;line-height:1.65}
.reson b{color:var(--tx);font-weight:600}
figure{margin:0 0 10px}
img{width:100%;max-width:100%;height:auto;display:block;border:1px solid var(--line);border-radius:10px;background:#fff}
figcaption{color:var(--dim);font-size:13px;margin:8px 0 18px;padding-left:2px}
.chartgrid{display:flex;flex-direction:column;gap:12px;margin:12px 0 24px}
.chartgrid figure{margin:0;background:#12161c;border:1px solid var(--line);border-radius:12px;padding:8px}
.chartgrid figcaption{margin:8px 4px 2px}
.tcards{display:flex;flex-direction:column;gap:18px;margin:14px 0 28px}
.tcard{min-width:0;background:#12161c;border:1px solid var(--line);border-left:4px solid var(--line);border-radius:14px;padding:14px}
.tcard.os{border-left-color:#bb9af7}
.tcard.ob{border-left-color:#f7768e}
.tc-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.tc-title{margin:0;font-size:18px;line-height:1.35;color:var(--tx)}
.tc-title small{display:block;font-size:12.5px;color:var(--dim);font-weight:400;margin-top:2px}
.tc-badge{flex:0 0 auto;border-radius:999px;padding:6px 11px;font-size:12.5px;font-weight:700;border:1px solid var(--line);background:#171a21;color:var(--dim)}
.tc-badge.no{color:#ffd0d6;background:rgba(247,118,142,.12);border-color:rgba(247,118,142,.42)}
.tc-badge.watch{color:#f3d9a4;background:rgba(224,175,104,.12);border-color:rgba(224,175,104,.42)}
.tc-badge.ok{color:#c9f2d8;background:rgba(158,206,106,.12);border-color:rgba(158,206,106,.42)}
.tc-metrics{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 10px}
.mchip{border:1px solid var(--line);background:#0f1218;border-radius:8px;padding:5px 8px;font-size:12.5px;color:#c8d0de;line-height:1.35}
.mchip b{color:var(--tx)}
.tc-facts{display:grid;grid-template-columns:minmax(0,1fr);gap:8px;margin:10px 0}
.fact{min-width:0;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.07);border-radius:9px;padding:9px 10px;font-size:14px;line-height:1.62;color:#c8d0de;overflow-wrap:anywhere}
.fact b{display:block;color:var(--dim);font-size:12px;font-weight:700;margin-bottom:2px}
.fact.warn{border-color:rgba(224,175,104,.28);background:rgba(224,175,104,.07)}
.fact.risk{border-color:rgba(247,118,142,.25);background:rgba(247,118,142,.07)}
.evalbox{border-radius:10px;padding:11px 12px;margin:10px 0 8px;font-size:14px;line-height:1.65;border:1px solid var(--line);background:var(--card);color:var(--tx)}
.evalbox b{display:block;font-size:12.5px;margin-bottom:3px;color:var(--dim)}
.evalbox.no{border-color:rgba(247,118,142,.42);background:rgba(247,118,142,.10)}
.evalbox.watch{border-color:rgba(224,175,104,.42);background:rgba(224,175,104,.10)}
.evalbox.ok{border-color:rgba(158,206,106,.42);background:rgba(158,206,106,.10)}
.scoreline{color:var(--dim);font-size:12.5px;line-height:1.55;margin:0 0 12px}
details.more{border-top:1px solid var(--line);margin:8px 0 4px}
details.more>summary{cursor:pointer;min-height:42px;display:flex;align-items:center;color:var(--dim);font-size:13px;font-weight:700;list-style:none}
details.more>summary::-webkit-details-marker{display:none}
details.more>summary::after{content:"展开";margin-left:auto;color:#9bbbf4;font-weight:600}
details.more[open]>summary::after{content:"收起"}
.hitgroups{display:flex;flex-direction:column;gap:18px;margin:12px 0 26px}
.hitgroup{min-width:0}
.hitgroup>h3{font-size:17px;margin:16px 0 8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.hitgroup.os>h3{color:#d7c7ff}
.hitgroup.ob>h3{color:#ffc2cb}
.hitcount{font-size:12px;color:var(--dim);font-weight:500}
details.hcard{min-width:0;background:#12161c;border:1px solid var(--line);border-left:4px solid var(--line);border-radius:13px;margin:9px 0;padding:0 12px}
details.hcard.os{border-left-color:#bb9af7}
details.hcard.ob{border-left-color:#f7768e}
details.hcard>summary{list-style:none;cursor:pointer;min-height:44px;padding:11px 0;display:flex;flex-direction:column;gap:7px}
details.hcard>summary::-webkit-details-marker{display:none}
.hit-top{display:flex;align-items:flex-start;justify-content:space-between;gap:9px;flex-wrap:wrap}
.hit-title{font-size:16px;font-weight:700;line-height:1.35;color:var(--tx)}
.hit-title small{display:block;font-size:11.5px;color:var(--dim);font-weight:500;margin-top:2px}
.hit-chev{flex:0 0 auto;border:1px solid var(--line);border-radius:999px;padding:4px 9px;font-size:12px;color:#9bbbf4;background:rgba(155,187,244,.08)}
.hit-rows{display:flex;flex-wrap:wrap;gap:6px}
.hit-row{border:1px solid var(--line);background:#0f1218;border-radius:8px;padding:5px 8px;font-size:12.5px;line-height:1.35;color:#c8d0de}
.hit-row b{color:var(--tx)}
.hit-oneline{font-size:13px;line-height:1.55;color:#b8c1d1;overflow-wrap:anywhere}
.hit-decision{border-radius:9px;padding:8px 10px;font-size:13.5px;line-height:1.55;border:1px solid var(--line);background:var(--card);color:var(--tx)}
.hit-decision.no{border-color:rgba(247,118,142,.38);background:rgba(247,118,142,.09)}
.hit-decision.watch{border-color:rgba(224,175,104,.38);background:rgba(224,175,104,.09)}
.hit-decision.ok{border-color:rgba(158,206,106,.38);background:rgba(158,206,106,.09)}
.hit-detail{border-top:1px solid var(--line);padding:10px 0 12px;display:flex;flex-direction:column;gap:8px}
.hit-detail .fact{font-size:13.5px}
.hit-chartlink{display:inline-flex;align-items:center;min-height:42px;padding:8px 12px;border-radius:10px;border:1px solid rgba(125,207,255,.35);background:rgba(125,207,255,.09);color:#a9dcff;font-size:13.5px;font-weight:700;text-decoration:none;margin-top:2px}
.chart-idline{margin:0 0 10px;padding:9px 11px;border-left:3px solid rgba(125,207,255,.55);background:rgba(125,207,255,.07);border-radius:0 9px 9px 0;color:#d7e6f5;font-size:13.5px;line-height:1.5}
.filteredbox{margin:12px 0 18px;border:1px dashed rgba(160,170,190,.35);background:rgba(255,255,255,.025);border-radius:13px;padding:0 12px}
.filteredbox>summary{cursor:pointer;list-style:none;min-height:48px;display:flex;align-items:center;justify-content:space-between;gap:10px;color:#c6cedb;font-weight:750;font-size:14px}
.filteredbox>summary::-webkit-details-marker{display:none}
.filteredbox[open]>summary{border-bottom:1px solid var(--line);margin-bottom:10px}
.filtered-group{margin:8px 0 12px}
.filtered-group h4{margin:8px 0 6px;font-size:13.5px;color:var(--dim)}
.filtered-line{padding:7px 0;border-bottom:1px solid rgba(255,255,255,.055);font-size:13px;line-height:1.5;color:#b9c2d0}
.filtered-line:last-child{border-bottom:0}
.filtered-line b{color:var(--tx)}
.filtered-reason{color:#9faabb}
.rawtext{margin:10px 0 24px}
.rawtext>summary{cursor:pointer;color:var(--dim);font-size:13px;min-height:40px}
.tcard .chartgrid{margin:10px 0 0}
.tcard .chartgrid figcaption{font-size:12.5px}
.kv{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;font-size:14px;margin:10px 0 26px}
.kv div{margin:5px 0}
.kv b{color:var(--tx)}
.hist{color:var(--dim);font-size:13.5px;margin:8px 0 26px}
.hist span{display:block;margin:3px 0}
.panels{display:grid;grid-template-columns:minmax(0,1fr);gap:10px;margin:12px 0 24px}
.sigpanel{min-width:0;background:var(--card);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:12px 15px}
.sigpanel h3{margin:0 0 7px;font-size:15px;line-height:1.35;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sigpanel .pb{color:#c8d0de;font-size:13.5px;line-height:1.68;white-space:pre-wrap;overflow-wrap:anywhere}
.sigpanel .pb p{margin:6px 0}
.sigpanel.overview{border-left-color:#9ece6a}
.sigpanel.s{border-left-color:var(--s)}
.sigpanel.a{border-left-color:var(--a)}
.sigpanel.b{border-left-color:var(--b)}
.sigpanel.d{border-left-color:#7dcfff}
.sigpanel.v{border-left-color:#9ece6a}
.sigpanel.os{border-left-color:#bb9af7}
.sigpanel.ob{border-left-color:#f7768e}
.sigpanel.near{border-left-color:#7dcfff}
.sigpanel.other{border-left-color:#6b7280}
.roundwall{display:flex;flex-wrap:wrap;gap:7px;margin:10px 0 10px}
.rpill{display:inline-flex;align-items:center;gap:6px;min-height:34px;padding:5px 10px;border:1px solid var(--line);border-radius:999px;background:#12161c;color:var(--dim);font-size:12px;line-height:1.25;text-decoration:none;white-space:nowrap;max-width:100%}
a.rpill:hover{border-color:#3d5a99;background:#1a2336;color:#cfe0ff}
.rpill .rt{color:var(--tx);font-weight:600}
.rpill .rs{color:var(--dim)}
.rpill.has{border-color:rgba(224,175,104,.42);background:rgba(224,175,104,.08)}
.rpill.has .rs{color:#e8d3a8}
.rpill.signal{border-color:rgba(122,162,247,.42);background:rgba(122,162,247,.08)}
.rpill.signal .rs{color:#cfe0ff}
.rlist{display:flex;flex-direction:column;gap:7px;margin:10px 0 12px}
.rrow{display:flex;gap:10px;align-items:flex-start;padding:9px 11px;border:1px solid var(--line);border-radius:10px;background:#12161c;color:var(--dim);text-decoration:none}
a.rrow:hover{border-color:#3d5a99;background:#172033}
.rrow.has{border-color:rgba(224,175,104,.32);background:rgba(224,175,104,.05)}
.rrow.weak{border-color:rgba(224,175,104,.16)}
.rrow.watch{border-color:rgba(187,154,247,.18)}
.rrow.legacy{border-color:rgba(107,114,128,.16);background:#11141a}
.rulebadge{flex:0 0 auto;font-size:10.5px;line-height:1;padding:3px 6px;border-radius:5px;border:1px solid var(--line);color:var(--dim);background:#12161c;font-weight:700}
.rulebadge.old{color:#8b95a7}
.candtitle.weak{color:#b99a68}
.rtime{flex:0 0 58px;color:var(--tx);font-weight:600;font-size:12.5px;line-height:1.45}
.rtime .rd{display:block;color:#6b7280;font-size:10.5px;font-weight:400}
.rbody{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:4px}
.rgroup{display:flex;gap:6px;align-items:baseline;flex-wrap:wrap;font-size:12.5px;line-height:1.55}
.rlab{flex:0 0 auto;font-weight:700;letter-spacing:.3px}
.rlab.s{color:var(--s)}.rlab.a{color:var(--a)}.rlab.b{color:var(--b)}
.rlab.d{color:#7dcfff}.rlab.v{color:#9ece6a}.rlab.os{color:#bb9af7}.rlab.ob{color:#f7768e}
.rnames{color:#c8d0de;overflow-wrap:anywhere}
.rempty{color:#8b95a7;font-size:12.5px;font-weight:600}
.rstatus{display:inline-flex;align-items:center;color:#aab3c2;font-size:12.5px;font-weight:700}
.rstatus.hit{color:#e8d3a8}
.candline{padding-top:1px;border-top:1px dashed rgba(255,255,255,.07)}
.candtitle{flex:0 0 auto;color:#7c8798;font-size:11.5px;font-weight:700}
.oldnote{background:rgba(224,175,104,.08);border:1px solid rgba(224,175,104,.22);border-radius:9px;padding:9px 12px;color:#d8c79f;font-size:13px;line-height:1.6;margin:6px 0 14px}
.histlink{display:inline-block;margin:2px 0 8px;color:#9db8f5;font-size:13px;text-decoration:none;border-bottom:1px solid rgba(157,184,245,.35)}
.histnote{color:#5f6878;font-size:12.5px;margin:0 0 24px}
.archwall{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 26px}
.archwall .aw-intro{flex:0 0 100%;color:var(--dim);font-size:13.5px;line-height:1.6;margin-bottom:2px}
.archwall a.aw-link{display:inline-block;padding:4px 11px;border:1px solid var(--line);border-radius:999px;background:var(--card);color:#9db8f5;font-size:12.5px;line-height:1.6;white-space:nowrap;text-decoration:none}
.archwall a.aw-link:hover{border-color:#3d5a99;background:#1a2336;color:#cfe0ff}
footer{color:#5f6878;font-size:12.5px;border-top:1px solid var(--line);padding-top:16px;margin-top:44px}
#lock{max-width:520px;margin:14vh auto;padding:34px 28px;background:#171a21;border:1px solid #262b36;border-radius:14px;text-align:center}
#lock h2{justify-content:center;font-size:21px;margin:0 0 8px}
#lock p{color:#9aa4b5;font-size:13.5px;margin:0 0 20px}
#pw{width:100%;padding:13px 14px;font-size:15px;border-radius:9px;border:1px solid #2d3442;background:#0f1218;color:#e8ecf3;outline:none}
#pw:focus{border-color:#7aa2f7}
#go{margin-top:14px;width:100%;padding:12px;font-size:15px;border-radius:9px;border:1px solid rgba(122,162,247,.5);background:rgba(122,162,247,.16);color:#cfe0ff;cursor:pointer;font-family:inherit}
#go:hover{background:rgba(122,162,247,.26)}
#msg{color:#e0af68;font-size:13px;margin-top:12px;min-height:18px}
#app{display:none}
#lockrow{display:none;color:#5f6878;font-size:12.5px;margin-top:26px}
"""

INNER_HEAD = """<div class="wrap">"""


def b64img(path, width=1400, quality=82):
    im = Image.open(path).convert("RGB")
    ratio = width / im.width
    im = im.resize((width, int(im.height * ratio)), Image.LANCZOS)
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=quality, optimize=True, progressive=True)
    return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()


def _fmt_g(v):
    try:
        return f"{float(v):.6g}"
    except (TypeError, ValueError):
        return "—"


def _fmt_f(v, nd=1):
    try:
        return f"{float(v):.{nd}f}"
    except (TypeError, ValueError):
        return "—"


def _chart_map(prefix):
    out = {}
    for path in glob.glob(os.path.join(CHARTS, f"{prefix}_*_*_strict.png")):
        parts = os.path.basename(path)[:-4].split("_")
        if len(parts) >= 5:
            sym, interval = parts[2], parts[3]
            out[(sym, interval)] = path
    return out


def _chart_figure(prefix, sym, interval, path, primary_interval=None):
    uri = b64img(path, width=1000, quality=70)
    caption = f"{sym} · {interval} · {prefix[9:11]}:{prefix[11:13]} 已收盘口径"
    if primary_interval and interval == primary_interval:
        caption += " · 本轮主触发周期"
    elif primary_interval == "4h" or (primary_interval == "1h" and interval == "15m"):
        caption += " · 低周期对照（未严格达标也保留）"
    else:
        caption += " · 高周期对照（未严格达标也保留）"
    return (
        '<figure><img loading="lazy" src="%s" alt="%s %s 严格趋势图">'
        '<figcaption>%s</figcaption></figure>'
        % (uri, html_escape(sym), html_escape(interval), html_escape(caption))
    )


def _fact(label, value, cls=""):
    return '<div class="fact %s"><b>%s</b>%s</div>' % (
        html_escape(cls), html_escape(label), html_escape(str(value))
    )


def _metric(label, value):
    return '<span class="mchip">%s <b>%s</b></span>' % (
        html_escape(label), html_escape(str(value))
    )


def _tone_badge(tone):
    if tone == "ok":
        return "ok", "可列观察候选"
    if tone == "no":
        return "no", "只观察/不追"
    return "watch", "谨慎观察"


def _signal_card(prefix, card, files):
    sym = card.get("sym", "?")
    side = card.get("side", "")
    tone, badge = _tone_badge(card.get("tone"))
    metrics = "".join([
        _metric("收盘", _fmt_g(card.get("close"))),
        _metric("HA", f"{card.get('ha_dir', '')}{card.get('ha_run', '?')}根"),
        _metric("RSI14", _fmt_f(card.get("rsi"), 1)),
        _metric("距EMA10", f"{_fmt_f(card.get('dist_ema10_pct'), 2)}%"),
        _metric("24h额", f"{_fmt_f(card.get('qvM'), 1)}M"),
        _metric("收盘K", card.get("close_time", "")[-5:] if card.get("close_time") else "—"),
    ])

    br = card.get("breadth") or {}
    rs = card.get("resonance") or {}
    br_cls = "risk" if br.get("tone") == "veto" else ("warn" if br.get("tone") == "watch" else "")
    rs_cls = "risk" if rs.get("tone") == "risk" else ""
    axis_name = rs.get("axis") or "BTC"
    res_label = rs.get("label", "—")
    facts = "".join([
        _fact("标的性质", card.get("nature", "—")),
        _fact("市值与资产档", card.get("cap", "—")),
        _fact("挂牌 / 可吃性", f"{card.get('listing', '—')}；规则档：{card.get('eat', '—')}"),
        _fact(f"盘口广度：{br.get('label', '—')}", br.get("detail", "—"), br_cls),
        _fact(f"{axis_name}共振", f"{res_label}；{rs.get('detail', '—')}", rs_cls),
        _fact("周期确认", card.get("higher", "—")),
    ])

    score_line = ""
    if card.get("score") is not None:
        reasons = "、".join(card.get("score_reasons") or [])
        score_line = (
            '<p class="scoreline">历史参与健康度：<b>%s/10 · %s</b>%s。'
            "该分数只汇总市值、广度、共振与挂牌结构，不构成下单建议。</p>"
            % (
                html_escape(_fmt_f(card.get("score"), 1)),
                html_escape(str(card.get("score_verdict") or "")),
                html_escape(("（" + reasons + "）") if reasons else ""),
            )
        )

    detail_html = f'<div class="tc-facts">{facts}</div>{score_line}'

    figures = []
    for interval in ("1h", "15m", "4h"):
        path = files.get((sym, interval))
        if path:
            figures.append(_chart_figure(
                prefix, sym, interval, path, card.get("interval")
            ))
    if not figures:
        return ""

    return f"""
<section class="tcard {html_escape(side.lower())}" id="chart-{html_escape(sym)}">
  <div class="tc-head">
    <h3 class="tc-title">{html_escape(sym)} · {html_escape(card.get("interval", ""))} {html_escape(side)} 信号与多周期对照
      <small>{prefix[0:4]}-{prefix[4:6]}-{prefix[6:8]} {prefix[9:11]}:{prefix[11:13]} 已收盘口径</small>
    </h3>
    <span class="tc-badge {tone}">{html_escape(badge)}</span>
  </div>
  <div class="tc-metrics">{metrics}</div>
  <div class="chart-idline">{html_escape(card.get("identity") or card.get("short_nature") or "资产属性待核")}</div>
  <div class="evalbox {tone}">
    <b>参与评估 / 能不能吃这段肉</b>
    {html_escape(card.get("decision", "谨慎观察"))}
  </div>
  <details class="more">
    <summary>展开性质、盘口、共振与健康分</summary>
    {detail_html}
  </details>
  <div class="chartgrid">{''.join(figures)}</div>
</section>
"""


def _flat_chart_html(prefix, files):
    interval_order = {"15m": 0, "1h": 1, "4h": 2}
    paths = sorted(files.values(), key=lambda p: (
        interval_order.get(os.path.basename(p).split("_")[3], 9), os.path.basename(p)
    ))
    figures = []
    for path in paths:
        parts = os.path.basename(path)[:-4].split("_")
        sym = parts[2] if len(parts) >= 5 else "CHART"
        interval = parts[3] if len(parts) >= 5 else ""
        figures.append(_chart_figure(prefix, sym, interval, path))
    if not figures:
        return ""
    return '<div class="chartgrid">%s</div>' % "".join(figures)


def _hit_row_html(row):
    iv = html_escape(str(row.get("interval", "")))
    ha = f"{html_escape(str(row.get('ha_dir', '')))}{html_escape(str(row.get('ha_run', '?')))}"
    return (
        f'<span class="hit-row"><b>{iv}</b> HA{ha} '
        f'RSI{_fmt_f(row.get("rsi"), 1)} '
        f'距EMA10 {_fmt_f(row.get("dist_ema10_pct"), 2)}% '
        f'额{_fmt_f(row.get("qvM"), 0)}M</span>'
    )


def _hit_card_html(card, has_chart=False):
    sym = card.get("sym", "?")
    side = card.get("side", "")
    tone, badge = _tone_badge(card.get("tone"))
    rows = "".join(_hit_row_html(r) for r in card.get("rows") or [])
    br = card.get("breadth") or {}
    rs = card.get("resonance") or {}
    axis_name = rs.get("axis") or ("对应市场" if card.get("listing") == "TradFi" else "BTC")
    res_label = rs.get("label", "—")
    res_oneline = res_label
    if any(word in str(res_label) for word in ("未测", "待接入", "不足")):
        res_oneline = f"{axis_name}{res_label}"
    oneline = (
        f"{card.get('short_nature', '—')}；"
        f"广度{br.get('label', '—')}；"
        f"{res_oneline}"
    )
    if card.get("session"):
        oneline += f"；{card['session']}"

    period_text = "；".join(
        f"{r.get('interval', '')}：{r.get('higher', '—')}"
        for r in card.get("rows") or []
    )
    evidence = "；".join(card.get("evidence") or [])
    score_line = ""
    if card.get("score") is not None:
        reasons = "、".join(card.get("score_reasons") or [])
        score_line = _fact(
            "历史参与健康度",
            f"{_fmt_f(card.get('score'), 1)}/10 · {card.get('score_verdict', '')}"
            + (f"（{reasons}）" if reasons else ""),
        )

    detail = "".join([
        _fact("标的性质", card.get("nature", "—")),
        _fact("市值与资产档", card.get("cap", "—")),
        _fact("挂牌 / 可吃性", f"{card.get('listing', '—')}；规则档：{card.get('eat', '—')}"),
        _fact(f"盘口广度：{br.get('label', '—')}", br.get("detail", "—"),
              "risk" if br.get("tone") == "veto" else ("warn" if br.get("tone") == "watch" else "")),
        _fact(f"{axis_name}共振", f"{res_label}；{rs.get('detail', '—')}",
              "risk" if rs.get("tone") == "risk" else ""),
        _fact("周期确认", period_text or "—"),
        score_line,
        _fact("完整计算依据", evidence or "—"),
    ])
    chart_link = (
        f'<a class="hit-chartlink" href="#chart-{html_escape(sym)}">↓ 跳到 {html_escape(sym)} 三周期图</a>'
        if has_chart else ""
    )
    close_time = ""
    if card.get("rows"):
        close_time = str(card["rows"][0].get("close_time", ""))[-5:]

    return f"""
<details class="hcard {html_escape(side.lower())}">
  <summary>
    <span class="hit-top">
      <span class="hit-title">{html_escape(sym)} · {html_escape(card.get('intervals', ''))} {html_escape(side)}
        <small>收盘K {html_escape(close_time or '—')} · 点开看完整评估</small>
      </span>
      <span class="tc-badge {tone}">{html_escape(badge)}</span>
    </span>
    <span class="hit-rows">{rows}</span>
    <span class="hit-oneline">{html_escape(oneline)}</span>
    <span class="hit-decision {tone}">{html_escape(card.get("decision", "谨慎观察"))}</span>
  </summary>
  <div class="hit-detail">{detail}{chart_link}</div>
</details>
"""


def filtered_hits_html(newest):
    items = ((newest or {}).get("filtered_hits") or []) if isinstance(newest, dict) else []
    if not items:
        return ""
    groups = {"OS": [], "OB": []}
    for card in items:
        groups.setdefault(card.get("side", "OS"), []).append(card)

    parts = [
        '<details class="filteredbox"><summary>'
        f'<span>出局名单：仍符合严格OS/OB，但暂不详细聊/不出图（{len(items)}个）</span>'
        '<span>展开</span></summary>'
    ]
    for side, title in (("OS", "OS"), ("OB", "OB")):
        side_items = groups.get(side) or []
        if not side_items:
            continue
        parts.append(f'<div class="filtered-group"><h4>{title} · {len(side_items)}个</h4>')
        for card in side_items:
            rows = "".join(_hit_row_html(r) for r in card.get("rows") or [])
            parts.append(
                '<div class="filtered-line">'
                f'<b>{html_escape(card.get("sym", "?"))}</b> '
                f'{html_escape(card.get("intervals", ""))} {side}'
                f'<div class="hit-rows">{rows}</div>'
                f'<div class="filtered-reason">出局原因：{html_escape(card.get("reason", "—"))}</div>'
                f'<div class="filtered-reason">{html_escape(card.get("identity") or card.get("short_nature", "—"))}</div>'
                '</div>'
            )
        parts.append('</div>')
    parts.append('</details>')
    return "".join(parts)


def hit_cards_html(prefix, newest):
    cards = ((newest or {}).get("hit_cards") or []) if isinstance(newest, dict) else []
    if not cards:
        return ""
    files = _chart_map(prefix) if prefix and re.match(r"^\d{8}_\d{4}$", prefix) else {}
    out = [
        '<h2>全部保留标的 <span class="meta">一币一框；默认只显示摘要，点开详情，有图可跳转</span></h2>'
    ]
    for side, title in (("OS", "OS严格 · 七连阴 + 空头排列"), ("OB", "OB严格 · 七连阳 + 多头排列")):
        side_cards = [c for c in cards if c.get("side") == side]
        if not side_cards:
            continue
        out.append(f'<section class="hitgroup {side.lower()}">')
        out.append(f'<h3>{html_escape(title)} <span class="hitcount">{len(side_cards)}个标的（按币去重）</span></h3>')
        for card in side_cards:
            has_chart = any((card.get("sym"), iv) in files for iv in ("1h", "15m", "4h"))
            out.append(_hit_card_html(card, has_chart=has_chart))
        out.append('</section>')
    filtered_html = filtered_hits_html(newest)
    if filtered_html:
        out.append(filtered_html)
    return "".join(out)


def latest_chart_html(prefix, newest=None):
    """每个15m领先标的：上方评估框，下方15m/1h/4h对照图。"""
    if not prefix or not re.match(r"^\d{8}_\d{4}$", prefix):
        return ""
    files = _chart_map(prefix)
    if not files:
        return ""

    cards = ((newest or {}).get("chart_cards") or []) if isinstance(newest, dict) else []
    body = []
    used = set()
    for card in cards:
        sym = card.get("sym")
        if any((sym, iv) in files for iv in ("15m", "1h", "4h")):
            html = _signal_card(prefix, card, files)
            if html:
                body.append(html)
                used.add(sym)

    # 兼容旧轮次：没有结构化评估卡时，仍按时间顺序平铺图片。
    if not body:
        flat = _flat_chart_html(prefix, files)
        if not flat:
            return ""
        body.append(flat)

    return (
        '<h2>保留标的多周期对照图 <span class="meta" style="margin:0">1h → 15m → 4h</span></h2>'
        '<p class="meta">只给中市值以上/厚额加密标的与全部TradFi出图；出局名单不批量出图。'
        '非主触发周期即使未严格达标也保留对照。'
        '市值未实测时不编数；TradFi需核对底层交易时段与价差。'
        '严格OS/OB只是趋势极值观察，不是买入、卖出或做空建议。</p>'
        '<div class="tcards">%s</div>' % "".join(body)
    )


def ts_label(time_str):
    """'2026-12-22 15:13 CST' -> '20261222_1513'"""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})", time_str)
    if m:
        return "%s%s%s_%s%s" % m.groups()
    return re.sub(r"[^0-9]", "", time_str)


def human_label(fn):
    """'20261222_1513' -> '2026-12-22 15:13'"""
    m = re.match(r"(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})", fn)
    if m:
        return "%s-%s-%s %s:%s" % m.groups()
    return fn


def archive_links():
    """返回 [(人读时间, htmlpreview 链接), ...] 新→旧。"""
    if not os.path.isdir(ARCHIVE_DIR):
        return []
    files = sorted([f for f in os.listdir(ARCHIVE_DIR) if f.endswith(".html")], reverse=True)
    out = []
    for f in files:
        label = human_label(f.replace(".html", ""))
        url = ("https://htmlpreview.github.io/?https://github.com/%s/blob/main/archive/%s"
               % (REPO, f))
        out.append((label, url))
    return out


def _ts_file():
    return os.path.join(ARCHIVE_DIR, ".current_ts")


def archive_previous(cfg):
    """把当前磁盘上的 index.html 存成带时间戳的历史快照（标签 = 它当时展示的那一轮）。"""
    index_path = os.path.join(ROOT, "index.html")
    os.makedirs(ARCHIVE_DIR, exist_ok=True)
    label = None
    if os.path.exists(_ts_file()):
        label = open(_ts_file(), encoding="utf-8").read().strip()
    elif os.path.exists(index_path):
        rounds = cfg.get("rounds", [])
        if rounds:
            label = ts_label(rounds[0]["time"])
    if label and os.path.exists(index_path):
        dest = os.path.join(ARCHIVE_DIR, label + ".html")
        if not os.path.exists(dest):
            shutil.copyfile(index_path, dest)
            _prune_archive()
            return dest
    return None


def save_ts(cfg):
    rounds = cfg.get("rounds", [])
    if not rounds:
        return
    with open(_ts_file(), "w", encoding="utf-8") as f:
        f.write(ts_label(rounds[0]["time"]))


def _prune_archive():
    files = sorted([f for f in os.listdir(ARCHIVE_DIR) if f.endswith(".html")])
    for f in files[:-MAX_ARCHIVE]:
        try:
            os.remove(os.path.join(ARCHIVE_DIR, f))
        except OSError:
            pass


PANEL_META = [
    ("overview", "扫描体检 / 执行口径"),
    ("s", "S · 首次回踩与远预警（历史形态）"),
    ("a", "A · 爆拉回落触带（历史形态）"),
    ("b", "B · 短周期反抽（历史形态）"),
    ("d", "D · 压缩突破（历史形态）"),
    ("v", "V · 暴跌反弹（历史形态）"),
    ("os", "OS严格 · 七连阴 + 空头排列"),
    ("ob", "OB严格 · 七连阳 + 多头排列"),
    ("near", "接近门槛候选"),
    ("other", "其他说明"),
]
ARCHIVE_TREE_URL = "https://github.com/%s/tree/main/archive" % REPO


def round_datetime(r):
    s = r.get("time", "") or ""
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})", s)
    if m:
        try:
            return datetime.datetime(*(int(x) for x in m.groups()))
        except ValueError:
            pass
    prefix = r.get("prefix", "") or ""
    m = re.match(r"(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})", prefix)
    if m:
        try:
            return datetime.datetime(*(int(x) for x in m.groups()))
        except ValueError:
            pass
    return None


def round_short_label(r, dt=None):
    if dt:
        return dt.strftime("%m-%d %H:%M")
    prefix = r.get("prefix", "")
    if re.match(r"^\d{8}_\d{4}$", prefix):
        return prefix[4:6] + "-" + prefix[6:8] + " " + prefix[9:11] + ":" + prefix[11:13]
    return (r.get("time", "") or "")[5:16]


def _last_count(patterns, text):
    """取最后一个“N条/个”，兼容“由16条增至17条”这类换线描述。"""
    value = None
    for pat in patterns:
        for m in re.finditer(pat, text, re.I | re.S):
            try:
                n = int(m.group(1))
                if n >= 0:
                    value = n
            except (ValueError, IndexError):
                pass
    return value


def _has_positive(patterns, text):
    return any(re.search(pat, text, re.I | re.S) for pat in patterns)


_SYMBOL_BASES = None


def symbol_bases():
    """从本地行情/分类数据建立币种名集合，避免把 RSI/EMA/HA 等缩写当成 ticker。"""
    global _SYMBOL_BASES
    if _SYMBOL_BASES is not None:
        return _SYMBOL_BASES
    bases = set()
    data_dir = os.path.normpath(os.path.join(ROOT, "..", "..", "研究数据_Vision"))

    def add_sym(sym):
        base = (sym or "").replace("USDT", "").strip()
        if base and base != "BTC":
            bases.add(base)

    files = [
        ("class_v1.json", "dict"),
        ("scan_v4.json", "list"),
        ("oversold_live.json", "items"),
        ("overbought_live.json", "items"),
        ("strict_trend_live.json", "items"),
    ]
    for fn, kind in files:
        path = os.path.join(data_dir, fn)
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if kind == "dict" and isinstance(data, dict):
                for key in data.keys():
                    add_sym(key)
            elif kind == "list" and isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        add_sym(item.get("sym"))
            elif kind == "items" and isinstance(data, dict):
                for item in data.get("items", []):
                    if isinstance(item, dict):
                        add_sym(item.get("sym"))
        except (OSError, json.JSONDecodeError):
            pass
    _SYMBOL_BASES = bases
    return bases


def _clean_signal_text(text):
    # “不是 ACT”这类排除句不能把 ACT 当成本轮命中。
    return re.sub(r"不是[^。；\n]*?ACTUSDT[^。；\n]*", "", text or "")


def extract_symbols(text):
    bases = symbol_bases()
    out = []
    kept_chunks = []
    for chunk in re.split(r"[。；;，,\n]+", text or ""):
        if re.search(r"退出|未再列入|不再列入", chunk):
            continue
        if "ACTUSDT" in chunk and re.search(r"不是|并非|不等于", chunk):
            continue
        kept_chunks.append(chunk)
    text = " ".join(kept_chunks)

    def add(base):
        base = (base or "").replace("USDT", "")
        if base and base != "BTC" and base not in out:
            out.append(base)

    for m in re.finditer(r"(?<![A-Z0-9])([A-Z0-9]{1,15})USDT", text):
        add(m.group(1))
    block = {"BTC", "HOT", "WATCH", "WATCH_HOT", "HOT_NORMAL", "PB20", "PB50"}
    for tok in re.findall(r"(?<![A-Z0-9])([A-Z][A-Z0-9]{1,14})(?![A-Z0-9])", text):
        if tok in bases and tok not in block:
            add(tok)
    # O 在历史文字里常写作 “O 0.1867”（无 USDT 后缀）；单字母只在价格上下文补抓。
    if re.search(r"(?<![A-Z0-9])O\s+\d+(?:\.\d+)?", text):
        add("O")
    return out


def _category_active(code, text):
    patterns = {
        "S": [r"S仅", r"S为\s*[A-Z0-9]", r"S命中\s*[1-9]", r"S远预警", r"首次回踩", r"首次进带", r"首回"],
        "A": [r"A仅", r"A为\s*[A-Z0-9]", r"A型", r"A命中\s*[1-9]", r"弱A", r"第\s*\d+\s*次触带", r"反复触带", r"触带"],
        "B": [r"B命中\s*[1-9]", r"B型"],
        "D": [r"D命中\s*[1-9]", r"D型"],
        "V": [r"V命中\s*[1-9]", r"V型"],
        "OS": [r"OS/WATCH", r"OS仍", r"OS为", r"OS换线", r"OS[:：]", r"OS深度", r"正式OS", r"超卖"],
        "OB": [r"OB/PB", r"OB仍", r"OB为", r"PB20", r"PB50", r"WATCH_HOT", r"HOT_NORMAL", r"超买"],
    }
    return any(re.search(p, text, re.I | re.S) for p in patterns.get(code, []))


def _explicit_count(code, text):
    # 分类段落里可能同时写“由16条增至20条”，取该段最后一个“N条”作为当前值。
    vals = [int(x) for x in re.findall(r"(\d+)\s*条", text or "")]
    if vals:
        return vals[-1]
    m = re.search(rf"{code}命中\s*(\d+)", text or "")
    return int(m.group(1)) if m else None


def _category_segment(body, code):
    """混合段落里只取 OS/OB 标签之后的部分，避免把前面的 V/A 标的计入。"""
    markers = {
        "OS": ["OS/WATCH", "OS换线", "OS仍", "OS为", "OS深度", "OS：", "OS:"],
        "OB": ["OB/PB", "OB换线", "OB仍", "OB为", "OB：", "OB:"],
    }.get(code, [])
    positions = [body.find(m) for m in markers if body.find(m) >= 0]
    if positions:
        return body[min(positions):]
    return body


def round_signal_parts(r):
    """返回最近轮次要展示的类别、计数和 ticker。"""
    hits = r.get("hits") or []
    if hits:
        grouped = {}
        for h in hits:
            code = (h.get("tag") or "HIT").upper()
            if code not in {"S", "A", "B", "D", "V"}:
                code = "HIT"
            sym = (h.get("sym") or "").replace("USDT", "")
            grouped.setdefault(code, [])
            if sym and sym not in grouped[code]:
                grouped[code].append(sym)
        order = ["S", "A", "B", "D", "V", "OS", "OB", "HIT"]
        return [(c, len(v), v) for c in order if c in grouped for v in [grouped[c]]]

    clean_verdict = _clean_signal_text(r.get("verdict", "") or "")
    clean_chips = _clean_signal_text(" ".join(r.get("chips", []) or []))
    text = clean_verdict + "\n" + clean_chips
    rc = dict(r)
    rc["verdict"] = clean_verdict

    panels = extract_panels(rc)
    panel_map = {k: body for k, _, body in panels}

    def uniq(seq):
        out = []
        for x in seq:
            if x and x not in out:
                out.append(x)
        return out

    parts = []

    # 新严格扫描器可直接写入按周期计次的摘要，避免大段 ticker 被正则去重或误计。
    explicit_parts = r.get("signal_parts")
    if explicit_parts:
        for item in explicit_parts:
            try:
                code, count, names = item
                if code in {"OS", "OB"} and (count or names):
                    parts.append((code, int(count or len(names)), list(names or [])))
            except (TypeError, ValueError):
                continue
        if parts:
            order = {"S": 0, "A": 1, "B": 2, "D": 3, "V": 4, "OS": 5, "OB": 6}
            parts.sort(key=lambda x: order.get(x[0], 9))
            return parts

    # S/A/B/D/V 的摘要集中在顶部扫描段；按逗号/分号切开，避免同一句多个类别串名。
    overview = panel_map.get("overview", "") or clean_verdict
    zero_codes = set()
    for m in re.finditer(r"([SABDV](?:[/、][SABDV])*)\s*(?:均)?为\s*0", overview):
        zero_codes.update(re.findall(r"[SABDV]", m.group(1)))
    for m in re.finditer(r"([SABDV])命中\s*0", overview):
        zero_codes.add(m.group(1))

    for code in ["S", "A", "B", "D", "V"]:
        names = []
        count = None
        for clause in re.split(r"[。；;，,\n]+", overview):
            if _category_active(code, clause):
                names.extend(extract_symbols(clause))
                cm = re.search(code + r"(?:为|命中)\s*(\d+)\s*个", clause)
                if cm:
                    count = int(cm.group(1))
        names = uniq(names)

        # 总述只给数量时，从对应详情段补名字；总述明确为 0 的类别不回退到旧描述。
        if not names and code not in zero_codes and code.lower() in panel_map:
            names = uniq(extract_symbols(panel_map[code.lower()]))
        if count is None:
            count = len(names)
        if code in zero_codes:
            continue
        if count > 0 or names:
            parts.append((code, max(count, len(names)), names))

    # OS/OB 用专段；计数取该段最后一个“N条”，名字只取前几个用于列表预览。
    for code, panel_key in [("OS", "os"), ("OB", "ob")]:
        body = panel_map.get(panel_key, "")
        if not body:
            para_key = code.lower()
            body = "\n\n".join(
                p for p in re.split(r"\n\s*\n", clean_verdict)
                if _panel_key(p) == para_key
            )
        if not body and _category_active(code, clean_verdict):
            body = clean_verdict
        body = _category_segment(body, code)
        names = uniq(extract_symbols(body))
        count = _explicit_count(code, body or text)
        if count is None:
            count = len(names)
        if count > 0 or names:
            parts.append((code, count, names))

    order = {"S": 0, "A": 1, "B": 2, "D": 3, "V": 4, "OS": 5, "OB": 6}
    parts.sort(key=lambda x: order.get(x[0], 9))
    return parts


def round_group_html(code, count, names, cap=4):
    shown = names[:cap]
    name_text = "、".join(html_escape(x) for x in shown)
    if len(names) > cap or (count and count > len(names)):
        name_text = (name_text + " 等") if name_text else "共%d个" % count
    show_count = code in {"OS", "OB"} or (count and count > len(names)) or (count and count > 1)
    label_text = code + (str(count) if show_count else "")
    return (
        '<span class="rgroup"><span class="rlab %s">%s</span>'
        '<span class="rnames">%s</span></span>'
        % (code.lower(), html_escape(label_text), name_text)
    )


def _panel_key(paragraph):
    p = paragraph
    if any(k in p for k in ("扫描体检", "执行口径", "过门槛", "BTC结尾", "扫描完成", "新口径首扫")):
        return "overview"
    if "近门槛" in p:
        return "near"
    if re.search(r"OS严格|OS/WATCH|OS仍|OS为|OS换线|OS[:：]|超卖反抽|超卖严格|深度\]", p):
        return "os"
    if re.search(r"OB严格|OB/PB|OB仍|OB为|OB换线|OB[:：]|PB20|PB50|WATCH_HOT|HOT_NORMAL|超买", p):
        return "ob"
    if re.search(r"S远预警|首次回踩|首次进带|首回|回踩预警|S命中|S仅|S为", p):
        return "s"
    if re.search(r"A型|A命中|弱A|A仅|A为|第\s*\d+\s*次触带|反复触带|触带", p):
        return "a"
    if re.search(r"B型|B命中", p):
        return "b"
    if re.search(r"D型|D命中", p):
        return "d"
    if re.search(r"V型|VHEALTH|V命中", p):
        return "v"
    return "other"


def extract_panels(r):
    text = r.get("verdict", "") or ""
    paragraphs = [x.strip() for x in re.split(r"\n\s*\n", text) if x.strip()]
    if not paragraphs:
        return []
    buckets = {}
    for p in paragraphs:
        key = _panel_key(p)
        buckets.setdefault(key, []).append(p)
    panels = []
    for key, title in PANEL_META:
        if key in buckets:
            panels.append((key, title, "\n\n".join(buckets[key])))
    return panels


def archive_url_map():
    return {label: url for label, url in archive_links()}


def archive_url_for_round(r, url_map):
    prefix = r.get("prefix", "") or ""
    if re.match(r"^\d{8}_\d{4}$", prefix):
        label = human_label(prefix)
    else:
        label = human_label(ts_label(r.get("time", "")))
    return url_map.get(label)


def inner_html(cfg):
    rounds = cfg["rounds"]
    newest = rounds[0]
    p = [INNER_HEAD]
    p.append('<h1>%s · 最新一轮 %s</h1>' % (cfg["site_title"], newest["time"]))
    p.append('<div class="sub">%s</div>' % html_escape(cfg.get("subtitle", "")))
    p.append('<div class="live"><span class="dot"></span>'
             '<span>页面每 <b>%d 分钟</b>自动重新加载 · 倒计时 <b id="cd">--:--</b> · <span id="nextat">--:--</span></span>'
             '<span style="color:#5f6878">｜ 内容生成 %s ｜ 已加密，仅持有密码者可见 · <a href="#" id="relock" style="color:#5f6878">锁定</a></span></div>'
             % (cfg.get("refresh_minutes", 60), cfg.get("generated_at", "")))
    panels = extract_panels(newest)
    if newest.get("hit_cards"):
        # 全量明细改由可折叠币种卡承载，避免OS/OB长文本把图表压到很下面。
        panels = [(k, t, b) for k, t, b in panels if k not in {"os", "ob"}]
    if panels:
        p.append('<div class="panels">')
        for key, title, body in panels:
            p.append('<section class="sigpanel %s"><h3>%s</h3><div class="pb">%s</div></section>'
                     % (key, html_escape(title), html_escape(body)))
        p.append('</div>')
    else:
        if newest.get("chips"):
            p.append('<div class="bar">')
            for c in newest["chips"]:
                p.append('<span class="chip">%s</span>' % html_escape(c))
            p.append('</div>')
        p.append('<div class="verdict">%s</div>' % html_escape(newest.get("verdict", "")))

    hits_html = hit_cards_html(newest.get("prefix", ""), newest)
    if hits_html:
        p.append(hits_html)

    charts_html = latest_chart_html(newest.get("prefix", ""), newest)
    if charts_html:
        p.append(charts_html)

    if newest.get("verdict"):
        p.append(
            '<details class="rawtext"><summary>展开原始文字轮报</summary>'
            '<div class="verdict">%s</div></details>'
            % html_escape(newest.get("verdict", ""))
        )

    # 2026-12-29 09:xx 用户要求：看板默认只展开最新一轮，不再铺最近12轮；旧轮走归档。
    p.append('<h2>历史轮次</h2>')
    p.append('<a class="histlink" href="%s" target="_blank" rel="noopener">GitHub 历史快照目录 →</a>'
             % html_escape(ARCHIVE_TREE_URL, quote=True))
    p.append('<p class="histnote">当前页只展开最新一轮；每轮完整文字与图表仍保存在对应归档快照中。'
             '2026-12-28 18:51 前为旧口径，S/A/B/D/V 与旧版 OS/OB 明细需点进对应快照。'
             '严格 OS/OB 只是趋势极值观察，不是买入、卖出或做空指令。</p>')

    if False:
        # 旧“最近12轮”列表暂时停用；保留渲染代码以便后续按需恢复。
        recent = [(r, round_datetime(r)) for r in rounds[1:13]]

        url_map = archive_url_map()
        p.append('<h2>最近12轮 <span class="meta" style="margin:0">（不含顶部最新一轮）</span></h2>')
        p.append('<div class="rlist">')
        for r, dt in recent:
            label = round_short_label(r, dt)
            date_text, time_text = (label.split(" ", 1) + [""])[:2] if " " in label else ("", label)
            tip_source = " ".join(r.get("chips", []) or []) or r.get("verdict", "") or ""
            tip = html_escape(tip_source[:300], quote=True)
            archive_url = archive_url_for_round(r, url_map)

            is_strict_round = bool(r.get("signal_parts"))
            is_legacy = (not is_strict_round) and (r.get("prefix", "") < "20261228_1851")

            if is_legacy:
                body = (
                    '<div class="rgroup"><span class="rulebadge old">旧口径归档</span>'
                    '<span class="rnames">S/A/B/D/V 与旧版 OS/OB 明细见完整快照</span></div>'
                )
                row_cls = "rrow legacy"
            else:
                parts = round_signal_parts(r)
                formal = [x for x in parts if x[0] in {"S", "A", "B", "D", "V", "HIT"}]
                watch = [x for x in parts if x[0] in {"OS", "OB"}]
                structured_hit = bool(r.get("hits"))

                body_lines = []
                if structured_hit and formal:
                    body_lines.append(
                        '<div class="rgroup"><span class="rstatus hit">命中</span>'
                        + "".join(round_group_html(c, n, xs, 5) for c, n, xs in formal)
                        + '</div>'
                    )
                    row_cls = "rrow has"
                else:
                    if not watch:
                        body_lines.append('<div class="rgroup"><span class="rempty">无命中</span></div>')
                    row_cls = "rrow empty"
                    if formal:
                        weak_groups = "".join(round_group_html(c, n, xs, 5) for c, n, xs in formal)
                        body_lines.append(
                            '<div class="rgroup candline"><span class="candtitle weak">弱记录</span>'
                            + weak_groups
                            + '</div>'
                        )
                        row_cls = "rrow weak"

                if watch:
                    watch_groups = "".join(
                        round_group_html(c, n, xs, {"OB": 3, "OS": 4}.get(c, 4))
                        for c, n, xs in watch
                    )
                    watch_label = "严格信号" if is_strict_round else "观察候选"
                    body_lines.append(
                        '<div class="rgroup candline"><span class="candtitle">%s</span>'
                        % watch_label
                        + watch_groups
                        + '</div>'
                    )
                    if not formal:
                        row_cls = "rrow watch"

                body = "".join(body_lines)

            time_html = '<span class="rd">%s</span>%s' % (
                html_escape(date_text), html_escape(time_text))
            inner = '<div class="rtime">%s</div><div class="rbody">%s</div>' % (time_html, body)
            if archive_url:
                p.append('<a class="%s" href="%s" target="_blank" rel="noopener" title="%s">%s</a>'
                         % (row_cls, html_escape(archive_url, quote=True), tip, inner))
            else:
                p.append('<div class="%s" title="%s">%s</div>' % (row_cls, tip, inner))
        p.append('</div>')
        p.append('<a class="histlink" href="%s" target="_blank" rel="noopener">更早轮次 / GitHub 历史快照目录 →</a>'
                 % html_escape(ARCHIVE_TREE_URL, quote=True))
        p.append('<p class="histnote">2026-12-28 18:51 起为三周期严格 OS/OB 口径；更早轮次在本列表中仅作旧口径归档入口，S/A/B/D/V 与旧版 OS/OB 明细需点进对应快照。严格 OS/OB 只是趋势极值观察，不是买入、卖出或做空指令。</p>')

    if cfg.get("focus"):
        p.append('<h2>固定关注</h2><div class="kv">')
        for it in cfg["focus"]:
            p.append('<div><b>%s</b> %s</div>' % (it["sym"], it["line"]))
            p.append('<div style="color:#9aa4b5">%s</div>' % it["note"])
        p.append('</div>')

    links = archive_links()
    if links:
        p.append('<h2>历史快照</h2><div class="archwall">')
        p.append('<div class="aw-intro">以下为过往每轮的完整快照，点开后在弹窗输入密码即可回看那一刻的状态（密码与当前页一致）；标签横向排列、自动换行：</div>')
        for label, url in links:
            p.append('<a class="aw-link" href="%s" target="_blank" rel="noopener">%s</a>' % (url, label))
        p.append('</div>')

    p.append('<footer>数据源：BnProxy 网关 → 币安 fapi（/fapi/v1/klines、/fapi/v1/ticker/24hr）。图：14×7.6 in、dpi 200、白底，1h 最近 200 根、15m 最近 192 根，EMA200 各按 500 根递推。'
             '网页内图表已重新编码为 1400px 宽 JPEG 并整体加密，仓库中不存明文图。</footer>')
    p.append('</div>')
    return "\n".join(p)


SHELL_JS = r"""
<script>
var SALT_B64="__SALT__", IV_B64="__IV__", ITER=__ITER__, SECS=__SECS__;
var CT=document.getElementById('ct').textContent.trim();
var KSTORE='radar_key_v1';

function b64ToU8(b){var s=atob(b),a=new Uint8Array(s.length);for(var i=0;i<s.length;i++)a[i]=s.charCodeAt(i);return a;}
function u8ToB64(a){var s='';for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s);}

function derive(pw){
  return crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits'])
   .then(function(k){ return crypto.subtle.deriveBits({name:'PBKDF2',salt:b64ToU8(SALT_B64),iterations:ITER,hash:'SHA-256'}, k, 256); });
}
function aesKey(rawBits){
  return crypto.subtle.importKey('raw', rawBits, {name:'AES-GCM'}, false, ['decrypt']);
}
function decrypt(rawBits){
  return aesKey(rawBits).then(function(k){
    return crypto.subtle.decrypt({name:'AES-GCM', iv:b64ToU8(IV_B64), tagLength:128}, k, b64ToU8(CT));
  }).then(function(buf){ return new TextDecoder().decode(buf); });
}
function show(html){
  document.title='多形态雷达';
  var app=document.getElementById('app');
  app.innerHTML=html; app.style.display='block';
  document.getElementById('lock').style.display='none';
  var rl=document.getElementById('relock');
  if(rl){rl.onclick=function(e){e.preventDefault();localStorage.removeItem(KSTORE);location.reload();};}
  startClock();
}
function fail(msg){
  document.getElementById('lock').style.display='block';
  document.getElementById('app').style.display='none';
  document.getElementById('msg').textContent=msg||'';
}
function startClock(){
  var t0=Date.now();
  function pad(n){return n<10?'0'+n:''+n;}
  function tick(){
    var left=SECS-Math.floor((Date.now()-t0)/1000); if(left<0)left=0;
    var el=document.getElementById('cd'); if(el)el.textContent=pad(Math.floor(left/60))+':'+pad(left%60);
    var at=document.getElementById('nextat');
    if(at){var d=new Date(Date.now()+left*1000); at.textContent=pad(d.getHours())+':'+pad(d.getMinutes())+' 自动刷新';}
  }
  tick(); setInterval(tick,1000);
}
function unlockWith(keyB64, silent){
  decrypt(b64ToU8(keyB64)).then(function(html){
    show(html);
  }).catch(function(){
    localStorage.removeItem(KSTORE);
    if(!silent) document.getElementById('msg').textContent='密码不对，或者内容已重加密';
  });
}
window.addEventListener('load', function(){
  var k=localStorage.getItem(KSTORE);
  if(k){ unlockWith(k, true); }
  document.getElementById('go').onclick=function(){
    var pw=document.getElementById('pw').value;
    if(!pw){document.getElementById('msg').textContent='请输入密码';return;}
    document.getElementById('msg').textContent='解密中…';
    derive(pw).then(function(bits){
      return decrypt(bits).then(function(html){
        localStorage.setItem(KSTORE, u8ToB64(new Uint8Array(bits)));
        show(html);
      });
    }).catch(function(err){
      console.error(err);
      document.getElementById('msg').textContent='密码不对';
    });
  };
  document.getElementById('pw').addEventListener('keydown',function(e){if(e.key==='Enter'){document.getElementById('go').click();}});
  if(!localStorage.getItem(KSTORE)) setTimeout(function(){document.getElementById('pw').focus();},200);
});
</script>
"""


def main():
    pw = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PW
    with open(os.path.join(ROOT, "rounds.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["generated_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M CST")
    cfg["refresh_minutes"] = 60

    archived = archive_previous(cfg)

    html_inner = inner_html(cfg)
    key = pbkdf2_hmac("sha256", pw.encode(), SALT, ITER, dklen=32)
    ct = AESGCM(key).encrypt(IV, html_inner.encode(), None)
    ct_b64 = base64.b64encode(ct).decode()

    secs = int(cfg.get("refresh_minutes", 60)) * 60
    js = (SHELL_JS.replace("__SALT__", base64.b64encode(SALT).decode())
                   .replace("__IV__", base64.b64encode(IV).decode())
                   .replace("__ITER__", str(ITER))
                   .replace("__SECS__", str(secs)))

    page = []
    page.append('<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">')
    page.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    page.append('<meta http-equiv="refresh" content="%d">' % secs)
    page.append('<meta name="robots" content="noindex,nofollow">')
    page.append('<title>多形态雷达 · 加密页</title>')
    page.append('<style>%s</style></head>\n<body>' % CSS)
    page.append('<div id="lock"><h2>多形态雷达</h2>'
                '<p>此页内容已加密，输入密码查看</p>'
                '<input id="pw" type="password" autocomplete="current-password" placeholder="密码">'
                '<button id="go">解锁</button><div id="msg"></div>'
                '<p style="margin-top:18px;font-size:12px;color:#5f6878">密码只需输入一次，之后自动刷新免密</p></div>')
    page.append('<div id="app"></div>')
    page.append('<script type="text/plain" id="ct">%s</script>' % ct_b64)
    page.append(js)
    page.append('</body>\n</html>\n')

    out = os.path.join(ROOT, "index.html")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(page))
    save_ts(cfg)
    size = os.path.getsize(out)
    print("wrote %s  %.2f MB | 明文内部 %.0f KB | 密码=%s" % (out, size / 1048576, len(html_inner.encode()) / 1024, pw))
    if archived:
        print("archived previous snapshot -> %s" % archived)
    print("archive count: %d" % len(archive_links()))


if __name__ == "__main__":
    main()
