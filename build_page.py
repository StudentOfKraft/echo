#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 rounds.json 渲染成 gh_echo/index.html（自带每 15 分钟自动刷新）。"""
import json, os, sys, datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
RAW = "https://raw.githubusercontent.com/StudentOfKraft/echo/main/"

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
  .verdict{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--s);border-radius:10px;padding:16px 20px;margin-bottom:26px;font-size:15px}
  h2{font-size:19px;margin:34px 0 4px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .tag{font-size:12px;padding:3px 9px;border-radius:5px;font-weight:600;letter-spacing:.5px}
  .tag.s{background:rgba(122,162,247,.15);color:var(--s);border:1px solid rgba(122,162,247,.4)}
  .tag.a{background:rgba(224,175,104,.15);color:var(--a);border:1px solid rgba(224,175,104,.4)}
  .tag.b{background:rgba(158,206,106,.15);color:var(--b);border:1px solid rgba(158,206,106,.4)}
  .meta{color:var(--dim);font-size:13.5px;margin:0 0 14px}
  figure{margin:0 0 10px}
  img{width:100%;max-width:100%;height:auto;display:block;border:1px solid var(--line);border-radius:10px;background:#fff}
  figcaption{color:var(--dim);font-size:13px;margin:8px 0 26px;padding-left:2px}
  .kv{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;font-size:14px;margin:10px 0 26px}
  .kv div{margin:5px 0}
  .kv b{color:var(--tx)}
  .hist{color:var(--dim);font-size:13.5px;margin:8px 0 26px}
  .hist span{display:block;margin:3px 0}
  footer{color:#5f6878;font-size:12.5px;border-top:1px solid var(--line);padding-top:16px;margin-top:44px}
"""

JS = """
<script>
(function(){
  var secs = __SECS__;
  var t0 = Date.now();
  function pad(n){return n<10?'0'+n:''+n;}
  function tick(){
    var left = secs - Math.floor((Date.now()-t0)/1000);
    if(left<0){left=0;}
    var m=Math.floor(left/60), s=left%60;
    var el=document.getElementById('cd');
    if(el){el.textContent=pad(m)+':'+pad(s);}
    var at=document.getElementById('nextat');
    if(at){
      var d=new Date(Date.now()+left*1000);
      at.textContent=pad(d.getHours())+':'+pad(d.getMinutes())+' 自动刷新';
    }
  }
  tick(); setInterval(tick,1000);
})();
</script>
"""


def render(cfg):
    secs = int(cfg.get("refresh_minutes", 15)) * 60
    rounds = cfg["rounds"]
    newest = rounds[0]
    latest_hit_round = next((r for r in rounds if r.get("hits")), None)

    parts = []
    parts.append('<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    # 双保险：meta refresh（JS 被禁也能刷）+ 前端自身的倒计时重载
    parts.append('<meta http-equiv="refresh" content="%d">' % secs)
    parts.append('<title>%s · 最新一轮 %s</title>' % (cfg["site_title"], newest["time"]))
    parts.append('<style>%s</style>' % CSS)
    parts.append('</head>\n<body>\n<div class="wrap">')

    parts.append('<h1>%s · 最新一轮 %s</h1>' % (cfg["site_title"], newest["time"]))
    parts.append('<div class="sub">%s</div>' % cfg["subtitle"])

    parts.append('<div class="live"><span class="dot"></span>'
                 '<span>页面每 <b>%d 分钟</b>自动重新加载 · 倒计时 <b id="cd">--:--</b> · <span id="nextat">--:--</span></span>'
                 '<span style="color:#5f6878">｜ 页面生成 %s ｜ 手机端切出去再切回来也会重新拉取</span></div>'
                 % (cfg.get("refresh_minutes", 15), cfg.get("generated_at", "")))

    chips = newest.get("chips", [])
    if chips:
        parts.append('<div class="bar">')
        for c in chips:
            parts.append('<span class="chip">%s</span>' % c)
        parts.append('</div>')

    parts.append('<div class="verdict">%s</div>' % newest.get("verdict", ""))

    # 历史轮速览
    if len(rounds) > 1:
        parts.append('<h2>最近几轮</h2><div class="hist">')
        for r in rounds[1:]:
            n = len(r.get("hits", []))
            if n:
                names = "、".join(h["sym"].replace("USDT", "") for h in r["hits"])
                parts.append('<span>%s：命中 %d 个（%s）</span>' % (r["time"], n, names))
            else:
                parts.append('<span>%s：无命中</span>' % r["time"])
        parts.append('</div>')

    if latest_hit_round:
        parts.append('<h2>最近一次命中轮 · %s</h2>' % latest_hit_round["time"])
        parts.append('<div class="meta">%s</div>' % latest_hit_round.get("verdict", ""))
        for h in latest_hit_round["hits"]:
            parts.append('<h2><span class="tag %s">%s</span> %s · %s</h2>'
                         % (h["tag"].lower(), h["tag_text"], h["sym"], h["cls"]))
            note = h.get("cls_note", "")
            parts.append('<div class="meta">币种身份：%s%s</div>' % (h["cls"], ("，" + note) if note else ""))
            parts.append('<div class="meta">%s</div>' % h.get("meta", ""))
            for f in h.get("figs", []):
                src = f["src"] if f["src"].startswith("http") else RAW + f["src"]
                parts.append('<figure><img src="%s" alt="%s"><figcaption>%s</figcaption></figure>'
                             % (src, f["alt"], f["cap"]))

    if cfg.get("focus"):
        parts.append('<h2>固定关注</h2><div class="kv">')
        for item in cfg["focus"]:
            parts.append('<div><b>%s</b> %s</div>' % (item["sym"], item["line"]))
            parts.append('<div style="color:#9aa4b5">%s</div>' % item["note"])
        parts.append('</div>')

    parts.append('<footer>数据源：BnProxy 网关 → 币安 fapi（/fapi/v1/klines、/fapi/v1/ticker/24hr）。图：14×7.6 in、dpi 200、白底，1h 展示最近 200 根、15m 展示最近 192 根，EMA200 各按 500 根递推。<br>'
                 '页面生成 %s ｜ 每 %d 分钟自动刷新 ｜ 每轮扫描完成后自动重建并推送</footer>'
                 % (cfg.get("generated_at", ""), cfg.get("refresh_minutes", 15)))

    parts.append('</div>')
    parts.append(JS.replace("__SECS__", str(secs)))
    parts.append('</body>\n</html>\n')
    return "\n".join(parts)


def main():
    rj = os.path.join(ROOT, "rounds.json")
    with open(rj, encoding="utf-8") as f:
        cfg = json.load(f)
    html = render(cfg)
    out = os.path.join(ROOT, "index.html")
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print("wrote %s (%d bytes), rounds=%d, refresh=%s min"
          % (out, len(html.encode("utf-8")), len(cfg["rounds"]), cfg.get("refresh_minutes")))


if __name__ == "__main__":
    main()
