#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 rounds.json 渲染成「密码加密」的单文件 index.html。

- 内容（文字 + 图表）整体用 AES-256-GCM 加密，密钥由密码经 PBKDF2-SHA256 派生。
- 仓库里只有密文，没有明文 HTML、也没有明文 PNG。
- 浏览器首次输入密码后，把派生密钥存 localStorage；之后每次自动刷新都免密直接解密。
- 页面本身每 15 分钟自动重新加载。

用法：
  python3 build_vault.py                 # 使用默认密码
  python3 build_vault.py "新密码"          # 换密码
"""
import base64, io, json, os, sys, datetime
from hashlib import pbkdf2_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

ROOT = os.path.dirname(os.path.abspath(__file__))
CHARTS = "/home/user/Doubao/chats/38458604022537986/K线图_双形态雷达"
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
figcaption{color:var(--dim);font-size:13px;margin:8px 0 26px;padding-left:2px}
.kv{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;font-size:14px;margin:10px 0 26px}
.kv div{margin:5px 0}
.kv b{color:var(--tx)}
.hist{color:var(--dim);font-size:13.5px;margin:8px 0 26px}
.hist span{display:block;margin:3px 0}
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


def inner_html(cfg):
    rounds = cfg["rounds"]
    newest = rounds[0]
    hit_round = next((r for r in rounds if r.get("hits")), None)
    p = [INNER_HEAD]
    p.append('<h1>%s · 最新一轮 %s</h1>' % (cfg["site_title"], newest["time"]))
    p.append('<div class="sub">%s</div>' % cfg["subtitle"])
    p.append('<div class="live"><span class="dot"></span>'
             '<span>页面每 <b>%d 分钟</b>自动重新加载 · 倒计时 <b id="cd">--:--</b> · <span id="nextat">--:--</span></span>'
             '<span style="color:#5f6878">｜ 内容生成 %s ｜ 已加密，仅持有密码者可见 · <a href="#" id="relock" style="color:#5f6878">锁定</a></span></div>'
             % (cfg.get("refresh_minutes", 15), cfg.get("generated_at", "")))
    if newest.get("chips"):
        p.append('<div class="bar">')
        for c in newest["chips"]:
            p.append('<span class="chip">%s</span>' % c)
        p.append('</div>')
    p.append('<div class="verdict">%s</div>' % newest.get("verdict", ""))

    if len(rounds) > 1:
        p.append('<h2>最近几轮</h2><div class="hist">')
        for r in rounds[1:]:
            n = len(r.get("hits", []))
            if n:
                names = "、".join(h["sym"].replace("USDT", "") for h in r["hits"])
                p.append('<span>%s：命中 %d 个（%s）</span>' % (r["time"], n, names))
            else:
                p.append('<span>%s：无命中</span>' % r["time"])
        p.append('</div>')

    if hit_round:
        p.append('<h2>最近一次命中轮 · %s</h2>' % hit_round["time"])
        p.append('<div class="meta">%s</div>' % hit_round.get("verdict", ""))
        for h in hit_round["hits"]:
            p.append('<h2><span class="tag %s">%s</span> %s</h2>'
                     % (h["tag"].lower(), h["tag_text"], h["sym"]))
            head = h.get("head", "")
            if head:
                p.append('<div class="head">%s</div>' % head)
            reson = h.get("reson", "")
            if reson:
                p.append('<div class="reson">%s</div>' % reson)
            note = h.get("cls_note", "")
            p.append('<div class="meta">币种身份：%s%s</div>' % (h["cls"], ("，" + note) if note else ""))
            p.append('<div class="meta">%s</div>' % h.get("meta", ""))
            for f in h.get("figs", []):
                fn = os.path.basename(f["src"])
                src = b64img(os.path.join(CHARTS, fn))
                p.append('<figure><img src="%s" alt="%s"><figcaption>%s</figcaption></figure>'
                         % (src, f["alt"], f["cap"]))

    if cfg.get("focus"):
        p.append('<h2>固定关注</h2><div class="kv">')
        for it in cfg["focus"]:
            p.append('<div><b>%s</b> %s</div>' % (it["sym"], it["line"]))
            p.append('<div style="color:#9aa4b5">%s</div>' % it["note"])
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

    html_inner = inner_html(cfg)
    key = pbkdf2_hmac("sha256", pw.encode(), SALT, ITER, dklen=32)
    ct = AESGCM(key).encrypt(IV, html_inner.encode(), None)
    ct_b64 = base64.b64encode(ct).decode()

    secs = int(cfg.get("refresh_minutes", 15)) * 60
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
    size = os.path.getsize(out)
    print("wrote %s  %.2f MB | 明文内部 %.0f KB | 密码=%s" % (out, size / 1048576, len(html_inner.encode()) / 1024, pw))


if __name__ == "__main__":
    main()
