"""로컬 라벨 화면. http://127.0.0.1:<port> 에서만 열린다.

- 코드(그 호출을 감싼 메서드)를 보고 VULNERABLE / SAFE / REVIEW / EXCLUDE를 고른다. 키보드 1·3·0
  SAFE는 이유 유형까지 고른다. 키보드 2 안전 알고리즘, 4 값만 정함, 5 주석, 6 암호 기능 아님
- 학습 세트는 규칙 결과를 참고로 보여 준다. 시험 세트(blind)는 규칙 결과를 서버가 아예 보내지 않는다
- 라벨은 고를 때마다 datasets/labels/<labeler>.csv에 저장된다

다른 사이트가 브라우저를 통해 라벨을 바꾸지 못하도록 Host와 Origin을 확인한다.
"""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from labeling.store import LABELS, SAFE_REASONS, Store

MAX_BODY = 16 * 1024


def make_handler(store: Store, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "labeling"

        def log_message(self, fmt, *args):  # 요청마다 찍지 않는다
            pass

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, data) -> None:
            self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in allowed_hosts

        def do_GET(self):
            if not self._host_ok():
                return self._json(HTTPStatus.FORBIDDEN, {"error": "host"})
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            split = q.get("split", "train")
            if split not in ("train", "test", "all"):
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "split"})
            if url.path == "/":
                return self._send(HTTPStatus.OK, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            if url.path == "/api/next":
                cid = store.next_id(split, q.get("after"))
                return self._json(HTTPStatus.OK, {"item": store.item(cid) if cid else None, "stats": store.stats()})
            if url.path == "/api/prev":
                cid = store.previous_id(split, q.get("before", ""))
                return self._json(HTTPStatus.OK, {"item": store.item(cid) if cid else None, "stats": store.stats()})
            if url.path == "/api/item":
                item = store.item(q.get("id", ""))
                if not item:
                    return self._json(HTTPStatus.NOT_FOUND, {"error": "id"})
                return self._json(HTTPStatus.OK, {"item": item, "stats": store.stats()})
            return self._json(HTTPStatus.NOT_FOUND, {"error": "path"})

        def do_POST(self):
            if not self._host_ok():
                return self._json(HTTPStatus.FORBIDDEN, {"error": "host"})
            if self.headers.get("Origin") not in allowed_origins:
                return self._json(HTTPStatus.FORBIDDEN, {"error": "origin"})
            if urlparse(self.path).path != "/api/label":
                return self._json(HTTPStatus.NOT_FOUND, {"error": "path"})
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "content-type"})
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "size"})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                row = store.save(str(data.get("id", "")), str(data.get("label", "")), str(data.get("note", "")),
                                 str(data.get("safe_reason", "")))
            except KeyError:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "id"})
            except (ValueError, json.JSONDecodeError) as e:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": str(e)})
            return self._json(HTTPStatus.OK, {"saved": row, "stats": store.stats()})

    return Handler


def serve(store: Store, port: int) -> None:  # pragma: no cover (직접 띄워서 확인)
    httpd = HTTPServer(("127.0.0.1", port), make_handler(store, port))
    print(f"라벨 화면: http://127.0.0.1:{port}  (라벨하는 사람: {store.labeler}, 끝내려면 Ctrl+C)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


PAGE = """<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>진단 데이터 라벨링</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;color:#1d1d1f;background:#f6f6f7}
 header{display:flex;gap:16px;align-items:center;padding:10px 16px;background:#fff;border-bottom:1px solid #ddd;flex-wrap:wrap}
 main{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:16px;padding:16px}
 pre{background:#fff;border:1px solid #ddd;border-radius:6px;padding:8px 0;overflow:auto;font-size:13px;line-height:1.45;margin:0;max-height:75vh}
 .ln{display:inline-block;width:4em;color:#999;text-align:right;padding-right:12px;user-select:none}
 .hit{background:#fff3b0;display:block}
 aside{background:#fff;border:1px solid #ddd;border-radius:6px;padding:12px;align-self:start}
 button{font:inherit;padding:8px 10px;margin:3px 0;width:100%;border:1px solid #bbb;border-radius:6px;background:#fafafa;cursor:pointer;text-align:left}
 button.on{outline:3px solid #3b6fd8}
 textarea{width:100%;box-sizing:border-box;min-height:60px;font:inherit}
 .muted{color:#666;font-size:13px} .rule{padding:6px 8px;border-radius:4px;background:#eef3ff;margin:8px 0}
 .safe{font-size:13px;color:#444;margin:6px 0 2px} .safe button{margin-left:0}
 .blind{background:#f2f2f2} .err{color:#b00020} dl{font-size:13px;margin:8px 0} dt{font-weight:600} dd{margin-left:0} dd ol{padding-left:18px;margin:4px 0}
</style></head><body>
<header>
 <strong>진단 데이터 라벨링</strong>
 <label>세트 <select id="split"><option value="train">학습</option><option value="test">시험(규칙 결과 가림)</option></select></label>
 <span id="stats" class="muted"></span>
</header>
<main>
 <section><div id="where" class="muted"></div><pre id="code"></pre></section>
 <aside>
  <div id="rule"></div>
  <button data-l="VULNERABLE">1 VULNERABLE: 양자 취약 공개키 암호를 씀</button>
  <div class="safe">SAFE (이유를 골라 누름)
   <button data-l="SAFE" data-r="algorithm">2 안전 알고리즘: AES·SHA·HMAC, 해시·MAC·대칭키 API</button>
   <button data-l="SAFE" data-r="value">4 값만 정함: 상수 정의·대입·return·배열·맵</button>
   <button data-l="SAFE" data-r="comment">5 주석: 주석 속 코드</button>
   <button data-l="SAFE" data-r="not_crypto">6 암호 기능 아님: 비교·출력·로그·case 이름</button></div>
  <button data-l="REVIEW">3 REVIEW: 알고리즘이 실행 중에 정해져 코드만으로 판단 불가</button>
  <button data-l="EXCLUDE">0 EXCLUDE: 후보가 잘못 잘림 등(이유 필수)</button>
  <textarea id="note" placeholder="메모(규칙과 다르게 판단한 이유 등)"></textarea>
  <button id="prev">← 이전</button><button id="skip">건너뛰기 →</button>
  <div id="msg" class="err"></div>
  <dl><dt>노란 줄</dt><dd>라벨할 위치. 위에 적힌 API 한 건만 본다. 나머지 코드는 값이 어디서 왔는지 볼 때만 쓴다</dd>
   <dt>판단 순서(README 1-1절)</dt><dd><ol>
    <li>잘린 코드·자동 생성·암호 라이브러리 구현 코드의 사본(통째로 옮긴 미러 포함, 그 줄이 주석이어도) → 0 EXCLUDE(이유)</li>
    <li>암호 기능이 아님(비교·출력·로그 → 6, 주석 → 5) 또는 값만 정함(상수 정의·대입·return → 4) → SAFE. 단 그 값이 이 파일에서 인자·생성자·필드를 거쳐 암호 API에 들어가면 들어가는 곳을 5로</li>
    <li>MessageDigest·Mac·KeyGenerator·SecretKeyFactory → 2 SAFE(안전 알고리즘)</li>
    <li>알고리즘이 파일 밖에서 정해지거나 바뀔 수 있음(인자·설정·다른 파일 상수·받은 키나 객체의 getAlgorithm()·setter가 있거나 private이 아닌 비final 필드) → 3 REVIEW. 단 들어올 수 있는 값이 이 파일 안에서 모두 정해지면(같은 파일 enum 인자, 같은 메서드에서 정한 이름으로 만든 객체의 getAlgorithm(), Java·Android 표준 상수) 그 값으로 5번</li>
    <li>가능한 값 중 하나라도 RSA·EC·DSA·DH·Ed25519·X25519 등 → 1 VULNERABLE, 아니면 2 SAFE(안전 알고리즘). 암호 라이브러리 기능(JcaContentSignerBuilder 등)에 넘기는 줄도 같음</li></ol></dd>
   <dt>SAFE인 것</dt><dd>AES·SHA·HMAC·PBKDF2, MD5·SHA-1·DES(약하지만 양자 문제 아님), HYBRID의 의도된 RSA</dd></dl>
 </aside>
</main>
<script>
let cur=null;
const $=id=>document.getElementById(id);
const split=()=>$('split').value;
async function call(url,opt){const r=await fetch(url,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);return d;}
function show(d){
 const s=d.stats[split()]||{};const b=s.by_label||{};
 $('stats').textContent=`${s.labeled||0}/${s.total||0} 라벨함 · VULNERABLE ${b.VULNERABLE||0} · SAFE ${b.SAFE||0} · REVIEW ${b.REVIEW||0} · EXCLUDE ${b.EXCLUDE||0}`;
 cur=d.item;$('msg').textContent='';$('code').textContent='';$('rule').textContent='';
 if(!cur){$('where').textContent='이 세트는 모두 라벨했습니다.';return;}
 const w=$('where');w.textContent='';const a=document.createElement('a');a.href=cur.url;a.target='_blank';a.rel='noopener noreferrer';
 a.textContent=`${cur.repo} / ${cur.path}:${cur.line}`;w.append(a,` · ${cur.kind} ${cur.api} · ${cur.scope} · ${cur.license}`);
 cur.code.split('\\n').forEach((t,i)=>{const n=cur.start_line+i;const l=document.createElement('span');
  if(n===Number(cur.line))l.className='hit';const ln=document.createElement('span');ln.className='ln';ln.textContent=n;
  l.append(ln,t+'\\n');$('code').append(l);});
 const hit=document.querySelector('.hit');if(hit)hit.scrollIntoView({block:'center'});
 const r=$('rule');r.className='rule'+(cur.blind?' blind':'');
 r.textContent=cur.blind?'시험 세트: 규칙 결과를 보여 주지 않습니다':`참고(규칙): ${cur.rule||'결과 없음'}`;
 $('note').value=cur.label?cur.label.note:'';
 document.querySelectorAll('button[data-l]').forEach(x=>x.classList.toggle('on',!!cur.label&&cur.label.label===x.dataset.l
  &&(cur.label.safe_reason||'')===(x.dataset.r||'')));
}
async function next(after){try{show(await call(`/api/next?split=${split()}`+(after?`&after=${after}`:'')));}catch(e){$('msg').textContent=e.message;}}
async function label(l,r){if(!cur)return;try{
 await call('/api/label',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:cur.id,label:l,safe_reason:r||'',note:$('note').value})});
 await next(cur.id);}catch(e){$('msg').textContent=e.message;}}
document.querySelectorAll('button[data-l]').forEach(b=>b.onclick=()=>label(b.dataset.l,b.dataset.r));
$('skip').onclick=()=>cur&&next(cur.id);
$('prev').onclick=async()=>{if(!cur)return;try{const d=await call(`/api/prev?split=${split()}&before=${cur.id}`);if(d.item)show(d);}catch(e){$('msg').textContent=e.message;}};
$('split').onchange=()=>next();
document.addEventListener('keydown',e=>{if(e.target.tagName==='TEXTAREA'||e.ctrlKey||e.metaKey||e.altKey||e.repeat)return;
 const m={'1':['VULNERABLE'],'2':['SAFE','algorithm'],'4':['SAFE','value'],'5':['SAFE','comment'],'6':['SAFE','not_crypto'],
  '3':['REVIEW'],'0':['EXCLUDE']}[e.key];if(m)label(m[0],m[1]);});
next();
</script></body></html>
"""

assert all(l in PAGE for l in LABELS) and all(f'data-r="{r}"' in PAGE for r in SAFE_REASONS)
