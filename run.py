# -*- coding: utf-8 -*-
"""잠긴 프로그램(code.enc)을 풀어 실행하고 결과를 잠가서 data 브랜치에 올려요.
이 저장소의 실행 기록은 누구나 볼 수 있으므로 내용은 절대 출력하지 않아요(오류도 종류만)."""
import os, sys, io, json, hashlib, zipfile, tempfile, traceback, unicodedata, contextlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidTag
HERE = os.path.dirname(os.path.abspath(__file__))
raw = lambda k: k.public_bytes(Encoding.Raw, PublicFormat.Raw)
mix = lambda shared, a, b: hashlib.sha256(b'code-v1' + shared + a + b).digest()

def seal(data, pub):                      # 공개 키로 잠그기 (프로그램을 올릴 때 사용)
    e = X25519PrivateKey.generate(); a = raw(e.public_key()); iv = os.urandom(12)
    return a + iv + AESGCM(mix(e.exchange(X25519PublicKey.from_public_bytes(pub)), a, pub)).encrypt(iv, data, None)

def unseal(b, priv):
    a = b[:32]; k = mix(priv.exchange(X25519PublicKey.from_public_bytes(a)), a, raw(priv.public_key()))
    return AESGCM(k).decrypt(b[32:44], b[44:], None)

def main():
    pw = unicodedata.normalize('NFC', os.environ.get('PAGE_PASSWORD') or '')
    if not pw: print('PAGE_PASSWORD 가 아직 없어요.'); return 0
    if len(pw) < 10 or pw.isdigit() or len(set(pw)) < 5: print('비밀번호가 약해요. 글자를 섞어 10자 이상으로 바꿔 주세요.'); return 1
    with open(os.path.join(HERE, 'salt.json')) as f: salt = json.load(f)
    kdf = lambda s: hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(s), 600_000, 32)
    priv = X25519PrivateKey.from_private_bytes(kdf(salt['code'])); pub = raw(priv.public_key()).hex()
    path = os.path.join(HERE, 'code.enc')
    if not os.path.exists(path): print('PUB', pub); return 0
    try:
        with open(path, 'rb') as f: code = unseal(f.read(), priv)
    except InvalidTag: print('비밀번호가 바뀌어서 프로그램을 다시 잠가야 해요.'); print('PUB', pub); return 1
    d = tempfile.mkdtemp(); zipfile.ZipFile(io.BytesIO(code)).extractall(d); sys.path.insert(0, d); os.chdir(d)
    owner, repo = os.environ['GITHUB_REPOSITORY'].split('/')
    conf = dict(token=os.environ['GH_TOKEN'], owner=owner, repo=repo, salt=salt['page'], key=kdf(salt['page']).hex())
    try:
        with open(os.devnull, 'w') as n, contextlib.redirect_stdout(n), contextlib.redirect_stderr(n):
            import job; note = job.run(conf)
    except BaseException as e:
        t = traceback.extract_tb(e.__traceback__)[-1]
        print('실패:', type(e).__name__, getattr(e, 'code', ''), os.path.basename(t.filename), t.lineno); return 1
    print('올렸어요', note or ''); return 0

if __name__ == '__main__': sys.exit(main())
