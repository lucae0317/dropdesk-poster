"""Drop Desk cloud poster: runs on GitHub every ~10 minutes and publishes reels that are due.

Your Mac renders each reel, puts it at a temporary link and writes the encrypted schedule
(schedule.enc) here. This job decrypts it with DD_KEY, posts what is due with IG_TOKEN,
and records results in posted.json. Both secrets live in the repository's Actions secrets.
"""
import base64, hashlib, hmac, json, os, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

API = 'v27.0'
G = f'https://graph.facebook.com/{API}'
LATE_LIMIT = timedelta(hours=12)
MAX_PER_RUN = 6


def _keys():
    k = bytes.fromhex(os.environ['DD_KEY'].strip())
    return hashlib.sha256(k + b'enc').digest(), hashlib.sha256(k + b'mac').digest()


def _stream(ke, nonce, n):
    out, c = b'', 0
    while len(out) < n:
        out += hashlib.sha256(ke + nonce + c.to_bytes(8, 'big')).digest(); c += 1
    return out[:n]


def decrypt(blob):
    ke, km = _keys()
    d = json.loads(blob)
    nonce, ct, tag = (base64.b64decode(d[x]) for x in ('n', 'c', 't'))
    if not hmac.compare_digest(tag, hmac.new(km, nonce + ct, 'sha256').digest()):
        sys.exit('schedule.enc could not be unlocked: DD_KEY secret does not match the Mac.')
    return json.loads(bytes(a ^ b for a, b in zip(ct, _stream(ke, nonce, len(ct)))))


def http(method, url, body=None):
    tok = os.environ['IG_TOKEN'].strip()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={'Authorization': f'Bearer {tok}', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode() or '{}')
    except urllib.error.HTTPError as e:
        try: err = json.loads(e.read().decode()).get('error', {})
        except Exception: err = {}
        raise RuntimeError(err.get('error_user_msg') or err.get('message') or f'HTTP {e.code}')


def parse_time(s):
    s = s.strip()
    if s.endswith('Z'): s = s[:-1] + '+00:00'
    return datetime.fromisoformat(s)


def post_one(it, ig_id):
    body = {'media_type': 'REELS', 'video_url': it['video_url'], 'caption': it.get('caption', '')}
    if it.get('trial_reel', True):
        body['trial_params'] = {'graduation_strategy': it.get('graduation_strategy', 'MANUAL')}
        body['share_to_feed'] = False
    cid = http('POST', f'{G}/{ig_id}/media', body)['id']
    for _ in range(60):
        s = http('GET', f'{G}/{cid}?fields=status_code,status')
        if s.get('status_code') == 'FINISHED': break
        if s.get('status_code') in ('ERROR', 'EXPIRED'): raise RuntimeError(f"Instagram couldn't process the video: {s.get('status')}")
        time.sleep(10)
    else:
        raise RuntimeError('Instagram took too long processing the video')
    mid = http('POST', f'{G}/{ig_id}/media_publish', {'creation_id': cid})['id']
    link = None
    try: link = http('GET', f'{G}/{mid}?fields=permalink').get('permalink')
    except Exception: pass
    return mid, link


def main():
    if not os.path.exists('schedule.enc'):
        print('No schedule yet.'); return
    sched = decrypt(open('schedule.enc').read())
    posted = json.load(open('posted.json')) if os.path.exists('posted.json') else {}
    ig_id = sched.get('ig_user_id', '17841400984754910')
    now = datetime.now(timezone.utc); n = 0
    for it in sorted(sched.get('items', []), key=lambda i: i['post_at']):
        iid = it['id']; rec = posted.get(iid, {})
        if rec.get('media_id') or rec.get('skipped') or rec.get('tries', 0) >= 3: continue
        due = parse_time(it['post_at'])
        if due > now: continue
        if now - due > LATE_LIMIT:
            posted[iid] = {'skipped': 'more than 12h late', 'at': now.isoformat()}; continue
        if n >= MAX_PER_RUN: break
        try:
            mid, link = post_one(it, ig_id); n += 1
            posted[iid] = {'media_id': mid, 'permalink': link, 'at': datetime.now(timezone.utc).isoformat(), 'by': 'cloud'}
            print(f'Posted {iid} -> {link}')
        except Exception as e:
            rec['tries'] = rec.get('tries', 0) + 1; rec['error'] = str(e)[:300]; posted[iid] = rec
            print(f'FAILED {iid} (try {rec["tries"]}/3): {e}')
    with open('posted.json', 'w') as f: json.dump(posted, f, indent=1, sort_keys=True)
    print(f'{n} posted this run.')


if __name__ == '__main__':
    main()
