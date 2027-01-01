import datetime as dt
import json
import os
import re
import secrets
import time
import urllib.request
from functools import wraps
from urllib.parse import quote

import psycopg
from flask import Flask, Response, abort, g, jsonify, request, send_from_directory, session
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash

DATABASE_URL = os.environ['DATABASE_URL']
SUPABASE_URL = os.environ['SUPABASE_URL'].rstrip('/')
SUPABASE_KEY = os.environ['SUPABASE_SECRET_KEY']
ADMIN_PHONE = re.sub(r'\D', '', os.environ.get('ADMIN_PHONE', ''))

app = Flask(__name__, static_folder='static/bonsoir', static_url_path='/bonsoir-assets')
app.config.update(
    SECRET_KEY=os.environ['SECRET_KEY'],
    MAX_CONTENT_LENGTH=14 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=bool(os.environ.get('VERCEL')),
)


def db():
    if 'db' not in g:
        g.db = psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row, prepare_threshold=None)
    return g.db


@app.teardown_appcontext
def close_db(_):
    if 'db' in g:
        g.db.close()


def q(sql, *args):
    return db().execute(sql.replace('?', '%s'), args).fetchall()


def one(sql, *args):
    return db().execute(sql.replace('?', '%s'), args).fetchone()


def run(sql, *args):
    return db().execute(sql.replace('?', '%s'), args)


def clean_phone(value):
    return re.sub(r'\D', '', value or '')


def member_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not g.member:
            return jsonify(error='Connecte-toi pour continuer.'), 401
        return fn(*args, **kwargs)
    return wrapped


def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not g.member or not g.member['is_admin']:
            abort(404)
        return fn(*args, **kwargs)
    return wrapped


@app.before_request
def load_member():
    session.setdefault('csrf', secrets.token_hex(24))
    g.member = None
    uid = session.get('bonsoir_uid')
    if uid:
        g.member = one('SELECT id,name,age,phone,city,area,bio,is_admin,blocked FROM bonsoir_users WHERE id=?', uid)
        if not g.member or g.member['blocked']:
            session.clear()
            g.member = None
            session.setdefault('csrf', secrets.token_hex(24))
    if request.method == 'POST' and request.path.startswith('/api/'):
        token = request.headers.get('X-CSRFToken', '')
        if not secrets.compare_digest(token, session['csrf']):
            return jsonify(error='La page a expiré. Recharge-la et réessaie.'), 400


def public_member(row):
    return {
        'id': row['id'], 'name': row['name'], 'age': row['age'],
        'city': row['city'] or '', 'area': row['area'] or '', 'bio': row['bio'] or '',
        'online': int(row['last_seen'] or 0) > int(time.time()) - 120,
        'photos': [f"/bonsoir-photo/{quote(p['object_name'], safe='/')}" for p in row.get('photos', [])],
        'initial': (row['name'] or '?')[:1].upper(),
    }


def profile_with_photos(uid):
    row = one('SELECT id,name,age,city,area,bio,last_seen FROM bonsoir_users WHERE id=? AND blocked=0', uid)
    if not row:
        return None
    row['photos'] = q('SELECT object_name FROM bonsoir_photos WHERE user_id=? ORDER BY sort_order,id', uid)
    return public_member(row)


def storage(method, name, data=None, mime=None):
    headers = {'apikey': SUPABASE_KEY}
    if SUPABASE_KEY.startswith('eyJ'):
        headers['Authorization'] = 'Bearer ' + SUPABASE_KEY
    if mime:
        headers['Content-Type'] = mime
    url = f'{SUPABASE_URL}/storage/v1/object/photos/{quote(name, safe="/")}'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as result:
        return result.read()


@app.get('/')
def home():
    return app.send_static_file('index.html')


@app.get('/api/session')
def get_session():
    return jsonify(member=dict(g.member) if g.member else None, csrf=session['csrf'], vapidPublicKey=os.environ.get('VAPID_PUBLIC_KEY', ''))


@app.post('/api/register')
def register():
    form = request.form
    phone = clean_phone(form.get('phone'))
    try:
        age = int(form.get('age', '0'))
    except ValueError:
        age = 0
    name = (form.get('name') or '').strip()[:30]
    password = form.get('password') or ''
    if not 8 <= len(phone) <= 15 or not name or not 18 <= age <= 110 or len(password) < 8 or form.get('adult') != 'yes':
        return jsonify(error='Vérifie ton prénom, ton âge, ton numéro, ton mot de passe et la confirmation 18+.'), 400
    files = [f for f in request.files.getlist('photos') if f and f.filename]
    if len(files) > 6:
        return jsonify(error='Tu peux ajouter jusqu’à 6 photos.'), 400
    uploaded = []
    try:
        cur = run('''INSERT INTO bonsoir_users(phone,password,name,age,city,area,bio,is_admin,created_at,last_seen)
            VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id,name,age,phone,city,area,bio,is_admin,blocked''',
            phone, generate_password_hash(password), name, age, form.get('city', '')[:60],
            form.get('area', '')[:60], form.get('bio', '')[:500], int(phone == ADMIN_PHONE and bool(ADMIN_PHONE)), int(time.time()), int(time.time()))
        user = cur.fetchone()
    except psycopg.errors.UniqueViolation:
        return jsonify(error='Un compte existe déjà avec ce numéro.'), 409
    try:
        for index, file in enumerate(files):
            data = file.read()
            if len(data) > 2 * 1024 * 1024:
                raise ValueError('Chaque photo doit peser 2 Mo maximum.')
            ext = 'jpg' if data.startswith(b'\xff\xd8\xff') else 'png' if data.startswith(b'\x89PNG\r\n\x1a\n') else None
            if not ext:
                raise ValueError('Utilise des images JPG ou PNG.')
            object_name = f"bonsoir/{secrets.token_hex(12)}.{ext}"
            storage('POST', object_name, data, 'image/jpeg' if ext == 'jpg' else 'image/png')
            uploaded.append(object_name)
            run('INSERT INTO bonsoir_photos(user_id,object_name,sort_order,created_at) VALUES(?,?,?,?)', user['id'], object_name, index, int(time.time()))
    except Exception as exc:
        run('DELETE FROM bonsoir_users WHERE id=?', user['id'])
        for object_name in uploaded:
            try:
                storage('DELETE', object_name)
            except Exception:
                pass
        if isinstance(exc, ValueError):
            return jsonify(error=str(exc)), 400
        app.logger.exception('Bonsoir photo upload failed')
        return jsonify(error='Une photo n’a pas pu être enregistrée. Réessaie.'), 502
    session['bonsoir_uid'] = user['id']
    return jsonify(member=dict(user)), 201


@app.post('/api/login')
def login():
    data = request.get_json(silent=True) or {}
    phone = clean_phone(data.get('phone'))
    user = one('SELECT * FROM bonsoir_users WHERE phone=?', phone)
    if not user or user['blocked'] or not check_password_hash(user['password'], data.get('password') or ''):
        return jsonify(error='Numéro ou mot de passe incorrect.'), 401
    session['bonsoir_uid'] = user['id']
    run('UPDATE bonsoir_users SET last_seen=? WHERE id=?', int(time.time()), user['id'])
    return jsonify(member={k: user[k] for k in ('id','name','age','phone','city','area','bio','is_admin','blocked')})


@app.post('/api/logout')
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get('/api/profiles')
@member_required
def profiles():
    people = q('''SELECT id,name,age,city,area,bio,last_seen FROM bonsoir_users
        WHERE blocked=0 AND id<>? ORDER BY (last_seen>? ) DESC,id DESC LIMIT 72''',
        g.member['id'], int(time.time()) - 120)
    result = []
    for person in people:
        person['photos'] = q('SELECT object_name FROM bonsoir_photos WHERE user_id=? ORDER BY sort_order,id', person['id'])
        result.append(public_member(person))
    return jsonify(profiles=result)


@app.get('/api/profiles/<int:uid>')
@member_required
def profile(uid):
    person = profile_with_photos(uid)
    if not person:
        return jsonify(error='Profil indisponible.'), 404
    return jsonify(profile=person)


@app.get('/bonsoir-photo/<path:object_name>')
def photo(object_name):
    if not re.fullmatch(r'bonsoir/[0-9a-f]{24}\.(jpg|png)', object_name):
        abort(404)
    try:
        data = storage('GET', object_name)
    except Exception:
        abort(404)
    return Response(data, mimetype='image/jpeg' if object_name.endswith('.jpg') else 'image/png', headers={'Cache-Control': 'private, max-age=300'})


@app.post('/api/presence')
@member_required
def presence():
    now = int(time.time())
    run('UPDATE bonsoir_users SET last_seen=? WHERE id=?', now, g.member['id'])
    return jsonify(ok=True, last_seen=now)


@app.get('/api/invitations')
@member_required
def list_invitations():
    rows = q('''SELECT i.*,s.name AS sender_name,r.name AS recipient_name
        FROM bonsoir_invitations i JOIN bonsoir_users s ON s.id=i.sender_id
        JOIN bonsoir_users r ON r.id=i.recipient_id
        WHERE i.sender_id=? OR i.recipient_id=? ORDER BY i.created_at DESC LIMIT 100''', g.member['id'], g.member['id'])
    return jsonify(invitations=[dict(id=r['id'],fromName=r['sender_name'],toName=r['recipient_name'],
        date=r['meeting_date'].isoformat(),time=r['meeting_time'].strftime('%H:%M'),message=r['message'],status=r['status'],
        incoming=r['recipient_id']==g.member['id']) for r in rows])


@app.post('/api/invitations')
@member_required
def create_invitation():
    data = request.get_json(silent=True) or {}
    try:
        meeting_date = dt.date.fromisoformat(data.get('date', ''))
        meeting_time = dt.time.fromisoformat(data.get('time', ''))
        meeting = dt.datetime.combine(meeting_date, meeting_time)
        if meeting <= dt.datetime.now() or meeting > dt.datetime.now() + dt.timedelta(days=365):
            raise ValueError
    except ValueError:
        return jsonify(error='Choisis une date et une heure futures, dans l’année à venir.'), 400
    target = one('SELECT id FROM bonsoir_users WHERE id=? AND blocked=0', data.get('to_id'))
    message = (data.get('message') or '').strip()
    if not target or len(message) > 300:
        return jsonify(error='Profil ou message invalide.'), 400
    run('''INSERT INTO bonsoir_invitations(sender_id,recipient_id,meeting_date,meeting_time,message,created_at)
        VALUES(?,?,?,?,?,?)''', g.member['id'], target['id'], meeting_date, meeting_time, message, int(time.time()))
    return jsonify(ok=True), 201


@app.post('/api/invitations/<int:iid>/answer')
@member_required
def answer_invitation(iid):
    data = request.get_json(silent=True) or {}
    answer = data.get('status')
    if answer not in ('accepted', 'declined'):
        return jsonify(error='Réponse invalide.'), 400
    row = one('''UPDATE bonsoir_invitations SET status=?,responded_at=?
        WHERE id=? AND recipient_id=? AND status='pending' RETURNING id''', answer, int(time.time()), iid, g.member['id'])
    if not row:
        return jsonify(error='Cette invitation n’est plus en attente.'), 409
    return jsonify(ok=True)


@app.get('/api/admin/members')
@admin_required
def admin_members():
    rows = q('SELECT id,name,age,phone,city,area,blocked,created_at FROM bonsoir_users ORDER BY id DESC LIMIT 300')
    return jsonify(members=[dict(r) for r in rows])


@app.post('/api/admin/members/<int:uid>/block')
@admin_required
def admin_block(uid):
    run('UPDATE bonsoir_users SET blocked=NOT blocked WHERE id=? AND is_admin=0', uid)
    return jsonify(ok=True)


@app.delete('/api/admin/members/<int:uid>')
@admin_required
def admin_delete(uid):
    if uid == g.member['id']:
        return jsonify(error='Tu ne peux pas supprimer ton propre compte admin.'), 400
    photos = q('SELECT object_name FROM bonsoir_photos WHERE user_id=?', uid)
    run('DELETE FROM bonsoir_users WHERE id=? AND is_admin=0', uid)
    for item in photos:
        try:
            storage('DELETE', item['object_name'])
        except Exception:
            app.logger.warning('Bonsoir profile photo cleanup failed')
    return jsonify(ok=True)


@app.get('/sw.js')
def service_worker():
    js = """self.addEventListener('push',e=>{let d={};try{d=e.data?e.data.json():{}}catch(x){};e.waitUntil(self.registration.showNotification(d.title||'Bonsoir',{body:d.body||'Tu as une nouvelle notification.',data:{url:d.url||'/#profiles'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.openWindow(e.notification.data.url||'/#profiles'))});"""
    return Response(js, mimetype='text/javascript', headers={'Service-Worker-Allowed': '/'})

