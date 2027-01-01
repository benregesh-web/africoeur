import os, re, json, base64, secrets, time, datetime as dt, urllib.request
from functools import wraps
from urllib.parse import quote
import psycopg
from psycopg.rows import dict_row
from flask import Flask, g, request, session, redirect, url_for, render_template, flash, abort, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
try:
    from pywebpush import webpush, WebPushException
except ImportError:
    webpush = WebPushException = None

DATABASE_URL = os.environ['DATABASE_URL']
SUPABASE_URL = os.environ['SUPABASE_URL'].rstrip('/')
SUPABASE_KEY = os.environ['SUPABASE_SECRET_KEY']

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ['SECRET_KEY'], MAX_CONTENT_LENGTH=16*1024*1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  SESSION_COOKIE_SECURE=bool(os.environ.get('VERCEL')),
                  VAPID_PUBLIC_KEY=os.environ.get('VAPID_PUBLIC_KEY', ''))
VAPID_PRIVATE_KEY = os.environ.get('VAPID_PRIVATE_KEY', '')
VAPID_SUBJECT = os.environ.get('VAPID_SUBJECT', 'mailto:admin@africoeur.com')

def storage(method, name, data=None, mime=None):
    headers = {'apikey': SUPABASE_KEY}
    if SUPABASE_KEY.startswith('eyJ'): headers['Authorization'] = 'Bearer ' + SUPABASE_KEY
    if mime: headers['Content-Type'] = mime
    req = urllib.request.Request(f'{SUPABASE_URL}/storage/v1/object/photos/{name}', data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as r: return r.read()

def delete_storage(name):
    if name and re.fullmatch(r'[0-9a-f]{24}\.(jpg|png)', name):
        try: storage('DELETE', name)
        except Exception: app.logger.warning('Could not delete private profile image')

def push_user(uid, title, body, target='/invitations'):
    if not (webpush and VAPID_PRIVATE_KEY): return
    subs = q('SELECT id,subscription FROM push_subscriptions WHERE user_id=?', uid)
    payload = json.dumps({'title': title, 'body': body, 'url': target}, ensure_ascii=False)
    for sub in subs:
        try:
            webpush(subscription_info=json.loads(sub['subscription']), data=payload,
                    vapid_private_key=VAPID_PRIVATE_KEY, vapid_claims={'sub': VAPID_SUBJECT})
        except Exception as exc:
            status = getattr(getattr(exc, 'response', None), 'status_code', None)
            if status in (404, 410): run('DELETE FROM push_subscriptions WHERE id=?', sub['id'])
            else: app.logger.warning('Push delivery failed for subscription %s', sub['id'])

@app.context_processor
def site_context():
    return {'vapid_public_key': app.config['VAPID_PUBLIC_KEY']}

def db():
    if 'db' not in g:
        g.db = psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row, prepare_threshold=None)
    return g.db

@app.teardown_appcontext
def close(_):
    if 'db' in g: g.db.close()

def q(sql, *a): return db().execute(sql.replace('?', '%s'), a).fetchall()
def one(sql, *a): return db().execute(sql.replace('?', '%s'), a).fetchone()
def run(sql, *a): return db().execute(sql.replace('?', '%s'), a)
def settings(): return {r['k']: r['v'] for r in q('SELECT * FROM settings')}
def age(birth):
    b = dt.date.fromisoformat(birth); t = dt.date.today()
    return t.year - b.year - ((t.month, t.day) < (b.month, b.day))
def phone_clean(p): return re.sub(r'\D', '', p or '')
app.jinja_env.filters['age'] = age
app.jinja_env.filters['datetime_date'] = lambda value: dt.datetime.fromtimestamp(int(value)).date().isoformat()
PAYS = ['Côte d’Ivoire', 'Sénégal', 'Cameroun', 'Bénin', 'Ghana', 'Togo', 'Mali', 'Burkina Faso', 'Guinée', 'France', 'Autre']
INTENTIONS = ['Relation sérieuse', 'Construire à deux', 'Une belle histoire']
AGES = {'18-25': (18, 25), '26-35': (26, 35), '36-45': (36, 45), '46+': (46, 100)}
app.jinja_env.globals.update(PAYS=PAYS, INTENTIONS=INTENTIONS, AGES=AGES)

def ensure_admin():
    phone = re.sub(r'\D', '', os.environ.get('ADMIN_PHONE', '')); pw = os.environ.get('ADMIN_PASSWORD', '')
    if len(phone) >= 8 and len(pw) >= 12 and not one('SELECT 1 FROM users WHERE is_admin=1'):
        run('''INSERT INTO users(phone,password,name,birth,sex,seeks,verified,approved,is_admin)
            VALUES(?,?,'Admin','1990-01-01','H','F',1,1,1) ON CONFLICT DO NOTHING''', phone, generate_password_hash(pw))

@app.before_request
def load():
    session.setdefault('csrf', secrets.token_hex(16))
    token = request.form.get('csrf', '') or request.headers.get('X-CSRFToken', '')
    if request.method == 'POST' and not secrets.compare_digest(token, session['csrf']):
        abort(400)
    g.user = one('SELECT * FROM users WHERE id=?', session.get('uid', 0))
    if g.user and (g.user['blocked'] or session.get('pw') != g.user['password'][-16:]):
        session.clear(); g.user = None; return redirect(url_for('login'))

def login_as(u):
    session.clear(); session['uid'] = u['id']; session['pw'] = u['password'][-16:]

def member(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user: return redirect(url_for('login'))
        if not g.user['verified']: return redirect(url_for('verify'))
        if not g.user['approved']: return redirect(url_for('profile'))
        return f(*a, **k)
    return w

def admin_only(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user or not g.user['is_admin']: abort(404)
        return f(*a, **k)
    return w

def new_code(uid):
    old = one('SELECT * FROM codes WHERE user_id=?', uid)
    if old and old['expires'] > time.time() and old['tries'] < 5: return
    run('''INSERT INTO codes VALUES(?,?,?,0) ON CONFLICT (user_id)
        DO UPDATE SET code=excluded.code, expires=excluded.expires, tries=0''', uid, f'{secrets.randbelow(10**6):06d}', int(time.time()) + 86400)

def check_code(uid, code):
    r = one('SELECT * FROM codes WHERE user_id=?', uid)
    if not r or r['expires'] < time.time() or r['tries'] >= 5: return False
    if not secrets.compare_digest(r['code'].encode(), code.strip().encode()):
        run('UPDATE codes SET tries=tries+1 WHERE user_id=?', uid); return False
    run('DELETE FROM codes WHERE user_id=?', uid); return True

@app.route('/')
def home(): return render_template('home.html')

@app.route('/inscription', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        f = request.form; phone = phone_clean(f.get('phone'))
        try: years = age(f.get('birth', ''))
        except ValueError: years = 0
        err = None
        if not 8 <= len(phone) <= 15: err = 'Numéro invalide.'
        elif not f.get('name', '').strip(): err = 'Indiquez votre prénom.'
        elif not 18 <= years <= 100 or not f.get('adult'): err = 'Le site est réservé aux 18 ans et plus.'
        elif len(f.get('password', '')) < 8: err = 'Mot de passe : 8 caractères au moins.'
        elif f.get('sex') not in ('F', 'H') or f.get('seeks') not in ('F', 'H'): err = 'Complétez le formulaire.'
        elif one('SELECT 1 FROM users WHERE phone=?', phone): err = 'Ce numéro a déjà un compte.'
        if err: flash(err)
        else:
            run('INSERT INTO users(phone,password,name,birth,sex,seeks) VALUES(?,?,?,?,?,?)', phone,
                generate_password_hash(f['password']), f['name'].strip()[:30], f['birth'], f['sex'], f['seeks'])
            u = one('SELECT * FROM users WHERE phone=?', phone); login_as(u); new_code(u['id'])
            return redirect(url_for('verify'))
    return render_template('register.html')

@app.route('/verification', methods=['GET', 'POST'])
def verify():
    if not g.user: return redirect(url_for('login'))
    if g.user['verified']: return redirect(url_for('profile'))
    if request.method == 'POST':
        if check_code(g.user['id'], request.form.get('code', '')):
            run('UPDATE users SET verified=1 WHERE id=?', g.user['id']); return redirect(url_for('profile'))
        flash('Code incorrect ou expiré.')
    new_code(g.user['id'])
    return render_template('verify.html')

@app.route('/connexion', methods=['GET', 'POST'])
def login():
    ensure_admin()
    if request.method == 'POST':
        phone = phone_clean(request.form.get('phone'))
        n = one('SELECT COUNT(*) n FROM fails WHERE phone=? AND at>?', phone, int(time.time()) - 900)['n']
        u = one('SELECT * FROM users WHERE phone=?', phone)
        if n >= 5: flash('Trop d’essais. Réessayez dans 15 minutes.')
        elif u and not u['blocked'] and check_password_hash(u['password'], request.form.get('password', '')):
            login_as(u); return redirect(url_for('admin' if u['is_admin'] else 'discover'))
        else:
            run('INSERT INTO fails VALUES(?,?)', phone, int(time.time())); flash('Numéro ou mot de passe incorrect.')
    return render_template('login.html')

@app.post('/deconnexion')
def logout():
    session.clear(); return redirect(url_for('home'))

@app.route('/code-oublie', methods=['GET', 'POST'])
def forgot():
    if request.method == 'POST':
        f = request.form
        u = one('SELECT * FROM users WHERE phone=? AND is_admin=0', phone_clean(f.get('phone')))
        if f.get('action') == 'ask':
            if u: new_code(u['id'])
            flash('Si ce numéro a un compte, vous recevrez un code sur WhatsApp.')
        elif len(f.get('password', '')) < 8: flash('Mot de passe : 8 caractères au moins.')
        elif u and check_code(u['id'], f.get('code', '')):
            run('UPDATE users SET password=?, verified=1 WHERE id=?', generate_password_hash(f['password']), u['id'])
            flash('Mot de passe changé. Connectez-vous.'); return redirect(url_for('login'))
        else: flash('Code incorrect ou expiré.')
    return render_template('forgot.html')

def save_image_file(f):
    if not f or not f.filename: return None
    head = f.stream.read(12); f.stream.seek(0)
    ext = 'jpg' if head[:3] == b'\xff\xd8\xff' else 'png' if head[:8] == b'\x89PNG\r\n\x1a\n' else None
    data=f.read()
    if not ext or len(data) > 2*1024*1024:
        flash('Photos JPG ou PNG de 2 Mo maximum.'); return None
    name = f'{secrets.token_hex(12)}.{ext}'
    storage('POST', name, data, 'image/jpeg' if ext == 'jpg' else 'image/png'); return name

def save_image(field):
    return save_image_file(request.files.get(field))

@app.route('/profil', methods=['GET', 'POST'])
def profile():
    if not g.user: return redirect(url_for('login'))
    if not g.user['verified']: return redirect(url_for('verify'))
    if request.method == 'POST':
        gallery_files=[f for f in request.files.getlist('photos') if f and f.filename]
        existing_gallery=q('SELECT object_name FROM profile_photos WHERE user_id=? ORDER BY sort_order,id',g.user['id'])
        if len(existing_gallery)+len(gallery_files)>6:
            flash('Ajoutez jusqu’à 6 photos de profil au total.')
            for f in gallery_files: f.close()
            return redirect(url_for('profile'))
        photo, selfie = save_image('photo'), save_image('selfie')
        gallery_names=[save_image_file(f) for f in gallery_files]
        gallery_names=[name for name in gallery_names if name]
        f = request.form
        run('UPDATE users SET commune=?, quartier=?, bio=?, country=?, intent=?, interests=? WHERE id=?', f.get('commune', '')[:40],
            f.get('quartier', '')[:60], f.get('bio', '')[:500], f.get('country') if f.get('country') in PAYS else PAYS[0],
            f.get('intent') if f.get('intent') in INTENTIONS else '', f.get('interests', '')[:120], g.user['id'])
        if gallery_names:
            for name in gallery_names:
                run('INSERT INTO profile_photos(user_id,object_name,sort_order,created_at) VALUES(?,?,?,?)',
                    g.user['id'],name,len(existing_gallery),int(time.time()))
                existing_gallery.append({'object_name':name})
        if photo or selfie or gallery_names:  # toute nouvelle image repasse en validation
            run('UPDATE users SET photo=?, selfie=?, approved=? WHERE id=?', photo or g.user['photo'],
                selfie or g.user['selfie'], g.user['is_admin'], g.user['id'])
        flash('Profil enregistré.'); return redirect(url_for('profile'))
    gallery=q('SELECT object_name FROM profile_photos WHERE user_id=? ORDER BY sort_order,id',g.user['id'])
    return render_template('profile.html', s=settings(), gallery=gallery)

@app.route('/photo/<name>')
def photo(name):
    u = g.user
    if not u: abort(404)
    if not re.fullmatch(r'[0-9a-f]{24}\.(jpg|png)', name): abort(404)
    allowed=(name==u['photo'] or name==u['selfie'] or one('SELECT 1 FROM profile_photos WHERE user_id=? AND object_name=?',u['id'],name))
    public=one('SELECT 1 FROM users u WHERE u.approved=1 AND u.blocked=0 AND (u.photo=? OR EXISTS(SELECT 1 FROM profile_photos p WHERE p.user_id=u.id AND p.object_name=?))',name,name)
    if not u['is_admin'] and not allowed and not public: abort(404)
    return Response(storage('GET', name), mimetype='image/jpeg' if name.endswith('jpg') else 'image/png',
                    headers={'Cache-Control': 'private, no-store'})

VISIBLE = '''approved=1 AND blocked=0 AND is_admin=0 AND id NOT IN
 (SELECT b FROM blocks WHERE a=%(me)s UNION SELECT a FROM blocks WHERE b=%(me)s)'''

def other(uid):
    u = db().execute(f'SELECT * FROM users WHERE id=%(id)s AND {VISIBLE}', {'id': uid, 'me': g.user['id']}).fetchone()
    if not u or uid == g.user['id'] or u['sex'] != g.user['seeks'] or u['seeks'] != g.user['sex']: abort(404)
    return u

def matched(uid):
    return one('SELECT 1 FROM likes x JOIN likes y ON x.a=y.b AND x.b=y.a WHERE x.a=? AND x.b=?', g.user['id'], uid)

@app.route('/profils')
@member
def discover():
    commune = request.args.get('commune', '').strip(); country = request.args.get('country', '')
    tranche = request.args.get('age', '')
    people = db().execute(f'''SELECT * FROM users WHERE {VISIBLE} AND sex=%(s)s AND seeks=%(mine)s AND id!=%(me)s
        AND id NOT IN (SELECT b FROM likes WHERE a=%(me)s) AND (%(c)s::text='' OR commune ILIKE %(c)s::text)
        AND (%(p)s::text='' OR country=%(p)s::text) ORDER BY premium_until>%(now)s DESC, id DESC''',
        {'me': g.user['id'], 's': g.user['seeks'], 'mine': g.user['sex'], 'c': commune, 'p': country, 'now': int(time.time())}).fetchall()
    if tranche in AGES:
        lo, hi = AGES[tranche]; people = [u for u in people if lo <= age(u['birth']) <= hi]
    now=int(time.time())
    return render_template('discover.html', people=people[:48], commune=commune, country=country, tranche=tranche, now=now)

@app.route('/personne/<int:uid>')
@member
def person(uid):
    u=other(uid)
    photos=[u['photo']]+[r['object_name'] for r in q('SELECT object_name FROM profile_photos WHERE user_id=? ORDER BY sort_order,id',uid)]
    related=db().execute(f'''SELECT * FROM users WHERE {VISIBLE} AND id!=%(uid)s AND sex=%(s)s AND seeks=%(mine)s
        ORDER BY (last_seen>%(now)s-120) DESC,premium_until>%(now)s DESC,id DESC LIMIT 12''',
        {'me':g.user['id'],'uid':uid,'s':g.user['seeks'],'mine':g.user['sex'],'now':int(time.time())}).fetchall()
    return render_template('person.html',u=u,photos=photos,related=related,now=int(time.time()))

@app.route('/inviter/<int:uid>',methods=['POST'])
@member
def invite(uid):
    u=other(uid);f=request.form
    try:
        meeting_date=dt.date.fromisoformat(f.get('meeting_date',''))
        meeting_time=dt.time.fromisoformat(f.get('meeting_time',''))
        planned=dt.datetime.combine(meeting_date,meeting_time)
        if planned<=dt.datetime.now() or planned>dt.datetime.now()+dt.timedelta(days=365): raise ValueError
    except ValueError:
        flash('Choisissez une date et une heure futures, dans l’année à venir.');return redirect(url_for('person',uid=uid))
    if len(f.get('message',''))>300:
        flash('Le message doit faire 300 caractères maximum.');return redirect(url_for('person',uid=uid))
    invite=one('''INSERT INTO invitations(sender_id,recipient_id,meeting_date,meeting_time,message,created_at)
        VALUES(?,?,?,?,?,?) RETURNING id''',g.user['id'],uid,meeting_date,meeting_time,f.get('message','').strip(),int(time.time()))
    push_user(uid,'Nouvelle invitation',f'{g.user["name"]} vous propose un rendez-vous le {meeting_date:%d/%m/%Y} à {meeting_time:%H:%M}.',url_for('invitations'))
    flash('Invitation envoyée. La personne recevra une notification si elle a activé les notifications.')
    return redirect(url_for('person',uid=uid))

@app.route('/invitations',methods=['GET','POST'])
@member
def invitations():
    if request.method=='POST':
        invite_id=request.form.get('invite_id',type=int);answer=request.form.get('answer')
        if answer not in ('accepted','declined'):abort(400)
        invite=one('''UPDATE invitations SET status=?,responded_at=? WHERE id=? AND recipient_id=? AND status='pending'
            RETURNING sender_id,meeting_date,meeting_time''',answer,int(time.time()),invite_id,g.user['id'])
        if invite:
            label='acceptée' if answer=='accepted' else 'refusée'
            push_user(invite['sender_id'],f'Invitation {label}',f'{g.user["name"]} a répondu à votre invitation.',url_for('invitations'))
            flash(f'Invitation {label}.')
        else: flash('Cette invitation n’est plus en attente.')
        return redirect(url_for('invitations'))
    received=q('''SELECT i.*,u.name sender_name,u.commune sender_city,u.quartier sender_area FROM invitations i
        JOIN users u ON u.id=i.sender_id WHERE i.recipient_id=? ORDER BY i.created_at DESC LIMIT 100''',g.user['id'])
    sent=q('''SELECT i.*,u.name recipient_name,u.commune recipient_city,u.quartier recipient_area FROM invitations i
        JOIN users u ON u.id=i.recipient_id WHERE i.sender_id=? ORDER BY i.created_at DESC LIMIT 100''',g.user['id'])
    return render_template('invitations.html',received=received,sent=sent)

@app.get('/api/presence')
@member
def update_presence():
    now=int(time.time());run('UPDATE users SET last_seen=? WHERE id=?',now,g.user['id'])
    return {'ok':True,'last_seen':now}

@app.get('/api/notifications/key')
@member
def notification_key():
    if not app.config['VAPID_PUBLIC_KEY']:return {'error':'Notifications non configurées.'},503
    return {'publicKey':app.config['VAPID_PUBLIC_KEY']}

@app.post('/api/notifications/subscribe')
@member
def notification_subscribe():
    sub=request.get_json(silent=True) or {}
    token=request.headers.get('X-CSRFToken','')
    if not secrets.compare_digest(token,session['csrf']):abort(400)
    if not isinstance(sub.get('endpoint'),str) or not isinstance(sub.get('keys'),dict):return {'error':'Abonnement invalide.'},400
    run('''INSERT INTO push_subscriptions(user_id,endpoint,subscription,updated_at) VALUES(?,?,?,?)
        ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,subscription=excluded.subscription,updated_at=excluded.updated_at''',
        g.user['id'],sub['endpoint'],json.dumps(sub),int(time.time()))
    return {'ok':True}

@app.post('/api/notifications/unsubscribe')
@member
def notification_unsubscribe():
    data=request.get_json(silent=True) or {}
    if not secrets.compare_digest(request.headers.get('X-CSRFToken',''),session['csrf']):abort(400)
    if isinstance(data.get('endpoint'),str):run('DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?',g.user['id'],data['endpoint'])
    return {'ok':True}

ICONS = {192: 'iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAAClklEQVR42u3cwU1rMRBA0ZcR/YQmQgu0GFqgCkpixwJBJByi8cycu/0SxvaJnx/6cLpezoe0WlgCASSABJAAkgASQAJIAEkACSABJIAkgASQABJAEkACSAAJIAEkASSABJAAkgASQAJIAEkACSABJIAkgASQABJAAkgCSAAJIAEkASSABJAAkgASQAJIAEkACSABJIAkgHRXTy1n9fr+8ds/vb08dx06pdP1cm6P5tE7mjg0QDn79197mTg0QPl07tnLxKFdorfT89evlji0E2j3Fb99HiQO7QSq8Xm98fUThwao0hL/OEri0ADVW9xvYyUODVDVZf0aMXFogNS8Gm9hpV90e7+UBT0m7hEmgBw/NafvBFJfQMOPnxKL4AQSQAJIALkATVwKJ5AAEkACSABJAAkgASSADv8fz1I4gQSQABJAnv0WwQmkYYCGH0L7T98JpO6Axh5CfjOVof5T9gjTDECjDqFCkw3LapqDHmHtDZWbYFhiUztm/qHxTr84VvdTERbdROa+xjcwVH0KYQM0/QeJdQ010O8n0fQAVHAz2jx5wwfatwpQpY1pdusPFwvfHkBe7AEaYKil7PCSTA9ANAPUd9t638nCR58egDbdwgnvg+EKIoB2NDREbXgVogcgT0yAumzttPtWOB7oAcg2A1Tf0EyX4apLD0DJuz75mRheuekByH0coIII6AEIBYCSDDEH0LoJegBal0EPQOs+6AFo3RA9AAmgpEPI8QPQuiF6AFo3RM/R8u9EywkkgASQBJAAEkACSAJIAAkgASQBJIAEkACSABJAAkgASQAJIAEkgASQBJAAEkACSAJIAAkgASQBJIAEkACSABJAAkgACSAJIAEkgASQBJAAEkACSAJIj+kTxxPCQru2BxMAAAAASUVORK5CYII=',
         512: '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'}

@app.route('/icone-<int:n>.png')
def app_icon(n):
    if n not in ICONS: abort(404)
    return Response(base64.b64decode(ICONS[n]), mimetype='image/png')

@app.route('/manifest.webmanifest')
def manifest():
    icons = [{'src': f'/icone-{n}.png', 'sizes': f'{n}x{n}', 'type': 'image/png', 'purpose': p} for n in ICONS for p in ('any', 'maskable')]
    return Response(json.dumps({'name': 'AfriCœur', 'short_name': 'AfriCœur', 'start_url': '/', 'display': 'standalone',
        'background_color': '#fffaf5', 'theme_color': '#a8452f', 'lang': 'fr', 'icons': icons}), mimetype='application/manifest+json')

# aucune mise en cache : les donnees des membres ne restent pas sur le telephone
@app.route('/sw.js')
def service_worker():
    js = """self.addEventListener('fetch',e=>{if(e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>new Response('Pas de connexion internet.',{headers:{'Content-Type':'text/plain; charset=utf-8'}})))});
self.addEventListener('push',e=>{let d={};try{d=e.data?e.data.json():{}}catch(x){};e.waitUntil(self.registration.showNotification(d.title||'AfriCœur',{body:d.body||'Vous avez une nouvelle notification.',icon:'/icone-192.png',badge:'/icone-192.png',data:{url:d.url||'/invitations'},tag:'africoeur-'+(d.url||'notification')}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const target=new URL(e.notification.data.url||'/invitations',self.location.origin).href;e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{for(const c of list){if(c.url.startsWith(self.location.origin)&&'focus'in c){c.navigate(target);return c.focus()}}return clients.openWindow(target)}))});"""
    return Response(js, mimetype='text/javascript')

@app.route('/regles')
def rules(): return render_template('rules.html')

@app.post('/aimer/<int:uid>')
@member
def like(uid):
    other(uid); run('INSERT INTO likes VALUES(?,?) ON CONFLICT DO NOTHING', g.user['id'], uid)
    if matched(uid): flash('C’est un match !'); return redirect(url_for('chat', uid=uid))
    return redirect(url_for('discover'))

@app.route('/matchs')
@member
def matches():
    people = db().execute(f'''SELECT * FROM users WHERE {VISIBLE} AND id IN
        (SELECT x.b FROM likes x JOIN likes y ON x.a=y.b AND x.b=y.a WHERE x.a=%(me)s)''', {'me': g.user['id']}).fetchall()
    return render_template('matches.html', people=people)

@app.route('/messages/<int:uid>', methods=['GET', 'POST'])
@member
def chat(uid):
    u = other(uid)
    if not matched(uid): abort(404)
    locked = settings()['paid_messages'] == '1' and g.user['premium_until'] < time.time()
    if request.method == 'POST':
        body = request.form.get('body', '').strip()[:1000]
        if body and not locked: run('INSERT INTO messages(a,b,body,at) VALUES(?,?,?,?)', g.user['id'], uid, body, int(time.time()))
        return redirect(url_for('chat', uid=uid))
    msgs = [] if locked else q('SELECT * FROM messages WHERE (a=? AND b=?) OR (a=? AND b=?) ORDER BY id', g.user['id'], uid, uid, g.user['id'])
    return render_template('chat.html', u=u, msgs=msgs, locked=locked)

@app.get('/api/messages/<int:uid>')
@member
def recent_messages(uid):
    other(uid)
    if not matched(uid): abort(404)
    if settings()['paid_messages'] == '1' and g.user['premium_until'] < time.time(): abort(403)
    after = request.args.get('after', 0, type=int)
    msgs = q('''SELECT id,a,b,body,at FROM messages
        WHERE id>? AND ((a=? AND b=?) OR (a=? AND b=?)) ORDER BY id LIMIT 100''',
        max(0, after), g.user['id'], uid, uid, g.user['id'])
    return Response(json.dumps(msgs, ensure_ascii=False), mimetype='application/json',
                    headers={'Cache-Control': 'no-store'})

@app.post('/api/messages/<int:uid>')
@member
def send_message(uid):
    u = other(uid)
    if not matched(uid): abort(404)
    if settings()['paid_messages'] == '1' and g.user['premium_until'] < time.time(): abort(403)
    body = (request.get_json(silent=True) or {}).get('body', '').strip()[:1000]
    if not body: return {'error': 'Écris un message avant de l’envoyer.'}, 400
    msg = one('INSERT INTO messages(a,b,body,at) VALUES(?,?,?,?) RETURNING id,a,b,body,at',
              g.user['id'], uid, body, int(time.time()))
    return Response(json.dumps(msg, ensure_ascii=False), mimetype='application/json',
                    headers={'Cache-Control': 'no-store'})

@app.post('/signaler/<int:uid>')
@member
def report(uid):
    other(uid)
    run('INSERT INTO reports(a,b,reason,at) VALUES(?,?,?,?)', g.user['id'], uid, request.form.get('reason', '')[:300], int(time.time()))
    run('INSERT INTO blocks VALUES(?,?) ON CONFLICT DO NOTHING', g.user['id'], uid)
    flash('Profil signalé et bloqué.'); return redirect(url_for('discover'))

@app.route('/admin', methods=['GET', 'POST'])
@admin_only
def admin():
    if request.method == 'POST':
        f = request.form; act = f.get('action'); uid = f.get('uid', type=int)
        if act == 'prices':
            for k in ('p1', 'p7', 'p30'):
                if f.get(k, '').isdigit(): run('UPDATE settings SET v=? WHERE k=?', f[k], k)
            run("UPDATE settings SET v=? WHERE k='paid_messages'", '1' if f.get('paid_messages') else '0')
        elif act == 'approve': run("UPDATE users SET approved=1 WHERE id=? AND verified=1 AND photo<>'' AND selfie<>''", uid)
        elif act == 'block': run('UPDATE users SET blocked=1-blocked WHERE id=? AND is_admin=0', uid)
        elif act == 'delete':
            target=one('SELECT id,photo,selfie FROM users WHERE id=? AND is_admin=0',uid)
            if target:
                images=[target['photo'],target['selfie']]+[r['object_name'] for r in q('SELECT object_name FROM profile_photos WHERE user_id=?',uid)]
                run('DELETE FROM likes WHERE a=? OR b=?',uid,uid)
                run('DELETE FROM blocks WHERE a=? OR b=?',uid,uid)
                run('DELETE FROM messages WHERE a=? OR b=?',uid,uid)
                run('DELETE FROM reports WHERE a=? OR b=?',uid,uid)
                run('DELETE FROM codes WHERE user_id=?',uid)
                run('DELETE FROM users WHERE id=?',uid)
                for name in images: delete_storage(name)
                flash('Compte et photos supprimés.')
        elif act == 'code': new_code(uid)
        elif act in ('d1', 'd7', 'd30'):
            u = one('SELECT premium_until FROM users WHERE id=?', uid)
            if u: run('UPDATE users SET premium_until=? WHERE id=?', max(u['premium_until'], int(time.time())) + int(act[1:]) * 86400, uid)
        flash('Fait.'); return redirect(url_for('admin'))
    now = int(time.time())
    users = q('''SELECT u.*, c.code, (SELECT COUNT(*) FROM reports r WHERE r.b=u.id) n FROM users u
        LEFT JOIN codes c ON c.user_id=u.id AND c.expires>? AND c.tries<5 WHERE is_admin=0
        ORDER BY c.code IS NULL, approved, n DESC, id DESC''', now)
    gallery_rows=q('SELECT user_id,object_name FROM profile_photos ORDER BY sort_order,id')
    galleries={}
    for row in gallery_rows:galleries.setdefault(row['user_id'],[]).append(row['object_name'])
    reports = q('SELECT r.*, u.name, u.phone FROM reports r JOIN users u ON u.id=r.b ORDER BY r.id DESC LIMIT 50')
    def wa(u):
        p = u['phone']
        if len(p) == 10: p = '225' + p
        return f'https://wa.me/{p}?text=' + quote(f"AfriCœur : votre code est {u['code']}. Ne le partagez avec personne.")
    return render_template('admin.html', users=users, reports=reports, galleries=galleries, s=settings(), wa=wa, now=now)

