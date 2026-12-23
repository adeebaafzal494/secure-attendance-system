# security.py  -->  Saari security wali cheezein yahan hain
import os, hmac, hashlib, secrets
from functools import wraps
from flask import session, request, abort
from cryptography.fernet import Fernet
from database import get_db

FOLDER = os.path.dirname(os.path.abspath(__file__))

def load_key(filename, make_new):
    # Secret keys alag files mein rakhi jaati hain, code mein nahi
    path = os.path.join(FOLDER, filename)
    if not os.path.exists(path):
        with open(path, 'wb') as f:
            f.write(make_new())
    with open(path, 'rb') as f:
        return f.read()

AES = Fernet(load_key('aes.key', Fernet.generate_key))                # AES encryption key
HMAC_KEY = load_key('hmac.key', lambda: secrets.token_bytes(32))      # integrity hash key
SESSION_KEY = load_key('session.key', lambda: secrets.token_bytes(32))

# ---------- 1. CRYPTOGRAPHY: AES encryption ----------
def encrypt(text):
    return AES.encrypt(text.encode()).decode() if text else ''

def decrypt(text):
    try:
        return AES.decrypt(text.encode()).decode() if text else ''
    except Exception:
        return '(cannot read)'

# ---------- 2. INTEGRITY: attendance record ka hash ----------
def attendance_hash(course_id, student_id, date, status, marked_by):
    data = f'{course_id}|{student_id}|{date}|{status}|{marked_by}'
    return hmac.new(HMAC_KEY, data.encode(), hashlib.sha256).hexdigest()

def is_record_valid(row):
    expected = attendance_hash(row['course_id'], row['student_id'], row['att_date'],
                               row['status'], row['marked_by'])
    return hmac.compare_digest(row['record_hash'], expected)

# ---------- 3. AUDIT LOG ----------
def log_action(con, action, details=''):
    con.execute('INSERT INTO audit_logs(user_id, action, details, ip) VALUES(?,?,?,?)',
                (session.get('user_id'), action, details, request.remote_addr))

# ---------- 4. AUTHORIZATION: RBAC ----------
def role_required(role):
    def decorator(page_function):
        @wraps(page_function)
        def wrapper(*args, **kwargs):
            if session.get('role') != role:
                con = get_db()
                log_action(con, 'UNAUTHORIZED_ACCESS', request.path)
                con.commit(); con.close()
                abort(403)
            return page_function(*args, **kwargs)
        return wrapper
    return decorator

# ---------- 5. CSRF protection ----------
def csrf_token():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(16)
    return session['csrf']

def check_csrf():
    if request.method == 'POST':
        if not hmac.compare_digest(session.get('csrf', ''), request.form.get('csrf', '')):
            abort(400)