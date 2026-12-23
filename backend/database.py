# database.py  -->  Database banana aur connect karna
import sqlite3, os
from werkzeug.security import generate_password_hash

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'attendance.db')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')),
  phone_enc TEXT,
  failed_attempts INTEGER DEFAULT 0,
  locked_until TEXT,
  must_change INTEGER DEFAULT 0);

CREATE TABLE IF NOT EXISTS courses(
  id INTEGER PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  teacher_id INTEGER NOT NULL REFERENCES users(id));

CREATE TABLE IF NOT EXISTS enrollments(
  student_id INTEGER REFERENCES users(id),
  course_id INTEGER REFERENCES courses(id),
  PRIMARY KEY(student_id, course_id));

CREATE TABLE IF NOT EXISTS attendance(
  id INTEGER PRIMARY KEY,
  course_id INTEGER NOT NULL REFERENCES courses(id),
  student_id INTEGER NOT NULL REFERENCES users(id),
  att_date TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('P','A','L')),
  marked_by INTEGER NOT NULL,
  record_hash TEXT NOT NULL,
  UNIQUE(course_id, student_id, att_date));

CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY,
  user_id INTEGER,
  action TEXT NOT NULL,
  details TEXT,
  ip TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);

-- Password reset requests (user admin se madad maangta hai)
CREATE TABLE IF NOT EXISTS reset_requests(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  status TEXT DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);

-- VIEW: student sirf ye columns dekh sakta hai
CREATE VIEW IF NOT EXISTS student_attendance_view AS
  SELECT a.student_id, c.code, c.title, a.att_date, a.status
  FROM attendance a JOIN courses c ON c.id = a.course_id;

-- TRIGGERS: audit logs ko koi edit ya delete nahi kar sakta
CREATE TRIGGER IF NOT EXISTS no_log_update BEFORE UPDATE ON audit_logs
  BEGIN SELECT RAISE(ABORT, 'Audit logs are read-only'); END;
CREATE TRIGGER IF NOT EXISTS no_log_delete BEFORE DELETE ON audit_logs
  BEGIN SELECT RAISE(ABORT, 'Audit logs are read-only'); END;
'''

def get_db(readonly=False):
    # Least privilege: jis page ko sirf parhna hai, us ko read-only connection milta hai
    if readonly:
        con = sqlite3.connect(f'file:{DB_FILE}?mode=ro', uri=True)
    else:
        con = sqlite3.connect(DB_FILE)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys = ON')
    return con

def init_db():
    con = get_db()
    con.executescript(SCHEMA)
    # Purane database mein naya column add karna (agar pehle se na ho)
    columns = [r['name'] for r in con.execute('PRAGMA table_info(users)')]
    if 'must_change' not in columns:
        con.execute('ALTER TABLE users ADD COLUMN must_change INTEGER DEFAULT 0')
    admin = con.execute("SELECT id FROM users WHERE role='admin'").fetchone()
    if not admin:
        con.execute('INSERT INTO users(name, email, password_hash, role) VALUES(?,?,?,?)',
                    ('Admin', 'admin@uni.edu', generate_password_hash('Admin@123'), 'admin'))
    con.commit()
    con.close()