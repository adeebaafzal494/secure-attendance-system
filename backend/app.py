# app.py  -->  Website ke saare pages (routes) yahan hain
import datetime, sqlite3, secrets
from flask import Flask, render_template, request, session, redirect, abort
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db, init_db
from security import (SESSION_KEY, encrypt, decrypt, attendance_hash, is_record_valid,
                      log_action, role_required, csrf_token, check_csrf)

# Frontend (HTML + CSS) alag folder mein hai, Flask ko uska rasta batate hain
app = Flask(__name__,
            template_folder='../frontend/templates',
            static_folder='../frontend/static',
            static_url_path='/static')
app.secret_key = SESSION_KEY
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.jinja_env.globals['csrf_token'] = csrf_token
app.before_request(check_csrf)

@app.before_request
def force_password_change():
    # Admin ne password reset kiya ho to user pehle naya password banaye, phir kuch aur kare
    allowed = ('change_password', 'logout', 'static')
    if session.get('must_change') and request.endpoint not in allowed:
        return redirect('/change-password')

@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', message='You do not have permission to open this page.'), 403

@app.errorhandler(500)
def server_error(e):
    # Asal database error user ko nahi dikhate (inferential SQLi se bachao)
    return render_template('error.html', message='Something went wrong. Please try again.'), 500

@app.route('/')
def home():
    if session.get('role'):
        return redirect('/' + session['role'])
    return redirect('/login')

# ================= LOGIN (Authentication) =================
@app.route('/login', methods=['GET', 'POST'])
def login():
    message = ''
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        chosen_role = request.form.get('role', '')      # dropdown se chuna hua role
        con = get_db()
        user = con.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()  # parameterized
        now = datetime.datetime.now()

        if user and user['locked_until'] and datetime.datetime.fromisoformat(user['locked_until']) > now:
            message = 'Account locked for 5 minutes after 3 wrong attempts.'
        elif user and user['role'] == chosen_role and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            session['role'] = user['role']
            session['name'] = user['name']
            session['must_change'] = bool(user['must_change'])
            con.execute('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?', (user['id'],))
            log_action(con, 'LOGIN_SUCCESS', email)
            con.commit(); con.close()
            return redirect('/change-password' if session['must_change'] else '/' + user['role'])
        else:
            if user:
                fails = user['failed_attempts'] + 1
                lock = None
                if fails >= 3:
                    lock = (now + datetime.timedelta(minutes=5)).isoformat()
                    fails = 0
                con.execute('UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?', (fails, lock, user['id']))
            log_action(con, 'LOGIN_FAILED', email)
            message = 'Email or password is incorrect.'
        con.commit(); con.close()
    return render_template('login.html', message=message)

# ================= FORGOT PASSWORD (request admin ke paas jati hai) =================
@app.route('/forgot', methods=['GET', 'POST'])
def forgot():
    message = ''
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        con = get_db()
        user = con.execute('SELECT id, role FROM users WHERE email = ?', (email,)).fetchone()
        if user and user['role'] != 'admin':
            pending = con.execute("SELECT id FROM reset_requests WHERE user_id=? AND status='pending'",
                                  (user['id'],)).fetchone()
            if not pending:
                con.execute('INSERT INTO reset_requests(user_id) VALUES(?)', (user['id'],))
            log_action(con, 'RESET_REQUESTED', email)
            con.commit()
        con.close()
        # Har dafa same message: is se pata nahi chalta ke email system mein hai ya nahi
        message = 'If this email is registered, a reset request has been sent to the admin.'
    return render_template('forgot.html', message=message)

# ================= CHANGE PASSWORD (har logged-in user) =================
@app.route('/change-password', methods=['GET', 'POST'])
def change_password():
    if not session.get('user_id'):
        return redirect('/login')
    message, ok = '', False
    if request.method == 'POST':
        current = request.form.get('current', '')
        new = request.form.get('new', '')
        confirm = request.form.get('confirm', '')
        con = get_db()
        user = con.execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone()
        if not check_password_hash(user['password_hash'], current):
            message = 'Current password is incorrect.'
        elif len(new) < 8 or not any(c.isdigit() for c in new) or not any(c.isalpha() for c in new):
            message = 'New password must be at least 8 characters with letters and numbers.'
        elif new != confirm:
            message = 'New passwords do not match.'
        elif new == current:
            message = 'New password must be different from the current one.'
        else:
            con.execute('UPDATE users SET password_hash=?, must_change=0 WHERE id=?',
                        (generate_password_hash(new), user['id']))
            log_action(con, 'PASSWORD_CHANGED', user['email'])
            con.commit()
            session['must_change'] = False
            message, ok = 'Password changed successfully.', True
        con.close()
    return render_template('change_password.html', message=message, ok=ok)

@app.route('/logout')
def logout():
    con = get_db()
    log_action(con, 'LOGOUT')
    con.commit(); con.close()
    session.clear()
    return redirect('/login')

# ================= ADMIN PAGE =================
@app.route('/admin', methods=['GET', 'POST'])
@role_required('admin')
def admin():
    con = get_db()
    message = ''
    temp, temp_user = '', ''
    form = request.form
    try:
        if form.get('action') == 'add_user':
            if form['role'] not in ('teacher', 'student') or len(form['password']) < 8 or '@' not in form['email']:
                message = 'Check email, role and password (minimum 8 characters).'
            else:
                con.execute('INSERT INTO users(name, email, password_hash, role, phone_enc) VALUES(?,?,?,?,?)',
                            (form['name'].strip(), form['email'].strip().lower(),
                             generate_password_hash(form['password']), form['role'], encrypt(form['phone'])))
                log_action(con, 'USER_CREATED', form['email'] + ' as ' + form['role'])
                message = 'User added.'
        elif form.get('action') == 'add_course':
            con.execute('INSERT INTO courses(code, title, teacher_id) VALUES(?,?,?)',
                        (form['code'], form['title'], int(form['teacher'])))
            log_action(con, 'COURSE_CREATED', form['code'])
            message = 'Course added.'
        elif form.get('action') == 'enroll':
            con.execute('INSERT OR IGNORE INTO enrollments VALUES(?,?)', (int(form['student']), int(form['course'])))
            log_action(con, 'STUDENT_ENROLLED', 'student ' + form['student'] + ' in course ' + form['course'])
            message = 'Student enrolled.'
        elif form.get('action') == 'update_user':
            name, email = form['name'].strip(), form['email'].strip().lower()
            if not name or '@' not in email:
                message = 'Enter a valid name and email.'
            else:
                con.execute("UPDATE users SET name=?, email=? WHERE id=? AND role != 'admin'",
                            (name, email, int(form['user_id'])))
                log_action(con, 'USER_UPDATED', f"user {form['user_id']} -> {email}")
                message = 'User details updated.'
        elif form.get('action') == 'reset_password':
            target = con.execute("SELECT id, name, email FROM users WHERE id=? AND role != 'admin'",
                                 (int(form['user_id']),)).fetchone()
            if target:
                alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789'
                temp = ''.join(secrets.choice(alphabet) for _ in range(8)) + '7a'   # random temporary password
                temp_user = target['name']
                con.execute('UPDATE users SET password_hash=?, must_change=1, failed_attempts=0, locked_until=NULL WHERE id=?',
                            (generate_password_hash(temp), target['id']))
                con.execute("UPDATE reset_requests SET status='done' WHERE user_id=? AND status='pending'", (target['id'],))
                log_action(con, 'PASSWORD_RESET_BY_ADMIN', target['email'])
        con.commit()
    except sqlite3.IntegrityError:
        message = 'That email or course code already exists.'

    teachers = con.execute("SELECT id, name FROM users WHERE role='teacher'").fetchall()
    students = con.execute("SELECT * FROM users WHERE role='student'").fetchall()
    courses = con.execute('SELECT id, code FROM courses').fetchall()
    all_users = con.execute('''SELECT u.id, u.name, u.email, u.role, u.phone_enc,
        EXISTS(SELECT 1 FROM reset_requests r WHERE r.user_id = u.id AND r.status='pending') AS requested
        FROM users u WHERE u.role != 'admin' ORDER BY requested DESC, u.role, u.name''').fetchall()
    records = con.execute('''SELECT a.*, u.name FROM attendance a JOIN users u ON u.id = a.student_id
                             ORDER BY a.att_date DESC''').fetchall()
    checks = [(r, is_record_valid(r)) for r in records]
    logs = con.execute('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50').fetchall()
    con.close()
    return render_template('admin.html', message=message, teachers=teachers, students=students,
                           courses=courses, checks=checks, logs=logs, decrypt=decrypt,
                           all_users=all_users, temp=temp, temp_user=temp_user)

DONE_MESSAGES = {'updated': 'Record updated.', 'deleted': 'Record deleted.'}

# ================= TEACHER: UPDATE / DELETE a saved record =================
def own_record(con, record_id):
    # Record tabhi milega jab wo is teacher ke apne course ka ho
    return con.execute('''SELECT a.* FROM attendance a JOIN courses c ON c.id = a.course_id
                          WHERE a.id = ? AND c.teacher_id = ?''', (record_id, session['user_id'])).fetchone()

@app.route('/teacher/update', methods=['POST'])
@role_required('teacher')
def update_record():
    con = get_db()
    rec = own_record(con, int(request.form['record_id']))
    status = request.form.get('status')
    if not rec or status not in ('P', 'A', 'L'):
        abort(403)
    new_hash = attendance_hash(rec['course_id'], rec['student_id'], rec['att_date'], status, session['user_id'])
    con.execute('UPDATE attendance SET status=?, marked_by=?, record_hash=? WHERE id=?',
                (status, session['user_id'], new_hash, rec['id']))
    log_action(con, 'ATTENDANCE_MODIFIED', f"record {rec['id']}: {rec['status']} -> {status}")
    con.commit(); con.close()
    return redirect(f"/teacher?course={rec['course_id']}&date={rec['att_date']}&done=updated")

@app.route('/teacher/delete', methods=['POST'])
@role_required('teacher')
def delete_record():
    con = get_db()
    rec = own_record(con, int(request.form['record_id']))
    if not rec:
        abort(403)
    con.execute('DELETE FROM attendance WHERE id=?', (rec['id'],))
    log_action(con, 'ATTENDANCE_DELETED',
               f"record {rec['id']}: student {rec['student_id']}, {rec['att_date']}, was {rec['status']}")
    con.commit(); con.close()
    return redirect(f"/teacher?course={rec['course_id']}&date={rec['att_date']}&done=deleted")

# ================= TEACHER PAGE =================
@app.route('/teacher', methods=['GET', 'POST'])
@role_required('teacher')
def teacher():
    con = get_db()
    teacher_id = session['user_id']
    message = ''
    courses = con.execute('SELECT id, code, title FROM courses WHERE teacher_id=?', (teacher_id,)).fetchall()
    my_course_ids = [c['id'] for c in courses]

    course_id = int(request.values.get('course') or (my_course_ids[0] if courses else 0))
    date = request.values.get('date') or datetime.date.today().isoformat()
    try:
        datetime.date.fromisoformat(date)          # input validation
    except ValueError:
        abort(400)
    if course_id and course_id not in my_course_ids:   # sirf apna course
        abort(403)

    if request.method == 'POST':
        for key, status in request.form.items():
            if not key.startswith('s_') or status not in ('P', 'A', 'L'):
                continue
            student_id = int(key[2:])
            new_hash = attendance_hash(course_id, student_id, date, status, teacher_id)
            old = con.execute('SELECT status FROM attendance WHERE course_id=? AND student_id=? AND att_date=?',
                              (course_id, student_id, date)).fetchone()
            if old is None:
                con.execute('''INSERT INTO attendance(course_id, student_id, att_date, status, marked_by, record_hash)
                               VALUES(?,?,?,?,?,?)''', (course_id, student_id, date, status, teacher_id, new_hash))
                log_action(con, 'ATTENDANCE_MARKED', f'course {course_id}, student {student_id}, {date}: {status}')
            elif old['status'] != status:
                con.execute('''UPDATE attendance SET status=?, marked_by=?, record_hash=?
                               WHERE course_id=? AND student_id=? AND att_date=?''',
                            (status, teacher_id, new_hash, course_id, student_id, date))
                log_action(con, 'ATTENDANCE_MODIFIED',
                           f"course {course_id}, student {student_id}, {date}: {old['status']} -> {status}")
        con.commit()
        message = 'Attendance saved.'
    message = message or DONE_MESSAGES.get(request.args.get('done'), '')

    records = con.execute('''SELECT a.id, a.att_date, a.status, u.name FROM attendance a
        JOIN users u ON u.id = a.student_id WHERE a.course_id = ?
        ORDER BY a.att_date DESC, u.name''', (course_id,)).fetchall()
    students = con.execute('''SELECT u.id, u.name, a.status FROM enrollments e
        JOIN users u ON u.id = e.student_id
        LEFT JOIN attendance a ON a.student_id = u.id AND a.course_id = e.course_id AND a.att_date = ?
        WHERE e.course_id = ? ORDER BY u.name''', (date, course_id)).fetchall()
    con.close()
    return render_template('teacher.html', message=message, courses=courses,
                           course_id=course_id, date=date, students=students, records=records)

# ================= STUDENT PAGE =================
@app.route('/student')
@role_required('student')
def student():
    con = get_db(readonly=True)     # read-only: student kuch change nahi kar sakta
    rows = con.execute('''SELECT code, title, att_date, status FROM student_attendance_view
                          WHERE student_id = ? ORDER BY att_date DESC''', (session['user_id'],)).fetchall()
    con.close()
    summary = {}
    for r in rows:
        if r['code'] not in summary:
            summary[r['code']] = {'present': 0, 'total': 0}
        summary[r['code']]['total'] += 1
        if r['status'] == 'P':
            summary[r['code']]['present'] += 1
    return render_template('student.html', rows=rows, summary=summary)

if __name__ == '__main__':
    init_db()
    print('Website is running: open http://127.0.0.1:5000')
    print('Admin login: admin@uni.edu / Admin@123')
    app.run(debug=False)