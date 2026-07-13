import os
import sqlite3
import hashlib
from flask import Flask, render_template, request, redirect, url_for, session, jsonify

app = Flask(
    __name__,
    static_folder='studyoff',
    static_url_path='/static',
    template_folder='templates'
)
app.secret_key = os.urandom(24).hex()

DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('student', 'professor')),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()


init_db()


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


@app.route('/')
def landing():
    return render_template('index.html')


@app.route('/login', methods=['GET'])
def login():
    return render_template('login.html')


@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.form
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    role = data.get('role', '')

    if not email or not password or not role:
        return jsonify({'error': 'All fields are required'}), 400

    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE email = ? AND role = ?',
        (email, role)
    ).fetchone()
    conn.close()

    if not user or user['password'] != hash_password(password):
        return jsonify({'error': 'Invalid email or password'}), 401

    session['user_id'] = user['id']
    session['role'] = user['role']
    session['name'] = user['name']

    return jsonify({
        'success': True,
        'role': user['role'],
        'redirect': url_for('student_dashboard') if user['role'] == 'student' else url_for('professor_dashboard')
    })


@app.route('/api/register', methods=['POST'])
def api_register():
    data = request.form
    name = data.get('name', '').strip()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    role = data.get('role', '')

    if not name or not email or not password or not role:
        return jsonify({'error': 'All fields are required'}), 400

    if role not in ('student', 'professor'):
        return jsonify({'error': 'Invalid role'}), 400

    conn = get_db()
    existing = conn.execute(
        'SELECT id FROM users WHERE email = ?', (email,)
    ).fetchone()
    if existing:
        conn.close()
        return jsonify({'error': 'Email already registered'}), 409

    conn.execute(
        'INSERT INTO users (email, password, name, role) VALUES (?, ?, ?, ?)',
        (email, hash_password(password), name, role)
    )
    conn.commit()
    conn.close()

    return jsonify({'success': True, 'message': 'Registration successful. Please log in.'})


@app.route('/api/logout')
def api_logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard/student')
def student_dashboard():
    if session.get('role') != 'student':
        return redirect(url_for('login'))
    return render_template('student_dashboard.html', name=session.get('name', 'Student'))


@app.route('/dashboard/professor')
def professor_dashboard():
    if session.get('role') != 'professor':
        return redirect(url_for('login'))
    return render_template('professor_dashboard.html', name=session.get('name', 'Professor'))


@app.route('/dashboard')
def dashboard_redirect():
    role = session.get('role')
    if role == 'student':
        return redirect(url_for('student_dashboard'))
    elif role == 'professor':
        return redirect(url_for('professor_dashboard'))
    return redirect(url_for('login'))


if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)
