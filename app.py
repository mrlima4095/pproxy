#!/usr/bin/python3
# -*- coding: utf-8 -*-
# |
import socket
import hashlib
import hmac
import re
import secrets
import threading
import os, uuid, time
import psycopg
from flask import Flask, Response, request, session, redirect, render_template, url_for, jsonify
from flask_cors import CORS

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'segredo_super_seguro')
CORS(app)

DATABASE_URL = os.environ.get('DATABASE_URL')
connections = {}
db_lock = threading.Lock()


def get_db():
    return psycopg.connect(DATABASE_URL)


def init_db():
    with db_lock:
        with get_db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000)
    return salt + '$' + digest.hex()


def verify_password(password, stored):
    try:
        salt, _ = stored.split('$', 1)
        return hmac.compare_digest(hash_password(password, salt), stored)
    except (ValueError, AttributeError):
        return False


def valid_username(username):
    return isinstance(username, str) and bool(re.fullmatch(r'[A-Za-z0-9_.-]{2,32}', username))


def register_user(username, password):
    if not valid_username(username):
        return 'Use 2-32 letters, numbers, . _ or -'
    if not isinstance(password, str) or len(password) < 4:
        return 'Password must be at least 4 characters'

    with db_lock:
        with get_db() as conn:
            try:
                conn.execute('INSERT INTO users (username, password_hash) VALUES (%s, %s)',
                             (username, hash_password(password)))
                return None
            except psycopg.errors.UniqueViolation:
                return 'Username already exists'


def user_exists(username):
    with db_lock:
        with get_db() as conn:
            row = conn.execute('SELECT 1 FROM users WHERE username = %s', (username,)).fetchone()
    return row is not None


def check_user(username, password):
    with db_lock:
        with get_db() as conn:
            row = conn.execute('SELECT password_hash FROM users WHERE username = %s', (username,)).fetchone()
    if row is None:
        return False
    return verify_password(password, row[0])


def change_password(username, current_password, new_password):
    if not check_user(username, current_password):
        return 'Current password is incorrect'
    if not isinstance(new_password, str) or len(new_password) < 4:
        return 'New password must be at least 4 characters'

    with db_lock:
        with get_db() as conn:
            conn.execute('UPDATE users SET password_hash = %s WHERE username = %s',
                         (hash_password(new_password), username))
    return None


def device_connections(username):
    return [{'id': conn_id, 'addr': data['addr'], 'in_use': data['in_use']}
            for conn_id, data in connections.items()
            if data['username'] == username and not data.get('disconnected', False)]


def handle_client(conn, addr):
    try:
        print(f'[TCP] New connection from {addr}')
        conn.sendall(b'Password: ')
        username = conn.recv(1024).decode().strip()

        if not user_exists(username):
            print(f'[TCP] Rejected webproxy username: {username!r} | IP: {addr}')
            conn.sendall(b'Access denied.\n')
            return

        conn_id = str(uuid.uuid4())[:8]

        connections[conn_id] = {'conn': conn, 'addr': addr, 'username': username,
                                'buffer': '', 'in_use': False, 'disconnected': False}

        print(f'[TCP] Authenticated. ID: {conn_id} | IP: {addr} | Username: {username}')
        conn.sendall(f'Connected. Your ID is {conn_id}\n'.encode())

        conn.settimeout(0.5)

        while True:
            try:
                data = conn.recv(1024)
                if not data: break

                msg = data.decode()
                print(f'[TCP] GET {conn_id}: {msg.strip()}')
                connections[conn_id]['buffer'] += msg
            except socket.timeout: continue
    except Exception as e: print(f'[TCP] Error on {addr}: {e}')
    finally:
        print(f'[TCP] Connection finished from {addr}')
        for k, v in connections.items():
            if v['conn'] == conn:
                print(f'[TCP] Mark {k} as disconnected')
                v['disconnected'] = True
                v['in_use'] = False
        conn.close()


def start_tcp_server(host='0.0.0.0', port=4096):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(31522)
    print(f'[TCP] Server listening on {host}:{port}')

    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


# WebProxy
# |
@app.route('/cli/')
def webproxy():
    return render_template('login.html')


@app.route('/cli/register', methods=['GET', 'POST'])
def register():
    errors = []
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        error = register_user(username, password)
        if error:
            errors.append(error)
        else:
            session['username'] = username
            return redirect(url_for('devices'))
    return render_template('register.html', errors=errors)


@app.route('/cli/login', methods=['POST'])
def login():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')

    if not check_user(username, password):
        return render_template('login.html', errors=['Invalid username or password'])

    session['username'] = username
    return redirect(url_for('devices'))


@app.route('/cli/devices')
def devices():
    if 'username' not in session:
        return redirect('/cli/')
    return render_template('devices.html', username=session['username'],
                           devices=device_connections(session['username']))


@app.route('/cli/devices.json')
def devices_json():
    if 'username' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    return jsonify({'devices': device_connections(session['username'])})


@app.route('/cli/password', methods=['GET', 'POST'])
def change_password_page():
    if 'username' not in session:
        return redirect('/cli/')
    errors = []
    updated = False
    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        if new_password != confirm_password:
            errors.append('New passwords do not match')
        else:
            error = change_password(session['username'], current_password, new_password)
            if error:
                errors.append(error)
            else:
                updated = True
    return render_template('password.html', username=session['username'], errors=errors, updated=updated)


@app.route('/cli/select', methods=['POST'])
def select_device():
    if 'username' not in session:
        return redirect('/cli/')
    conn_id = request.form.get('conn_id', '').strip()
    conn_data = connections.get(conn_id)
    if not conn_data or conn_data['username'] != session['username'] or conn_data.get('disconnected', False):
        return redirect(url_for('devices'))
    conn_data['in_use'] = True
    session['conn_id'] = conn_id
    return redirect(url_for('terminal'))


# | (Proxy Page)
@app.route('/cli/terminal')
def terminal():
    if 'conn_id' not in session or 'username' not in session:
        return redirect('/cli/')
    conn_data = connections.get(session['conn_id'])
    if not conn_data or conn_data['username'] != session['username'] or conn_data.get('disconnected', False):
        session.pop('conn_id', None)
        return redirect(url_for('devices'))
    return render_template('terminal.html')
# |
# | (Write API)
@app.route('/cli/send', methods=['POST'])
def send_command():
    if 'conn_id' not in session or 'username' not in session: return 'Unauthorized', 401

    conn_id = session['conn_id']
    data = request.json
    command = data.get('command', '')

    conn_data = connections.get(conn_id)
    if not conn_data or conn_data['username'] != session['username']: return 'Invalid session', 400
    if conn_data.get('disconnected', False): return 'Connection closed', 400

    try:
        conn_data['conn'].sendall((command + '\n').encode())
        print(f"[FLASK] Payload '{command}' forwarded for {conn_id}")
        return 'Sent', 200
    except Exception as e:
        print(f"[FLASK] Forwarding error: {e}")
        return f'Error: {e}', 500
# | (Read API)
@app.route('/cli/receive')
def receive_data():
    if 'conn_id' not in session or 'username' not in session: return 'Unauthorized', 401

    conn_id = session['conn_id']
    conn_data = connections.get(conn_id)

    if not conn_data or conn_data['username'] != session['username'] or conn_data.get('disconnected', False):
        return jsonify({'output': '', 'redirect': '/cli/devices'})

    start = time.time()
    while time.time() - start < 25:
        output = conn_data['buffer']
        if output:
            conn_data['buffer'] = ''
            return jsonify({'output': output})
        time.sleep(0.2)

    return jsonify({'output': ''})
# | (Get ID of current session)
@app.route('/cli/session')
def get_session():
    if 'conn_id' not in session or 'username' not in session: return jsonify({"active": False}), 401

    conn_id = session['conn_id']
    conn_data = connections.get(conn_id)
    if not conn_data or conn_data['username'] != session['username'] or conn_data.get('disconnected', False):
        return jsonify({"active": False}), 400

    return jsonify({"active": True, "id": conn_id})
# | (Leave session)
@app.route('/cli/disconnect', methods=['POST'])
def disconnect():
    conn_id = session.get('conn_id')
    if conn_id:
        conn_data = connections.get(conn_id)
        if conn_data:
            conn_data['in_use'] = False
            conn_data['disconnected'] = False

        session.pop('conn_id', None)
    return 'OK', 200

@app.route('/cli/logout', methods=['POST'])
def logout():
    disconnect()
    session.pop('username', None)
    return redirect('/cli/')

# Reader API
# | (JSON)
@app.route("/api/json", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def info_json(): return jsonify({ "address": request.headers.get('X-Forwarded-For', request.remote_addr), "port": request.environ.get('REMOTE_PORT'), "agent": request.headers.get('User-Agent'), "method": request.method, })
# | (Read IP Address API)
@app.route("/api/ip")
def ip_only(): return Response(request.headers.get('X-Forwarded-For', request.remote_addr), mimetype='text/plain')
# | (Read User-Agent API)
@app.route("/api/ua")
def user_agent_only(): return Response(request.headers.get('User-Agent'), mimetype='text/plain')
# | (Read Request Headers)
@app.route("/api/headers")
def headers_plaintext():
    headers = ""
    for key, value in request.headers.items():
        headers += f"{key}: {value}\n"
    return Response(headers, mimetype='text/plain')
# | (Debugging POST API)
@app.route("/api/post", methods=["POST"])
def post():
    client_ip = request.remote_addr
    client_port = request.environ.get("REMOTE_PORT")

    body = request.get_data(as_text=True)

    print("=" * 40)
    print(f"📥 Connection from: {client_ip}:{client_port}")
    print(f"📡 Path: {request.path}")
    print(f"📦 Headers: {dict(request.headers)}")
    print(f"📝 Payload:\n{body}")
    print("=" * 40)

    return f"POST received with sucess!\nContent: {body}\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

if __name__ == '__main__':
    if not DATABASE_URL:
        raise RuntimeError('DATABASE_URL is required')
    init_db()
    threading.Thread(target=start_tcp_server, daemon=True).start()
    app.run(host='127.0.0.1', port=10141, debug=False, use_reloader=False)
