from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from module1_messages import SecureMessageModule
from module2_credentials import SecureCredentialModule
from module3_auth import AuthRetrievalModule
from database import DatabaseManager
from Crypto.Random import get_random_bytes
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)
db = DatabaseManager()

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

# --- REGISTRATION FLOW ---
@app.route('/api/register/step1', methods=['POST'])
def register_step1():
    """Stores initial user details in session and mocks sending SMS OTP."""
    data = request.json
    username = data.get('username')
    dob = data.get('dob')
    email = data.get('email')
    master_password = data.get('master_password')
    mobile = data.get('mobile')
    
    if not all([username, dob, email, master_password, mobile]):
        return jsonify({'success': False, 'error': 'All fields are required.'})
    
    # Store registration state temporarily in session
    session['reg_temp'] = {
        'username': username,
        'dob': dob,
        'email': email,
        'master_password': master_password,
        'mobile': mobile,
        'mock_otp': '123456' # In production, this integrates with Twilio/AWS SNS
    }
    
    # Returning success means the frontend can prompt the user for the OTP sent to 'mobile'
    return jsonify({
        'success': True, 
        'message': f'Mock OTP 123456 sent to {mobile}'
    })

@app.route('/api/register/step2', methods=['POST'])
def register_step2():
    """Verifies SMS OTP and generates TOTP secret/QR code, finalizing user creation."""
    reg_temp = session.get('reg_temp')
    if not reg_temp:
        return jsonify({'success': False, 'error': 'Registration session expired.'})
        
    user_otp = request.json.get('otp')
    if user_otp != reg_temp['mock_otp']:
        return jsonify({'success': False, 'error': 'Invalid SMS OTP.'})
        
    # Generate cryptographic assets
    master_salt = get_random_bytes(16)
    hashed_pwd = AuthRetrievalModule.hash_master_password(reg_temp['master_password'])
    totp_secret = AuthRetrievalModule.generate_totp_secret()
    
    user_id = db.create_user(
        reg_temp['username'], reg_temp['dob'], reg_temp['email'], 
        reg_temp['mobile'], hashed_pwd, totp_secret, master_salt
    )
    
    if not user_id:
        return jsonify({'success': False, 'error': 'Username already exists.'})
        
    # Clear temp registration state
    session.pop('reg_temp', None)
        
    uri = AuthRetrievalModule.get_totp_uri(totp_secret, reg_temp['username'])
    qr_b64 = AuthRetrievalModule.generate_qr_code_base64(uri)
    
    return jsonify({
        'success': True,
        'qr_code': qr_b64,
        'totp_secret': totp_secret,
        'message': 'Account created! Please configure your Authenticator app.'
    })


# --- LOGIN FLOW ---
@app.route('/api/login/step1', methods=['POST'])
def login_step1():
    """Verifies Username, DOB, and Master Password."""
    data = request.json
    username = data.get('username')
    dob = data.get('dob')
    master_password = data.get('master_password')
    
    user = db.get_user_by_login(username, dob)
    if not user:
        return jsonify({'success': False, 'error': 'Invalid username or DOB.'})
        
    if not AuthRetrievalModule.verify_master_password(master_password, user['argon2_hash']):
        return jsonify({'success': False, 'error': 'Invalid Master Password.'})
        
    # Store pre-auth state in session
    session['pre_auth_user'] = {
        'id': user['id'],
        'username': user['username'],
        'totp_secret': user['totp_secret']
    }
    
    return jsonify({'success': True})

@app.route('/api/login/step2', methods=['POST'])
def login_step2():
    """Verifies TOTP from Authenticator app and finalizes login."""
    pre_user = session.get('pre_auth_user')
    if not pre_user:
        return jsonify({'success': False, 'error': 'Login session expired.'})
        
    totp = request.json.get('totp')
    if not AuthRetrievalModule.verify_totp(pre_user['totp_secret'], totp):
        return jsonify({'success': False, 'error': 'Invalid Authenticator Code.'})
        
    # Establish fully authenticated session
    session['user_id'] = pre_user['id']
    session['username'] = pre_user['username']
    session.pop('pre_auth_user', None)
    
    return jsonify({'success': True})

@app.route('/api/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('index'))
    messages = db.get_messages(session['user_id'])
    credentials = db.get_credentials(session['user_id'])
    return render_template('dashboard.html', username=session['username'], messages=messages, credentials=credentials)

# --- Module 1 API: Messages ---
@app.route('/api/message', methods=['POST'])
def add_message():
    if 'user_id' not in session: return jsonify({'error': 'Unauthorized'}), 401
    data = request.json
    title = data.get('title')
    content = data.get('content')
    mp = data.get('master_password')
    
    user = db.get_user_by_login(session['username'], request.json.get('dob', ''))
    if not user: # We need DOB to refetch full user data for master_salt
        # Just grab the user object by finding any with that username since username is unique
        import sqlite3
        with sqlite3.connect("secure_vault.db") as conn:
            c = conn.cursor()
            c.execute('SELECT * FROM users WHERE username = ?', (session['username'],))
            row = c.fetchone()
            user = {'master_salt': row[7]} if row else None
            
    key = AuthRetrievalModule.derive_encryption_key(mp, user['master_salt'])
    
    try:
        nonce, ciphertext, mac = SecureMessageModule.encrypt_message(key, content)
        db.store_message(session['user_id'], title, nonce, ciphertext, mac)
        return jsonify({'success': True, 'message': 'Message stored securely'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/message/<int:msg_id>', methods=['POST'])
def get_message(msg_id):
    if 'user_id' not in session: return jsonify({'error': 'Unauthorized'}), 401
    mp = request.json.get('master_password')
    
    import sqlite3
    with sqlite3.connect("secure_vault.db") as conn:
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE username = ?', (session['username'],))
        row = c.fetchone()
        user = {'master_salt': row[7]} if row else None
        
    msg = db.get_message(msg_id, session['user_id'])
    if not msg: return jsonify({'success': False, 'error': 'Message not found'})
    
    key = AuthRetrievalModule.derive_encryption_key(mp, user['master_salt'])
    try:
        plaintext = SecureMessageModule.decrypt_message(key, msg['nonce'], msg['ciphertext'], msg['mac'])
        return jsonify({'success': True, 'content': plaintext})
    except ValueError:
        return jsonify({'success': False, 'error': 'Authentication/Decryption failed.'})

# --- Module 2 API: Credentials ---
@app.route('/api/credential', methods=['POST'])
def add_credential():
    if 'user_id' not in session: return jsonify({'error': 'Unauthorized'}), 401
    data = request.json
    website = data.get('website')
    login_user = data.get('login_username')
    password = data.get('password')
    mp = data.get('master_password')
    
    import sqlite3
    with sqlite3.connect("secure_vault.db") as conn:
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE username = ?', (session['username'],))
        row = c.fetchone()
        user = {'master_salt': row[7]} if row else None
        
    key = AuthRetrievalModule.derive_encryption_key(mp, user['master_salt'])
    
    try:
        shares = SecureCredentialModule.split_encryption_key(key)
        nonce, ciphertext, mac = SecureCredentialModule.encrypt_credential(key, password)
        db.store_credential(session['user_id'], website, login_user, nonce, ciphertext, mac, shares)
        return jsonify({'success': True, 'message': 'Credential stored securely with secret sharing'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/credential/<int:cred_id>', methods=['POST'])
def get_credential(cred_id):
    if 'user_id' not in session: return jsonify({'error': 'Unauthorized'}), 401
    mp = request.json.get('master_password')
    
    import sqlite3
    with sqlite3.connect("secure_vault.db") as conn:
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE username = ?', (session['username'],))
        row = c.fetchone()
        user = {'master_salt': row[7]} if row else None
        
    cred = db.get_credential(cred_id, session['user_id'])
    if not cred: return jsonify({'success': False, 'error': 'Credential not found'})
    
    attempted_key = AuthRetrievalModule.derive_encryption_key(mp, user['master_salt'])
    shares = db.get_shares(cred_id, limit=2)
    reconstructed_key = SecureCredentialModule.reconstruct_encryption_key(shares)
    
    if attempted_key != reconstructed_key:
        return jsonify({'success': False, 'error': 'Invalid Master Password / Reconstruction Failed'})
        
    try:
        plaintext = SecureCredentialModule.decrypt_credential(reconstructed_key, cred['nonce'], cred['ciphertext'], cred['mac'])
        return jsonify({'success': True, 'password': plaintext})
    except ValueError:
        return jsonify({'success': False, 'error': 'Authentication/Decryption failed.'})

if __name__ == '__main__':
    app.run(debug=True, port=5001)
