from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
import json, os, csv, datetime, joblib, pandas as pd, re
from urllib.parse import urlparse
import numpy as np
from collections import Counter

# Optional dependencies: QR scanning needs OpenCV (and optionally PyZBar/ZBar).
try:
    import cv2  # type: ignore
except Exception:
    cv2 = None

try:
    from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
except Exception:
    zbar_decode = None
from flask import send_from_directory
import random
import werkzeug
from flask import Flask, request, jsonify, render_template
import subprocess
from hover import start_monitor_thread
import pyperclip, re, pandas as pd, numpy as np, joblib
from urllib.parse import urlparse
from collections import Counter
import os
import dns.resolver
from whois_lookup import get_whois_info
from flask import Flask, render_template, request, jsonify
import whois



app = Flask(__name__, template_folder='../templates', static_folder='../static')
app.secret_key = 'supersecretkey'

# === Email Configuration ===
app.config['MAIL_SERVER'] = 'smtp.example.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USERNAME'] = 'your_username@example.com'
app.config['MAIL_PASSWORD'] = 'your_password'
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False
mail = Mail(app)

@app.route("/send-email")
def send_email():
    msg = Message('Hello from Flask-Mail',
                  sender='your_username@example.com',
                  recipients=['recipient@example.com'])
    msg.body = 'This is a test email sent from a Flask application using Flask-Mail.'
    mail.send(msg)
    return "Email sent!"

# === File paths ===
USERS_FILE = 'users.json'
USAGE_LOG = 'logs/feature_usage.csv'
os.makedirs('logs', exist_ok=True)
os.makedirs('static/uploads', exist_ok=True)

# === Model ===
model = joblib.load("phishing_rf_model.pkl")

# === Feature Extractor ===
def calculate_entropy(string):
    probs = [n / len(string) for n in Counter(string).values()]
    return -sum(p * np.log2(p) for p in probs)

def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.hostname or ''
    path = parsed.path or ''
    query = parsed.query or ''
    domain = hostname.lower()
    trusted_domains = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'twitter.com', 'linkedin.com', 'wikipedia.org', 'microsoft.com']
    features = {
        'url_length': len(url),
        'hostname_length': len(hostname),
        'path_length': len(path),
        'query_length': len(query),
        'count_dots': url.count('.'),
        'count_www': url.count('www'),
        'count_at': url.count('@'),
        'count_question': url.count('?'),
        'count_percent': url.count('%'),
        'count_hyphen': url.count('-'),
        'count_equal': url.count('='),
        'count_slash': url.count('/'),
        'count_digits': sum(c.isdigit() for c in url),
        'count_letters': sum(c.isalpha() for c in url),
        'has_ip': 1 if re.match(r'\d+\.\d+\.\d+\.\d+', hostname) else 0,
        'uses_https': 1 if parsed.scheme == 'https' else 0,
        'suspicious_keywords': 1 if re.search(r'login|verify|secure|bank|account|update', url.lower()) else 0,
        'url_entropy': calculate_entropy(url),
        'is_trusted_domain': 1 if any(td in domain for td in trusted_domains) else 0
    }
    for i in range(50, 60):
        features[f'feature_{i}'] = (len(url) * (i + 3)) % 11
    return pd.DataFrame([features])

def load_users():
    if not os.path.exists(USERS_FILE):
        with open(USERS_FILE, 'w') as f:
            json.dump({}, f)
    with open(USERS_FILE, 'r') as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=4)

def log_feature_usage(username, feature):
    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with open(USAGE_LOG, 'a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([now, username, feature])

def read_user_history(username):
    return ["Logged in", "Checked URL", "Checked File", "Scanned QR Code"]

def extract_url_from_qr(image_path):
    if cv2 is None:
        return None

    image = cv2.imread(image_path)
    if image is None:
        return None

    if zbar_decode is not None:
        try:
            decoded_objects = zbar_decode(image)
            for obj in decoded_objects:
                data = obj.data.decode('utf-8')
                if data.startswith("http"):
                    return data
        except Exception:
            pass

    # Fallback (doesn't require ZBar): OpenCV QRCodeDetector.
    try:
        detector = cv2.QRCodeDetector()
        data, _, _ = detector.detectAndDecode(image)
        if data and data.startswith("http"):
            return data
    except Exception:
        pass
    return None

def load_trusted_domains(file_path="expanded_trusted_domains.csv"):
    if os.path.exists(file_path):
        df = pd.read_csv(file_path)
        return df.iloc[:, 0].dropna().astype(str).str.lower().tolist()
    return ['google.com', 'youtube.com', 'facebook.com', 'amazon.com']

trusted_domains = load_trusted_domains()

def calculate_entropy(string):
    probs = [n / len(string) for n in Counter(string).values()]
    return -sum(p * np.log2(p) for p in probs)

def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.hostname or ''
    path = parsed.path or ''
    query = parsed.query or ''
    domain = hostname.lower()

    features = {
        'url_length': len(url),
        'hostname_length': len(hostname),
        'path_length': len(path),
        'query_length': len(query),
        'count_dots': url.count('.'),
        'count_www': url.count('www'),
        'count_at': url.count('@'),
        'count_question': url.count('?'),
        'count_percent': url.count('%'),
        'count_hyphen': url.count('-'),
        'count_equal': url.count('='),
        'count_slash': url.count('/'),
        'count_digits': sum(c.isdigit() for c in url),
        'count_letters': sum(c.isalpha() for c in url),
        'has_ip': 1 if re.match(r'\d+\.\d+\.\d+\.\d+', hostname) else 0,
        'uses_https': 1 if parsed.scheme == 'https' else 0,
        'suspicious_keywords': 1 if re.search(r'login|verify|secure|bank|account|update', url.lower()) else 0,
        'url_entropy': calculate_entropy(url),
        'is_trusted_domain': 1 if any(td in domain for td in trusted_domains) else 0
    }

    for i in range(50, 60):
        features[f'feature_{i}'] = (len(url) * (i + 3)) % 11

    return pd.DataFrame([features])

last_url = ""

@app.route('/hover_detection')
def hover_detection():
    return render_template('hover_detection.html')

@app.route('/check_clipboard')
def check_clipboard():
    global last_url
    text = pyperclip.paste()
    url_match = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text)

    if url_match:
        url = url_match[0]
        if url != last_url:
            last_url = url
            features = extract_features(url)
            prediction = model.predict(features)[0]
            label = "🔴 Phishing" if prediction == 1 else "🟢 Legitimate"
            return jsonify({"url": url, "result": label})

    return jsonify({"url": "", "result": ""})

@app.route('/')
def splash():
    return render_template('splash.html')

@app.route('/login')
def login():
    return render_template('login.html')

@app.route('/auth', methods=['POST'])
def auth():
    identifier = request.form['username']
    password = request.form['password']
    users = load_users()
    for uname, info in users.items():
        if identifier == uname or identifier == info['email']:
            if check_password_hash(info['password'], password):
                session['user'] = uname
                return redirect('/home') if info.get("first_login", True) else redirect('/dashboard')
    return render_template('login.html', error="Invalid credentials")

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        confirm = request.form['confirm_password']
        phone = request.form.get('phone', '')
        users = load_users()
        if username in users:
            flash("❌ Username already exists.")
            return redirect('/signup')
        if password != confirm:
            flash("❌ Passwords do not match.")
            return redirect('/signup')
        users[username] = {
            'email': email,
            'password': generate_password_hash(password),
            'phone': phone,
            'first_login': True
        }
        save_users(users)
        return render_template('success.html')
    return render_template('signup.html')

@app.route('/upgrade')
def upgrade():
    return render_template('upgrade.html')

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        users = load_users()
        for user, data in users.items():
            if data['email'] == email:
                msg = Message("CyberGuardian Reset Link", sender=app.config['MAIL_USERNAME'], recipients=[email])
                msg.body = f"Hi {user}, reset your password here:\nhttp://localhost:5000/reset-password"
                mail.send(msg)
                flash("Reset link sent to your email.")
                return redirect('/forgot-password')
        flash("Email not registered.")
        return redirect('/forgot-password')
    return render_template("forgot_password.html")

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        new_pass = request.form['new_password']
        confirm_pass = request.form['confirm_password']
        users = load_users()
        if username in users:
            if users[username]['email'] == email:
                if new_pass == confirm_pass:
                    users[username]['password'] = generate_password_hash(new_pass)
                    save_users(users)
                    flash("✅ Password reset successful! You can now log in.")
                    return redirect('/')
                else:
                    flash("❌ Passwords do not match.")
            else:
                flash("❌ Email does not match the username.")
        else:
            flash("❌ Username not found.")
        return redirect('/reset-password')
    return render_template("reset_password.html")

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/')

@app.route('/home')
def home():
    if 'user' in session:
        users = load_users()
        users[session['user']]['first_login'] = False
        save_users(users)
        return render_template('home.html')
    return redirect('/')

@app.route('/dashboard', methods=['POST', 'GET'])
def dashboard():
    if 'user' in session:
        return render_template('dashboard.html', username=session['user'])
    return redirect('/')

@app.route('/whois')
def whois_page():
    return render_template('whois.html')

@app.route('/whois', methods=['GET', 'POST'])
def whois_lookup():
    whois_data = None
    if request.method == 'POST':
        domain = request.form.get('domain')
        if domain:
            whois_data = get_whois_info(domain)
    return render_template('whois.html', whois_data=whois_data)


@app.route('/dns', methods=['GET'])
def dns_page():
    return render_template('dns.html')

@app.route('/api/dns')
def api_dns_lookup():
    domain = request.args.get('domain')
    if not domain:
        return jsonify({"error": "Missing domain parameter"}), 400
    try:
        result = {}
        for record_type in ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                result[record_type] = [rdata.to_text() for rdata in answers]
            except dns.resolver.NoAnswer:
                result[record_type] = []
            except dns.resolver.NXDOMAIN:
                result[record_type] = ["No such domain"]
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/ping')
def ping_page():
    return render_template('ping.html')

@app.route('/api/ping')
def api_ping_host():
    host = request.args.get('host')
    if not host:
        return jsonify({"error": "Missing host parameter"}), 400

    try:
        import subprocess
        import platform

        # Choose ping command based on OS
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        output = subprocess.check_output(['ping', param, '4', host], stderr=subprocess.STDOUT, universal_newlines=True)
        return jsonify({'ping_result': output})
    except subprocess.CalledProcessError as e:
        return jsonify({'error': e.output}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/profile')
def profile():
    if 'user' not in session:
        return redirect('/')
    users = load_users()
    username = session['user']
    profile_data = {
        'username': username,
        'email': users[username]['email'],
        'phone': users[username].get('phone', 'Not Provided'),
        'history': read_user_history(username)
    }
    return render_template('profile.html', profile=profile_data)



@app.route('/check_url', methods=['GET', 'POST'])
def check_url():
    result = None
    url = None
    if request.method == 'POST':
        url = request.form.get('url')
        features = extract_features(url)
        result = model.predict(features)[0]
        label = "phishing" if result == 1 else "legitimate"
        log_feature_usage(session.get('user', 'guest'), 'Check URL')
        return render_template("check_url.html", url_result=label, scanned_url=url)  # Pass scanned_url here

    return render_template("check_url.html", url_result=result, scanned_url=url)  # Ensure to pass url here as well for GET requests


@app.route('/check_file', methods=['GET', 'POST'])
def check_file():
    file_result = None
    scanned_file = None
    url_results = []

    if request.method == 'POST':
        uploaded_file = request.files.get('filename')
        if uploaded_file and uploaded_file.filename:
            scanned_file = uploaded_file.filename
            save_path = os.path.join('static', 'uploads', scanned_file)
            uploaded_file.save(save_path)

            try:
                from file_detector import extract_urls_from_file, classify_urls
            except Exception as e:
                file_result = f'file_scan_unavailable: {e}'
            else:
                try:
                    urls = extract_urls_from_file(save_path)
                    if urls:
                        url_results = classify_urls(urls)
                        file_result = 'malicious' if any(label == 1 for _, label in url_results) else 'legitimate'
                    else:
                        file_result = 'no_urls_found'
                except Exception as e:
                    file_result = f'error: {e}'

            log_feature_usage(session.get('user', 'guest'), 'File Scan')

    return render_template('check_file.html',file_result=file_result,scanned_file=scanned_file,url_results=url_results)



@app.route('/check_qr')
def check_qr():
    return render_template('check_qr.html')

@app.route('/scan_qr', methods=['POST'])
def scan_qr():
    if 'qr_image' not in request.files:
        return jsonify({'result': 'No file uploaded'})
    file = request.files['qr_image']
    if file.filename == '':
        return jsonify({'result': 'No selected file'})
    filepath = f"static/uploads/{file.filename}"
    file.save(filepath)
    url = extract_url_from_qr(filepath)
    if not url:
        return jsonify({'result': 'Invalid or No URL in QR'})
    features = extract_features(url)
    result = model.predict(features)[0]
    label = "phishing" if result == 1 else "legitimate"
    log_feature_usage(session.get('user', 'guest'), 'Scan QR')
    return jsonify({'result': label, 'url': url})  # Return both result and the URL


@app.route('/check_apk', methods=['GET', 'POST'])
def check_apk():
    if 'user' not in session:
        return redirect('/login')

    result = None
    if request.method == 'POST':
        apk = request.files.get('apk_file')

        if apk and apk.filename.endswith('.apk'):
            # Save the file
            save_path = os.path.join('static', 'uploads', apk.filename)
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            apk.save(save_path)

            # Simulated result (Replace this with real APK scan later)
            result = random.choice(['safe', 'malicious'])

            # Log usage
            log_feature_usage(session['user'], 'APK Scan')
        else:
            flash("Please upload a valid .apk file.")

    return render_template('check_apk.html', result=result)

@app.route('/start-hover-detection')
def start_hover_detection():
    start_monitor_thread()  # from your modularized hover_monitor.py
    return render_template('hover_started.html')  # or jsonify status

def main():
    app.run(debug=False, port=5000)

if __name__ == "__main__":
    main()
