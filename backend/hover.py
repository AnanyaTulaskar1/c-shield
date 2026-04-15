# hover_monitor.py
import joblib, time, pyperclip, re, threading
from urllib.parse import urlparse
from collections import Counter
import numpy as np
import pandas as pd
import os

model = joblib.load("phishing_rf_model.pkl")

def load_trusted_domains(file_path="expanded_trusted_domains.csv"):
    if os.path.exists(file_path):
        df = pd.read_csv(file_path)
        return df.iloc[:, 0].dropna().astype(str).str.lower().tolist()
    else:
        return ['google.com', 'youtube.com', 'facebook.com', 'amazon.com',
                'twitter.com', 'linkedin.com', 'wikipedia.org', 'microsoft.com']

def calculate_entropy(string):
    probs = [n / len(string) for n in Counter(string).values()]
    return -sum(p * np.log2(p) for p in probs)

def extract_features(url, trusted_domains):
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

def monitor_clipboard():
    print("📋 Clipboard monitor started. Copy a link to detect phishing...")
    last_text = ""
    trusted_domains = load_trusted_domains()

    while True:
        try:
            text = pyperclip.paste()
            if text != last_text:
                last_text = text
                urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text)
                if urls:
                    url = urls[0]
                    features_df = extract_features(url, trusted_domains)
                    prediction = model.predict(features_df)[0]
                    result = "🔴 Phishing" if prediction == 1 else "🟢 Legitimate"
                    print(f"\nURL Copied: {url}\nPrediction: {result}\n")
        except Exception as e:
            print("Error:", e)
        time.sleep(1)

def start_monitor_thread():
    t = threading.Thread(target=monitor_clipboard, daemon=True)
    t.start()
