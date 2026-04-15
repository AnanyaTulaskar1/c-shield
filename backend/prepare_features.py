import pandas as pd
import re
import numpy as np
from urllib.parse import urlparse
from collections import Counter
import os

def calculate_entropy(string):
    probs = [n / len(string) for n in Counter(string).values()]
    return -sum(p * np.log2(p) for p in probs)

def load_trusted_domains(file_path):
    if os.path.exists(file_path):
        df = pd.read_csv(file_path)
        return df.iloc[:, 0].dropna().astype(str).str.lower().tolist()
    else:
        print("⚠️ Trusted domain list not found. Using default list.")
        return [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
            'twitter.com', 'linkedin.com', 'wikipedia.org', 'microsoft.com'
        ]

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

    return features

def load_and_prepare():
    dataframes = []

    if os.path.exists("legimate_links.csv") and os.path.exists("phishing_links.csv"):
        legit = pd.read_csv("legimate_links.csv")
        phish = pd.read_csv("phishing_links.csv")
        legit['label'] = 0
        phish['label'] = 1
        dataframes += [legit, phish]

    if os.path.exists("together_links.csv"):
        together = pd.read_csv("together_links.csv")
        if 'url' not in together.columns:
            for col in together.columns:
                if 'url' in col.lower():
                    together.rename(columns={col: 'url'}, inplace=True)
        dataframes.append(together)

    if not dataframes:
        raise ValueError("❌ No dataset files found to process.")

    df = pd.concat(dataframes, ignore_index=True)

    if 'url' not in df.columns or 'label' not in df.columns:
        raise ValueError("Dataset must contain 'url' and 'label' columns.")

    df.dropna(subset=['url', 'label'], inplace=True)
    df = df[['url', 'label']]

    print(f"🔍 Total URLs to process: {len(df)}")

    # Load trusted domains from file
    trusted_domains = load_trusted_domains("/mnt/data/expanded_trusted_domains.csv")

    features_df = df['url'].apply(lambda x: pd.Series(extract_features(x, trusted_domains)))
    final_df = pd.concat([df, features_df], axis=1)
    final_df.to_csv("final_url_features.csv", index=False)
    print("✅ Features extracted and saved to 'final_url_features.csv'.")

if __name__ == "__main__":
    load_and_prepare()
