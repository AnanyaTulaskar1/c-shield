import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import re
import pandas as pd
import joblib
from prepare_features import extract_features, load_trusted_domains
from urllib.parse import urlparse
import os

# Optional dependencies for richer file parsing:
# - PDFs: PyMuPDF (import name: fitz)
# - DOCX: python-docx
try:
    import fitz  # type: ignore
except Exception:
    fitz = None

try:
    from docx import Document  # type: ignore
except Exception:
    Document = None

# Load model
model = joblib.load("phishing_rf_model.pkl")

# Load trusted domains
trusted_domains = load_trusted_domains("legimate_links.csv")

# Extract URLs from file (PDF, text, or Word)
def extract_urls_from_file(file_path):
    ext = os.path.splitext(file_path)[1].lower()
    urls = set()

    if ext == '.pdf':
        if fitz is None:
            raise RuntimeError("PDF parsing requires PyMuPDF. Install it with: pip install PyMuPDF")
        try:
            doc = fitz.open(file_path)
            for page in doc:
                links = page.get_links()
                for lnk in links:
                    uri = lnk.get("uri", "")
                    if uri and uri.startswith(("http://", "https://")):
                        urls.add(uri.strip().rstrip('/'))
        except Exception as e:
            print(f"PDF parsing error: {e}")

    elif ext == '.docx':
        if Document is None:
            raise RuntimeError("DOCX parsing requires python-docx. Install it with: pip install python-docx")
        try:
            doc = Document(file_path)
            full_text = "\n".join([para.text for para in doc.paragraphs])
            found_urls = re.findall(r'https?://[^\s"<>\)]+', full_text)
            cleaned_urls = [url.strip().rstrip('/') for url in found_urls]
            urls.update(cleaned_urls)
        except Exception as e:
            print(f"DOCX parsing error: {e}")

    else:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
            found_urls = re.findall(r'https?://[^\s"<>\)]+', text)
            cleaned_urls = [url.strip().rstrip('/') for url in found_urls]
            urls.update(cleaned_urls)

    return list(urls)

# Predict phishing status for a list of URLs
def classify_urls(urls):
    features = [extract_features(url, trusted_domains) for url in urls]
    df = pd.DataFrame(features)

    # Reorder columns to match model input
    df = df[model.feature_names_in_]

    predictions = model.predict(df)
    return list(zip(urls, predictions))

# GUI application
def run_gui():
    def open_file():
        file_path = filedialog.askopenfilename()
        if not file_path:
            return

        try:
            urls = extract_urls_from_file(file_path)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to process file: {e}")
            return

        if not urls:
            messagebox.showinfo("No URLs", "No URLs found in the selected file.")
            return

        results = classify_urls(urls)
        output_box.delete(1.0, tk.END)
        phishing_count = 0

        for url, label in results:
            verdict = "Phishing ❌" if label == 1 else "Legitimate ✅"
            if label == 1:
                phishing_count += 1
            output_box.insert(tk.END, f"{url} --> {verdict}\n")

        # Show warning or safe message
        if phishing_count > 0:
            messagebox.showwarning("Warning", f"⚠️ Detected {phishing_count} phishing link(s) in the file!")
        else:
            messagebox.showinfo("Safe", "✅ All links in the file are legitimate.")

    # GUI setup
    root = tk.Tk()
    root.title("Phishing URL Detector")

    tk.Button(root, text="Select File", command=open_file, width=30).pack(pady=10)
    output_box = scrolledtext.ScrolledText(root, width=100, height=30)
    output_box.pack(padx=10, pady=10)

    root.mainloop()

if __name__ == "__main__":
    run_gui()
