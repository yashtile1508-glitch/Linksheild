import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from urllib.parse import urlparse
import re
import ipaddress
import sqlite3
import csv
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path

# ---------------------------------------
# LINKSHIELD - CYBERSECURITY PROJECT
# ---------------------------------------

DB_NAME = "linkshield.db"

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "confirm", "wallet", "signin",
    "suspended", "recover", "gift"
]

# Examples of brands for educational
# lookalike-domain detection.
KNOWN_BRANDS = [
    "google.com",
    "amazon.com",
    "microsoft.com",
    "paypal.com",
    "facebook.com",
    "apple.com"
]

# ---------------------------------------
# DATABASE
# ---------------------------------------

def create_database():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            score INTEGER,
            status TEXT,
            reasons TEXT,
            scan_time TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan(url, score, status, reasons):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans
        (url, score, status, reasons, scan_time)
        VALUES (?, ?, ?, ?, ?)
    """, (
        url,
        score,
        status,
        "; ".join(reasons),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT url, score, status, scan_time
        FROM scans ORDER BY id DESC
    """)

    rows = cursor.fetchall()
    conn.close()
    return rows


# ---------------------------------------
# URL VALIDATION
# ---------------------------------------

def normalize_url(url):
    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if any(ord(ch) < 32 for ch in url):
        raise ValueError("URL contains invalid control characters.")

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    return url


def is_valid_url(url):
    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        # Reject malformed hostnames.
        parsed.port

        return True

    except ValueError:
        return False


# ---------------------------------------
# PHISHING ANALYSIS ENGINE
# ---------------------------------------

def analyse_url(original_url):

    score = 0
    reasons = []

    url = normalize_url(original_url)

    if not is_valid_url(url):
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

    parsed = urlparse(url)

    hostname = parsed.hostname.lower()
    path = parsed.path.lower()
    full_url = url.lower()

    # 1. Very long URL
    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL.")

    # 2. IP address instead of domain
    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("Website uses an IP address instead of a domain.")
    except ValueError:
        pass

    # 3. HTTPS check
    if parsed.scheme == "http":
        score += 10
        reasons.append("Website does not use HTTPS.")

    # 4. Suspicious words
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if re.search(r"[a-z0-9]", word)
        and word in full_url
    ]

    if found_words:
        score += min(20, len(found_words) * 5)
        reasons.append(
            "Suspicious keywords found: " +
            ", ".join(found_words)
        )

    # 5. Excessive subdomains
    subdomain_count = len(hostname.split(".")) - 2

    if subdomain_count >= 3:
        score += 15
        reasons.append("Unusually high number of subdomains.")

    # 6. Hyphens in hostname
    if hostname.count("-") >= 3:
        score += 10
        reasons.append("Multiple hyphens in domain name.")

    # 7. '@' in URL
    if "@" in parsed.netloc:
        score += 25
        reasons.append("URL contains an @ symbol in its authority.")

    # 8. Suspicious brand lookalike
    for brand in KNOWN_BRANDS:

        brand_name = brand.split(".")[0]

        similarity = SequenceMatcher(
            None, hostname.split(".")[0], brand_name
        ).ratio()

        if (
            hostname.split(".")[0] != brand_name
            and similarity >= 0.80
            and len(hostname.split(".")[0]) >= 5
        ):
            score += 20
            reasons.append(
                "Domain resembles a known brand: " + brand_name
            )
            break

    # 9. Punycode / internationalized hostname
    if "xn--" in hostname:
        score += 20
        reasons.append("Hostname contains encoded international characters.")

    # 10. Unusual port
    try:
        port = parsed.port
        if port is not None and port not in (80, 443):
            score += 10
            reasons.append("URL uses a non-standard web port.")
    except ValueError:
        pass

    # Limit score to 100
    score = min(score, 100)

    # Risk classification
    if score >= 50:
        status = "HIGH RISK"
    elif score >= 25:
        status = "MEDIUM RISK"
    else:
        status = "LOW RISK"

    if not reasons:
        reasons.append(
            "No suspicious patterns were detected by these rules."
        )

    return score, status, reasons


# ---------------------------------------
# GUI APPLICATION
# ---------------------------------------

class LinkShield:

    def __init__(self, root):

        self.root = root
        self.root.title("Shield - URL Security Analyzer")
        self.root.geometry("900x700")
        self.root.minsize(750, 600)
        self.root.configure(bg="#101827")

        self.last_result = None

        self.setup_styles()
        self.create_widgets()
        self.refresh_history()

    def setup_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#1e293b",
            foreground="white",
            fieldbackground="#1e293b",
            rowheight=28
        )

        style.configure(
            "Treeview.Heading",
            background="#334155",
            foreground="white"
        )

    def create_widgets(self):

        # Header
        header = tk.Frame(
            self.root,
            bg="#101827",
            pady=20
        )
        header.pack(fill="x")

        tk.Label(
            header,
            text="🛡 LINKSHIELD",
            font=("Arial", 27, "bold"),
            fg="#38bdf8",
            bg="#101827"
        ).pack()

        tk.Label(
            header,
            text="Suspecious URL Detector",
            font=("Arial", 10),
            fg="#94a3b8",
            bg="#101827"
        ).pack(pady=5)

        # Main card
        card = tk.Frame(
            self.root,
            bg="#1e293b",
            padx=25,
            pady=20
        )
        card.pack(fill="x", padx=30, pady=10)

        tk.Label(
            card,
            text="Enter Website URL",
            font=("Arial", 15, "bold"),
            fg="white",
            bg="#1e293b"
        ).pack(anchor="w")

        self.url_entry = tk.Entry(
            card,
            font=("Arial", 13),
            bg="#334155",
            fg="white",
            insertbackground="white",
            relief="flat"
        )
        self.url_entry.pack(fill="x", pady=15, ipady=10)

        self.url_entry.insert(
            0, "https://example.com"
        )

        button_frame = tk.Frame(card, bg="#1e293b")
        button_frame.pack(fill="x")

        tk.Button(
            button_frame,
            text="ANALYSE URL",
            command=self.scan_url,
            bg="#0284c7",
            fg="white",
            font=("Arial", 11, "bold"),
            relief="flat",
            padx=20,
            pady=10
        ).pack(side="left", padx=5)

        tk.Button(
            button_frame,
            text="CLEAR",
            command=self.clear_result,
            bg="#475569",
            fg="white",
            font=("Arial", 11, "bold"),
            relief="flat",
            padx=20,
            pady=10
        ).pack(side="left", padx=5)

        # Result section
        result_card = tk.Frame(
            self.root,
            bg="#1e293b",
            padx=25,
            pady=20
        )
        result_card.pack(fill="x", padx=30, pady=10)

        tk.Label(
            result_card,
            text="SCAN RESULTS",
            font=("Arial", 14, "bold"),
            fg="white",
            bg="#1e293b"
        ).pack(anchor="w")

        self.status_label = tk.Label(
            result_card,
            text="Waiting for scan...",
            font=("Arial", 19, "bold"),
            fg="#38bdf8",
            bg="#1e293b"
        )
        self.status_label.pack(pady=10)

        self.score_label = tk.Label(
            result_card,
            text="Risk Score: -- / 100",
            font=("Arial", 16, "bold"),
            fg="white",
            bg="#1e293b"
        )
        self.score_label.pack()

        self.progress = ttk.Progressbar(
            result_card,
            maximum=100,
            length=500,
            mode="determinate"
        )
        self.progress.pack(fill="x", pady=15)

        tk.Label(
            result_card,
            text="Detection Details",
            font=("Arial", 12, "bold"),
            fg="#38bdf8",
            bg="#1e293b"
        ).pack(anchor="w")

        self.details = tk.Text(
            result_card,
            height=6,
            font=("Arial", 10),
            bg="#0f172a",
            fg="#e2e8f0",
            relief="flat",
            wrap="word"
        )
        self.details.pack(fill="x", pady=10)
        self.details.config(state="disabled")

        # History section
        history_frame = tk.Frame(
            self.root,
            bg="#101827",
            padx=30
        )
        history_frame.pack(fill="both", expand=True, pady=10)

        tk.Label(
            history_frame,
            text="RECENT SCAN HISTORY",
            font=("Arial", 13, "bold"),
            fg="white",
            bg="#101827"
        ).pack(anchor="w", pady=5)

        columns = ("url", "score", "status", "time")

        self.history_table = ttk.Treeview(
            history_frame,
            columns=columns,
            show="headings",
            height=6
        )

        self.history_table.heading("url", text="Website")
        self.history_table.heading("score", text="Score")
        self.history_table.heading("status", text="Status")
        self.history_table.heading("time", text="Time")

        self.history_table.column("url", width=330)
        self.history_table.column("score", width=70)
        self.history_table.column("status", width=120)
        self.history_table.column("time", width=160)

        self.history_table.pack(fill="both", expand=True)

        # Footer buttons
        footer = tk.Frame(
            self.root,
            bg="#101827",
            pady=10
        )
        footer.pack(fill="x")

        tk.Button(
            footer,
            text="EXPORT HISTORY CSV",
            command=self.export_history,
            bg="#059669",
            fg="white",
            relief="flat",
            padx=15,
            pady=8
        ).pack(side="left", padx=30)

        tk.Label(
            footer,
            text="LinkShield | Educational Security Tool",
            fg="#94a3b8",
            bg="#101827"
        ).pack(side="right", padx=30)

    # -----------------------------------
    # SCAN BUTTON
    # -----------------------------------

    def scan_url(self):

        original_url = self.url_entry.get().strip()

        try:

            score, status, reasons = analyse_url(
                original_url
            )

            self.last_result = (
                original_url, score, status, reasons
            )

            colors = {
                "LOW RISK": "#22c55e",
                "MEDIUM RISK": "#f59e0b",
                "HIGH RISK": "#ef4444"
            }

            self.status_label.config(
                text=status,
                fg=colors[status]
            )

            self.score_label.config(
                text=f"Risk Score: {score} / 100"
            )

            self.progress["value"] = score

            self.details.config(state="normal")
            self.details.delete("1.0", tk.END)

            for reason in reasons:
                self.details.insert(
                    tk.END, "⚠ " + reason + "\n"
                )

            self.details.insert(
                tk.END,
                "\nRecommendation: Verify the website "
                "independently before entering personal "
                "information or making payments."
            )

            self.details.config(state="disabled")

            save_scan(
                original_url,
                score,
                status,
                reasons
            )

            self.refresh_history()

        except ValueError as error:

            messagebox.showerror(
                "Invalid URL",
                str(error)
            )

    # -----------------------------------
    # CLEAR
    # -----------------------------------

    def clear_result(self):

        self.url_entry.delete(0, tk.END)

        self.status_label.config(
            text="Waiting for scan...",
            fg="#38bdf8"
        )

        self.score_label.config(
            text="Risk Score: -- / 100"
        )

        self.progress["value"] = 0

        self.details.config(state="normal")
        self.details.delete("1.0", tk.END)
        self.details.config(state="disabled")

        self.last_result = None

    # -----------------------------------
    # HISTORY
    # -----------------------------------

    def refresh_history(self):

        for item in self.history_table.get_children():
            self.history_table.delete(item)

        for row in get_history():

            self.history_table.insert(
                "",
                tk.END,
                values=row
            )

    # -----------------------------------
    # EXPORT CSV
    # -----------------------------------

    def export_history(self):

        rows = get_history()

        if not rows:
            messagebox.showinfo(
                "No history",
                "There are no scans to export."
            )
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )

        if not file_path:
            return

        with open(
            file_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Website",
                "Risk Score",
                "Status",
                "Scan Time"
            ])

            writer.writerows(rows)

        messagebox.showinfo(
            "Export Complete",
            "Scan history exported successfully."
        )


# ---------------------------------------
# START APPLICATION
# ---------------------------------------

if __name__ == "__main__":

    create_database()

    root = tk.Tk()

    app = LinkShield(root)

    root.mainloop()