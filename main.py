"""
Advanced Audio Steganography using LSB Technique
=================================================
Author  : Senior Developer
Version : 3.0 (Full Enhanced Edition)
"""

# ── Always run from the script's own directory ────────────────────────────────
import os as _os
_os.chdir(_os.path.dirname(_os.path.abspath(__file__)))

# ──────────────────────────────────────────────────────────────────────────────
#  STANDARD IMPORTS
# ──────────────────────────────────────────────────────────────────────────────
import tkinter as tk
from tkinter import messagebox, filedialog, scrolledtext, ttk
import os
import sys
import wave
import hashlib
import datetime
import threading
import smtplib
import re
import tempfile
import webbrowser
import base64
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.audio import MIMEAudio
from cryptography.fernet import Fernet, InvalidToken  # type: ignore
from steg_algorithms import (ALGORITHMS, ALGO_NAMES, analyze_file,
                             apply_anti_forensics, get_used_indices_lsb)

# ──────────────────────────────────────────────────────────────────────────────
#  COLOUR PALETTE  (dark cyberpunk theme)
# ──────────────────────────────────────────────────────────────────────────────
BG_DARK    = "#0d1117"
BG_PANEL   = "#161b22"
BG_CARD    = "#1e2633"
BG_INPUT   = "#0d1117"
ACCENT     = "#00d4ff"          # cyan
ACCENT2    = "#7c3aed"          # purple
SUCCESS    = "#22c55e"          # green
WARNING    = "#f59e0b"          # amber
ERROR      = "#ef4444"          # red
TEXT_MAIN  = "#e6edf3"
TEXT_SUB   = "#8b949e"
BORDER     = "#30363d"

FONT_TITLE  = ("Consolas", 22, "bold")
FONT_HEADER = ("Consolas", 13, "bold")
FONT_BODY   = ("Consolas", 10)
FONT_CODE   = ("Courier New", 9)
FONT_BTN    = ("Consolas", 10, "bold")
FONT_SMALL  = ("Consolas", 8)

# ──────────────────────────────────────────────────────────────────────────────
#  LOGGING HELPER
# ──────────────────────────────────────────────────────────────────────────────
LOG_DIR  = "logs"
LOG_FILE = os.path.join(LOG_DIR, "activity.log")

def ensure_dirs():
    os.makedirs("Output", exist_ok=True)
    os.makedirs(LOG_DIR, exist_ok=True)

ensure_dirs()

def write_log(entry: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}]  {entry}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(line)

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

# ──────────────────────────────────────────────────────────────────────────────
#  CORE LSB ENCODE / DECODE
# ──────────────────────────────────────────────────────────────────────────────

def estimate_capacity(wav_path: str, algo: str = "LSB Classic (1-bit)") -> int:
    """Return max bytes that can be hidden for the selected algorithm."""
    if algo in ALGORITHMS:
        return ALGORITHMS[algo]["capacity"](wav_path)
    try:
        with wave.open(wav_path, "rb") as aw:
            n = aw.getnframes()
        return max(0, (n - 32) // 8)
    except Exception:
        return 0

def lsb_encode(audio_path: str, output_path: str, secret: str) -> None:
    """Embed *secret* string into WAV file via LSB and write to *output_path*."""
    aw = wave.open(audio_path, mode="rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()

    # Each byte of the message uses 8 frame-bytes (1 bit each).
    # Header = 32 frame-bytes (4 bytes * 8 bits) for message length.
    capacity = (len(frames) - 32) // 8
    if len(secret) > capacity:
        raise ValueError(
            f"Message too long: {len(secret)} chars, capacity {capacity} chars."
        )

    # Encode 32-bit length header (one bit per frame byte, 32 frame bytes)
    msg_len = len(secret)
    for i in range(32):
        bit = (msg_len >> (31 - i)) & 0x01
        frames[i] = (frames[i] & 0xFE) | bit

    # Encode each character bit by bit, starting at frame byte 32
    for i, ch in enumerate(secret):
        byte = ord(ch)
        for j in range(8):
            idx = 32 + i * 8 + j
            frames[idx] = (frames[idx] & 0xFE) | ((byte >> (7 - j)) & 0x01)

    out_aw = wave.open(output_path, mode="wb")
    out_aw.setparams(params)
    out_aw.writeframes(bytes(frames))
    out_aw.close()

def lsb_decode(audio_path: str) -> str:
    """Extract and return the hidden string from *audio_path*."""
    aw = wave.open(audio_path, mode="rb")
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()

    if len(frames) < 32:
        raise ValueError("Audio file too short to contain a hidden message.")

    # Read 32-bit length header (one LSB per frame byte)
    msg_len = 0
    for i in range(32):
        msg_len = (msg_len << 1) | (frames[i] & 0x01)

    max_capacity = (len(frames) - 32) // 8
    if msg_len <= 0 or msg_len > max_capacity:
        raise ValueError(
            f"No valid hidden message found (decoded length={msg_len}, "
            f"max capacity={max_capacity}). File may not be encoded."
        )

    # Extract message bits, starting at frame byte 32
    msg_chars = []
    for i in range(msg_len):
        byte = 0
        for j in range(8):
            idx = 32 + i * 8 + j
            byte = (byte << 1) | (frames[idx] & 0x01)
        # Guard against non-ASCII values (handles corrupt/wrong files)
        msg_chars.append(chr(byte) if byte < 128 else '?')

    return "".join(msg_chars)

# ──────────────────────────────────────────────────────────────────────────────
#  EMAIL HELPER — USES ENVIRONMENT VARIABLES FOR CREDENTIALS
# ──────────────────────────────────────────────────────────────────────────────
SMTP_SERVER   = "smtp.gmail.com"
SMTP_PORT     = 587
SMTP_USER     = os.getenv('STEG_SMTP_USER', '')
SMTP_PASSWORD = os.getenv('STEG_SMTP_PASSWORD', '')

def detect_algo_from_wav(wav_path: str) -> str:
    """Auto-detect the steganography algorithm used in the WAV file by reading the ALGO: header."""
    from steg_algorithms import ALGORITHMS
    HEADER_PREFIX = "ALGO:"
    HEADER_SEP    = "||"
    priority_order = (
        ["LSB Classic (1-bit)"] +
        [n for n in ALGORITHMS if n != "LSB Classic (1-bit)"]
    )
    for algo_name in priority_order:
        try:
            raw = ALGORITHMS[algo_name]["decode"](wav_path, fernet_key=None)
            if raw.startswith(HEADER_PREFIX) and HEADER_SEP in raw:
                sep_idx = raw.index(HEADER_SEP)
                return raw[len(HEADER_PREFIX):sep_idx]
        except Exception:
            continue
    return "LSB Classic (1-bit)"  # fallback


def send_email(receiver: str, key: str, wav_path: str, algo: str = "", smtp_user: str = "", smtp_password: str = "") -> None:
    """Send encoded WAV and decryption key to receiver. Auto-detects algorithm from file.
    
    Args:
        receiver: Email address of recipient
        key: Fernet decryption key
        wav_path: Path to encoded WAV file
        algo: Steganography algorithm name
        smtp_user: SMTP username (falls back to env variable if empty)
        smtp_password: SMTP password (falls back to env variable if empty)
    """
    # Use provided credentials or fall back to env variables
    _smtp_user = smtp_user if smtp_user else SMTP_USER
    _smtp_password = smtp_password if smtp_password else SMTP_PASSWORD
    if not _smtp_user or not _smtp_password:
        raise ValueError("SMTP credentials not provided. Set STEG_SMTP_USER and STEG_SMTP_PASSWORD environment variables.")
    # ── Auto-detect the real algorithm from the WAV file ──────────────────
    if not algo:
        algo = detect_algo_from_wav(wav_path)

    wav_filename = os.path.basename(wav_path)

    # ── Outer message (mixed: alternative body + attachment) ───────────────
    msg = MIMEMultipart("mixed")
    msg["From"]    = _smtp_user
    msg["To"]      = receiver
    msg["Subject"] = f"[AudioSteg] Secure Encoded Audio — {algo}"

    # ── Plain-text fallback ────────────────────────────────────────────────
    plain_body = (
        f"Hello,\n\n"
        f"You received a steganography-encoded WAV audio file.\n\n"
        f"{'='*60}\n"
        f"DECRYPTION KEY (copy the full line below):\n"
        f"{key}\n"
        f"{'='*60}\n\n"
        f"ALGORITHM USED : {algo}\n"
        f"(Auto-detected — no manual selection needed)\n\n"
        f"HOW TO DECODE:\n"
        f"  1. Save the attached WAV file.\n"
        f"  2. Open the Advanced Audio Steganography application.\n"
        f"  3. Go to the [Decode] tab.\n"
        f"  4. Browse and select the WAV file.\n"
        f"  5. Paste the Decryption Key above.\n"
        f"  6. Click [Decode & Reveal].\n\n"
        f"— Sent via Advanced Audio Steganography System v3.0\n"
        f"  Supraja Technologies | Cyber Security Project\n"
    )

    # ── Build step rows ────────────────────────────────────────────────────
    _steps = [
        ("1", "Save the attached WAV file to your computer."),
        ("2", "Open the <strong>Advanced Audio Steganography</strong> application."),
        ("3", "Click the <strong>[Decode]</strong> tab in the left sidebar."),
        ("4", "Click <strong>[Browse]</strong> and select the attached WAV file."),
        ("5", "Paste the <strong>Decryption Key</strong> (above) into the key field."),
        ("6", "Click <strong>[Decode &amp; Reveal]</strong> — your message appears instantly."),
    ]
    _steps_html = ""
    for _num, _text in _steps:
        _steps_html += (
            f'<tr>'
            f'<td width="30" valign="top" style="padding:0 10px 12px 0;">'
            f'<div style="background:#0d1117;color:#00d4ff;font-size:11px;font-weight:700;'
            f'text-align:center;border-radius:50%;inline-size:24px;block-size:24px;'
            f'line-height:24px;font-family:Courier New,monospace;">{_num}</div></td>'
            f'<td style="font-size:14px;color:#334155;line-height:1.65;'
            f'padding-block-end:12px;vertical-align:top;">{_text}</td>'
            f'</tr>'
        )

    # ── HTML body ──────────────────────────────────────────────────────────
    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Secure Audio Message</title>
</head>
<body style="margin:0;padding:0;background:#eef2f7;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f7;padding:36px 16px;">
<tr><td align="center">

<!-- CARD -->
<table width="600" cellpadding="0" cellspacing="0"
       style="background:#fff;border-radius:14px;overflow:hidden;
              box-shadow:0 6px 32px rgba(0,0,0,.12);border:1px solid #e2e8f0;">

  <!-- HEADER -->
  <tr>
    <td style="background:linear-gradient(135deg,#0d1117 0%,#1b2a4a 55%,#0f1f3d 100%);
                padding:36px 40px 28px;text-align:center;">
      <p style="margin:0 0 6px;font-size:11px;letter-spacing:3px;color:#00d4ff;
                 font-weight:700;text-transform:uppercase;">
        Supraja Technologies &nbsp;&middot;&nbsp; Cyber Security
      </p>
      <h1 style="margin:0;font-size:28px;font-weight:800;color:#fff;letter-spacing:.5px;">
        &#128272;&nbsp; Secure Audio Message
      </h1>
      <p style="margin:10px 0 0;font-size:13px;color:#8b949e;">
        Advanced Audio Steganography System &nbsp;&middot;&nbsp; v3.0
      </p>
    </td>
  </tr>

  <!-- GREETING -->
  <tr>
    <td style="padding:30px 40px 0;">
      <p style="margin:0;font-size:15px;color:#1e293b;line-height:1.75;">Hello,</p>
      <p style="margin:12px 0 0;font-size:15px;color:#475569;line-height:1.75;">
        You have received a <strong style="color:#1e293b;">steganography-encoded WAV audio
        file</strong>. A secret encrypted message is hidden inside the attached audio using the
        <strong style="color:#1e293b;">LSB (Least Significant Bit)</strong> technique and
        <strong style="color:#1e293b;">AES-128 (Fernet)</strong> encryption.
      </p>
    </td>
  </tr>

  <!-- DIVIDER -->
  <tr><td style="padding:22px 40px 0;">
    <hr style="border:none;border-block-start:1px solid #e2e8f0;margin:0;">
  </td></tr>

  <!-- DECRYPTION KEY -->
  <tr>
    <td style="padding:22px 40px 0;">
      <p style="margin:0 0 10px;font-size:11px;font-weight:700;letter-spacing:2px;
                 color:#7c3aed;text-transform:uppercase;">
        &#128273;&nbsp; Decryption Key
      </p>
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <td style="background:#0d1117;border-radius:8px;border:1px solid #30363d;
                      padding:18px 22px;">
            <p style="margin:0;font-family:'Courier New',monospace;font-size:13px;
                       color:#00d4ff;word-break:break-all;letter-spacing:.4px;line-height:1.6;">
              {key}
            </p>
          </td>
        </tr>
      </table>
      <p style="margin:8px 0 0;font-size:11px;color:#94a3b8;">
        &#9888;&#65039;&nbsp; Copy the <em>entire</em> key exactly &mdash;
        including the trailing <code style="background:#f1f5f9;padding:1px 4px;
        border-radius:3px;font-size:11px;color:#475569;">=</code> character.
      </p>
    </td>
  </tr>

  <!-- ALGO + ATTACHMENT SIDE BY SIDE -->
  <tr>
    <td style="padding:18px 40px 0;">
      <table width="100%" cellpadding="0" cellspacing="0">
        <tr>
          <!-- Algorithm -->
          <td width="48%" valign="top"
              style="background:#f0fdf4;border-radius:8px;border:1px solid #bbf7d0;
                      padding:16px 18px;">
            <p style="margin:0 0 6px;font-size:11px;font-weight:700;letter-spacing:2px;
                       color:#15803d;text-transform:uppercase;">
              &#129504;&nbsp; Algorithm Used
            </p>
            <p style="margin:0;font-size:14px;font-weight:700;color:#166534;">{algo}</p>
            <p style="margin:6px 0 0;font-size:11px;color:#4ade80;">
              &#10003; Auto-detected &mdash; no manual selection needed.
            </p>
          </td>
          <td width="4%"></td>
          <!-- Attachment -->
          <td width="48%" valign="top"
              style="background:#fffbeb;border-radius:8px;border:1px solid #fde68a;
                      padding:16px 18px;">
            <p style="margin:0 0 6px;font-size:11px;font-weight:700;letter-spacing:2px;
                       color:#b45309;text-transform:uppercase;">
              &#128206;&nbsp; Attachment
            </p>
            <p style="margin:0;font-size:14px;font-weight:700;color:#92400e;">
              &#127925;&nbsp; {wav_filename}
            </p>
            <p style="margin:6px 0 0;font-size:11px;color:#d97706;">
              WAV Audio &middot; Hidden encrypted message inside
            </p>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- DIVIDER -->
  <tr><td style="padding:22px 40px 0;">
    <hr style="border:none;border-block-start:1px solid #e2e8f0;margin:0;">
  </td></tr>

  <!-- HOW TO DECODE -->
  <tr>
    <td style="padding:22px 40px 0;">
      <p style="margin:0 0 14px;font-size:11px;font-weight:700;letter-spacing:2px;
                 color:#1e293b;text-transform:uppercase;">
        &#128203;&nbsp; How to Decode &mdash; Step by Step
      </p>
      <table width="100%" cellpadding="0" cellspacing="0"
             style="background:#f8fafc;border-radius:8px;border:1px solid #e2e8f0;
                     padding:20px 24px;">
        <tr><td>
          <table width="100%" cellpadding="0" cellspacing="0">
            {_steps_html}
          </table>
        </td></tr>
      </table>
    </td>
  </tr>

  <!-- FOOTER -->
  <tr>
    <td style="padding:26px 40px 32px;">
      <table width="100%" cellpadding="0" cellspacing="0"
             style="background:linear-gradient(135deg,#0d1117,#1a2340);border-radius:8px;">
        <tr>
          <td style="padding:20px 24px;">
            <p style="margin:0;font-size:12px;color:#8b949e;line-height:1.9;">
              This email was sent automatically by the<br>
              <strong style="color:#00d4ff;">Advanced Audio Steganography System v3.0</strong><br>
              Developed under
              <strong style="color:#a78bfa;">Supraja Technologies</strong>
              &nbsp;&middot;&nbsp; Cyber Security Internship
            </p>
          </td>
          <td align="right" valign="middle" style="padding:20px 24px;font-size:32px;">
            &#128272;
          </td>
        </tr>
      </table>
      <p style="margin:14px 0 0;font-size:11px;color:#94a3b8;text-align:center;">
        If you received this email by mistake, please ignore it and delete the attachment.
      </p>
    </td>
  </tr>

</table>
<!-- END CARD -->

</td></tr>
</table>
</body>
</html>"""

    # ── Attach HTML + plain fallback ──────────────────────────────────────
    alt = MIMEMultipart("alternative")
    alt.attach(MIMEText(plain_body, "plain"))
    alt.attach(MIMEText(html_body,  "html"))
    msg.attach(alt)

    # ── Attach the WAV file ───────────────────────────────────────────────
    with open(wav_path, "rb") as fh:
        wav_bytes = fh.read()
    audio_part = MIMEAudio(wav_bytes, _subtype="wav")
    audio_part.add_header(
        "Content-Disposition", "attachment",
        filename=wav_filename
    )
    msg.attach(audio_part)

    server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
    try:
        server.starttls()
        server.login(_smtp_user, _smtp_password)
        server.send_message(msg)
    finally:
        server.quit()

# ──────────────────────────────────────────────────────────────────────────────
#  REUSABLE UI WIDGETS
# ──────────────────────────────────────────────────────────────────────────────

def _styled_frame(parent, bg=BG_CARD, **kw):
    return tk.Frame(parent, bg=bg, **kw)

def _label(parent, text, font=FONT_BODY, fg=TEXT_MAIN, bg=BG_CARD, **kw):
    return tk.Label(parent, text=text, font=font, fg=fg, bg=bg, **kw)

def _entry(parent, textvariable=None, show=None, width=40):
    e = tk.Entry(
        parent, textvariable=textvariable, show=show, width=width,
        bg=BG_INPUT, fg=TEXT_MAIN, insertbackground=ACCENT,
        relief="flat", bd=0, highlightthickness=1,
        highlightcolor=ACCENT, highlightbackground=BORDER,
        font=FONT_BODY
    )
    return e

def _btn(parent, text, command, color=ACCENT, width=18):
    b = tk.Button(
        parent, text=text, command=command,
        bg=color, fg=BG_DARK, font=FONT_BTN,
        activebackground=TEXT_MAIN, activeforeground=BG_DARK,
        relief="flat", bd=0, cursor="hand2",
        padx=12, pady=6, width=width
    )
    def on_enter(e): b.config(bg=TEXT_MAIN)
    def on_leave(e): b.config(bg=color)
    b.bind("<Enter>", on_enter)
    b.bind("<Leave>", on_leave)
    return b

def _sep(parent, bg=BORDER):
    return tk.Frame(parent, bg=bg, height=1)

def _scrolled_text(parent, height=8, state="normal"):
    st = scrolledtext.ScrolledText(
        parent, height=height, bg=BG_INPUT, fg=TEXT_MAIN,
        insertbackground=ACCENT, font=FONT_CODE,
        relief="flat", bd=0, highlightthickness=1,
        highlightcolor=ACCENT, highlightbackground=BORDER,
        wrap="word", state=state
    )
    return st

def open_html_demo():
    import urllib.parse
    # Embed logo.png as base64 data URI (built-in, path-independent)
    logo_url = ""
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logo.png')
    if hasattr(sys, '_MEIPASS'):
        logo_path = os.path.join(sys._MEIPASS, 'logo.png')
    
    if os.path.exists(logo_path):
        try:
            with open(logo_path, 'rb') as f:
                logo_data = base64.b64encode(f.read()).decode('utf-8')
                logo_url = f'data:image/png;base64,{logo_data}'
        except Exception as e:
            write_log(f"Warning: Could not embed logo.png: {e}")
    
    html_code = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SonicCrypt</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;800&family=JetBrains+Mono:wght@400&display=swap');

body {
    margin: 0;
    padding: 0;
    font-family: 'Outfit', sans-serif;
    background: radial-gradient(circle at 10% 20%, #1e1b4b 0%, #020617 100%);
    color: #e2e8f0;
    min-block-size: 100vh;
    display: flex;
    justify-content: center;
    align-items: center;
    overflow-x: hidden;
}

.bg-shapes {
    position: absolute;
    inset-block-start: 0;
    inset-inline-start: 0;
    inline-size: 100%;
    block-size: 100%;
    overflow: hidden;
    z-index: 0;
}
.shape {
    position: absolute;
    border-radius: 50%;
    filter: blur(80px);
}
.shape-1 { background: rgba(56, 189, 248, 0.3); inline-size: 400px; block-size: 400px; inset-block-start: -100px; inset-inline-start: -100px; }
.shape-2 { background: rgba(167, 139, 250, 0.2); inline-size: 600px; block-size: 600px; inset-block-end: -200px; inset-inline-end: -100px; }
.shape-3 { background: rgba(34, 197, 94, 0.15); inline-size: 300px; block-size: 300px; inset-block-start: 40%; inset-inline-start: 50%; }

.glass-panel {
    position: relative;
    z-index: 10;
    inline-size: 90%;
    max-inline-size: 1200px;
    background: rgba(15, 23, 42, 0.6);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid rgba(255, 255, 255, 0.1);
    box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.8);
    border-radius: 24px;
    display: grid;
    grid-template-columns: 320px 1fr;
    overflow: hidden;
    margin: 40px 0;
}

.sidebar {
    background: rgba(2, 6, 23, 0.5);
    padding: 40px 30px;
    border-inline-end: 1px solid rgba(255, 255, 255, 0.05);
}

.brand {
    text-align: center;
    margin-block-end: 50px;
}
.brand img {
    block-size: 100px;
    margin-block-end: 20px;
    filter: drop-shadow(0 0 10px rgba(255,255,255,0.1));
}
.brand h1 {
    font-size: 32px;
    font-weight: 800;
    margin: 0;
    background: linear-gradient(135deg, #38bdf8, #a78bfa);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    letter-spacing: 2px;
}
.brand p {
    color: #94a3b8;
    font-size: 13px;
    margin-block-start: 5px;
    text-transform: uppercase;
    letter-spacing: 3px;
}

.info-block {
    margin-block-end: 35px;
}
.info-block h3 {
    font-size: 12px;
    color: #64748b;
    text-transform: uppercase;
    letter-spacing: 2px;
    margin-block-end: 12px;
}
.info-block.status-badge {
    background: rgba(34, 197, 94, 0.1);
    border: 1px solid rgba(34, 197, 94, 0.2);
    padding: 12px 20px;
    border-radius: 12px;
    display: flex;
    align-items: center;
    gap: 10px;
    color: #4ade80;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
}
.dot {
    inline-size: 8px; block-size: 8px; border-radius: 50%;
    background: #4ade80;
    box-shadow: 0 0 10px #4ade80;
}

.team-list {
    display: flex;
    flex-direction: column;
    gap: 15px;
}
.team-member {
    background: rgba(255, 255, 255, 0.03);
    padding: 15px;
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.05);
}
.team-member b { display: block; color: #f8fafc; font-size: 15px; }
.team-member span { display: block; color: #94a3b8; font-size: 12px; margin-block-start: 3px; font-family: 'JetBrains Mono', monospace; }

.main-content {
    padding: 50px;
}

.header-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-block-end: 40px;
}

.section-title {
    font-size: 24px;
    font-weight: 600;
    color: #f8fafc;
    margin-block-end: 20px;
    display: flex;
    align-items: center;
    gap: 15px;
}
.section-title::after {
    content: '';
    flex: 1;
    block-size: 1px;
    background: linear-gradient(90deg, rgba(255,255,255,0.1), transparent);
}

.desc {
    font-size: 16px;
    line-height: 1.8;
    color: #cbd5e1;
    margin-block-end: 40px;
}

.modules-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 20px;
}

.module-card {
    background: linear-gradient(145deg, rgba(30, 41, 59, 0.4), rgba(15, 23, 42, 0.4));
    border: 1px solid rgba(255,255,255,0.05);
    padding: 25px;
    border-radius: 16px;
    transition: all 0.3s ease;
}
.module-card:hover {
    transform: translateY(-5px);
    border-color: rgba(56, 189, 248, 0.5);
    box-shadow: 0 10px 30px rgba(56, 189, 248, 0.1);
}
.module-card h4 {
    margin: 0 0 10px 0;
    font-size: 18px;
    color: #38bdf8;
    display: flex;
    align-items: center;
    gap: 10px;
}
.module-card p {
    margin: 0;
    color: #94a3b8;
    font-size: 14px;
    line-height: 1.6;
}
.module-icon {
    inline-size: 30px; block-size: 30px; background: rgba(56, 189, 248, 0.1); border-radius: 8px;
    display: flex; align-items: center; justify-content: center; font-size: 14px;
}

@media (max-width: 900px) {
    .glass-panel { grid-template-columns: 1fr; }
    .sidebar { border-inline-end: none; border-block-end: 1px solid rgba(255,255,255,0.05); }
}
</style>
</head>
<body>

<div class="bg-shapes">
    <div class="shape shape-1"></div>
    <div class="shape shape-2"></div>
    <div class="shape shape-3"></div>
</div>

<div class="glass-panel">
    
    <!-- SIDEBAR -->
    <div class="sidebar">
        <div class="brand">
            <h1>SonicCrypt</h1>
            <p>v3.0 Secure System</p>
        </div>

        <div class="info-block status-badge">
            <div class="dot"></div>
            Completed & Operational
        </div>

        <div class="info-block">
            <h3>Project Timeline</h3>
            <div class="team-member">
                <b>Start:</b> <span>01 January 2026</span>
                <b style="margin-block-start:10px;">End:</b> <span>01 May 2026</span>
            </div>
        </div>

        <div class="info-block">
            <h3>Developer Team</h3>
            <div class="team-list">
                <div class="team-member">
                    <b>B. Shashi Raju</b>
                    <span>ID: ST#IS#9041</span>
                    <span>shashiraju812@gmail.com</span>
                </div>
                <div class="team-member">
                    <b>Bittlu Jatin</b>
                    <span>ID: ST#IS#9053</span>
                    <span>Bittlu.jatin@gmail.com</span>
                </div>
            </div>
        </div>
        
        <div class="info-block">
            <h3>Organization</h3>
            <div class="team-member">
                <b>Supraja Technologies</b>
                <span>Cyber Security Domain</span>
                <span>contact@suprajatechnologies.com</span>
            </div>
        </div>
    </div>

    <!-- MAIN CONTENT -->
    <div class="main-content">
        
        <div class="header-top">
            <div>
                <h2 class="section-title" style="margin-block-end: 5px;">Project Overview</h2>
                <p style="color:#64748b; margin:0; font-family:'JetBrains Mono', monospace; font-size:13px;">Advanced Audio Steganography System</p>
            </div>
            {LOGO_PLACEHOLDER}
        </div>

        <div class="desc">
            SonicCrypt is an advanced cybersecurity toolkit designed to hide sensitive information within audio files using the Least Significant Bit (LSB) steganography technique. The system integrates AES-128 Fernet encryption to guarantee that even if the steganography is detected, the underlying message remains entirely unreadable without the correct decryption key.
        </div>

        <h2 class="section-title">System Modules</h2>
        
        <div class="modules-grid">
            <div class="module-card">
                <h4><span class="module-icon">📊</span> Dashboard</h4>
                <p>Intuitive GUI interface with distinct tabs for Encoding, Decoding, Analyzing and Logs.</p>
            </div>
            <div class="module-card">
                <h4><span class="module-icon">⚙️</span> LSB Engine</h4>
                <p>Silently embeds text into WAV audio by modifying the least significant bits of audio frames.</p>
            </div>
            <div class="module-card">
                <h4><span class="module-icon">🔐</span> AES Fernet</h4>
                <p>Automatically generates Fernet keys to encrypt plain text before it is embedded in the audio.</p>
            </div>
            <div class="module-card">
                <h4><span class="module-icon">🔍</span> Steganalysis</h4>
                <p>Provides detection algorithms like Subtraction analysis, Hex viewer, and Spectrum graphing.</p>
            </div>
            <div class="module-card">
                <h4><span class="module-icon">📧</span> Secure Mail</h4>
                <p>Built-in SMTP client to securely email encoded WAV files along with professional instructions.</p>
            </div>
            <div class="module-card">
                <h4><span class="module-icon">🛡️</span> SHA-256 Hash</h4>
                <p>Calculates SHA-256 for both audio files and the extracted keys to verify data integrity.</p>
            </div>
        </div>

    </div>

</div>

</body>
</html>"""
    
    # Replace logo placeholder with actual logo or empty if not available
    if logo_url:
        logo_html = f'<div style="display:flex; justify-content:flex-end;"><img src="{logo_url}" alt="Logo" style="block-size: 80px; filter: drop-shadow(0 0 10px rgba(255,255,255,0.1));"></div>'
    else:
        logo_html = ""
    
    html_code = html_code.replace("{LOGO_PLACEHOLDER}", logo_html)
    
    try:
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.html', encoding='utf-8') as temp_file:
            temp_file.write(html_code)
            temp_file_path = temp_file.name
        webbrowser.open('file://' + os.path.realpath(temp_file_path))
    except Exception as e:
        messagebox.showerror("Error", f"Failed to open HTML file: {e}")

# ──────────────────────────────────────────────────────────────────────────────
#  MAIN APPLICATION
# ──────────────────────────────────────────────────────────────────────────────

class AudioStegApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("🔐  Advanced Audio Steganography")
        
        # Load custom app icon
        try:
            if os.name == 'nt':
                import ctypes
                myappid = 'supraja.audiosteg.2.0'
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
            
            icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
            if hasattr(sys, '_MEIPASS'):
                icon_path = os.path.join(sys._MEIPASS, "icon.ico")
                
            if os.path.exists(icon_path):
                self.root.iconbitmap(icon_path)
        except Exception as e:
            write_log(f"Warning: Failed to load app icon: {e}")

        self.root.geometry("1100x700")
        self.root.minsize(950, 620)
        self.root.configure(bg=BG_DARK)
        self.root.resizable(True, True)

        # State vars - pre-declared to fix IDE warnings
        self.encode_output_path = tk.StringVar()
        self.encode_key         = tk.StringVar()
        self.last_hash          = tk.StringVar()
        self.enc_filepath       = tk.StringVar()
        self.enc_capacity_var   = tk.StringVar(value="Capacity: — (select a file)")
        self.enc_char_count     = tk.StringVar(value="Characters: 0")
        self.dec_filepath       = tk.StringVar()
        self.dec_hash_var       = tk.StringVar(value="SHA-256: —")
        self.dec_key_var        = tk.StringVar()
        self.email_sender       = tk.StringVar(value=SMTP_USER)
        self.email_password     = tk.StringVar(value=SMTP_PASSWORD)
        self.email_smtp         = tk.StringVar(value=f"{SMTP_SERVER}:{SMTP_PORT}")
        self.email_receiver     = tk.StringVar()
        self.email_wav_path     = tk.StringVar()
        self.email_key_var      = tk.StringVar()
        self.email_status_var   = tk.StringVar(value="")
        self.log_status         = tk.StringVar(value="")
        self.enc_algo_var       = tk.StringVar(value=ALGO_NAMES[0])
        self.dec_algo_var       = tk.StringVar(value=ALGO_NAMES[0])
        self.dec_detected_algo  = tk.StringVar(value="Auto-Detect")
        self.anti_forensics_var = tk.BooleanVar(value=False)
        self.analyze_filepath   = tk.StringVar()
        
        from typing import Any
        self.sidebar: Any = None
        self._nav_buttons: dict = {}
        self.content: Any = None
        self._pages: dict = {}
        self.enc_msg_box: Any = None
        self.enc_status: Any = None
        self.dec_result: Any = None
        self.log_box: Any = None
        self.padlock_img: Any = None
        self.analyze_results: Any = None
        self.analyze_canvas: Any = None

        self._build_ui()
        self._nav_click("home")
        write_log("Application started.")

    # ──────────────────────────────────────────────────────────
    #  LAYOUT
    # ──────────────────────────────────────────────────────────
    def _build_ui(self):
        # ── Sidebar ──────────────────────────────────────────
        self.sidebar = tk.Frame(self.root, bg=BG_PANEL, width=200)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # ── Sidebar header with logo ────────────────────────
        header_frame = tk.Frame(self.sidebar, bg=BG_PANEL)
        header_frame.pack(pady=(16, 4), padx=12)
        
        # Try to load and display icon image
        self.icon_img = None
        try:
            from PIL import Image, ImageTk
            icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
            if hasattr(sys, '_MEIPASS'):
                icon_path = os.path.join(sys._MEIPASS, "icon.ico")
            
            if os.path.exists(icon_path):
                img = Image.open(icon_path)
                img = img.resize((32, 32), Image.Resampling.LANCZOS)
                self.icon_img = ImageTk.PhotoImage(img)
                icon_label = tk.Label(header_frame, image=self.icon_img, bg=BG_PANEL)
                icon_label.pack(side="left", padx=(0, 8))
        except Exception as e:
            write_log(f"Info: Icon image not loaded: {e}")
        
        # App name next to icon
        name_frame = tk.Frame(header_frame, bg=BG_PANEL)
        name_frame.pack(side="left", fill="both", expand=True)
        tk.Label(
            name_frame, text="🔐 SonicCrypt",
            font=("Consolas", 13, "bold"), fg=ACCENT, bg=BG_PANEL
        ).pack(anchor="w")
        tk.Label(
            name_frame, text="Audio Steganography",
            font=FONT_SMALL, fg=TEXT_SUB, bg=BG_PANEL
        ).pack(anchor="w")

        _sep(self.sidebar, bg=BORDER).pack(fill="x", padx=12, pady=8)

        self._nav_buttons = {}
        nav_items = [
            ("🏠", "home",    "Home"),
            ("🔒", "encode",  "Encode"),
            ("🔓", "decode",  "Decode"),
            ("🔍", "analyze", "Analyze"),
            ("📧", "email",   "Email"),
            ("📋", "logs",    "Logs"),
        ]
        for icon, key, label in nav_items:
            btn = tk.Button(
                self.sidebar, text=f" {icon}  {label}",
                font=FONT_BODY, fg=TEXT_MAIN, bg=BG_PANEL,
                activebackground=BG_CARD, activeforeground=ACCENT,
                relief="flat", bd=0, anchor="w", padx=18, pady=10,
                cursor="hand2",
                command=lambda k=key: self._nav_click(k)  # type: ignore
            )
            btn.pack(fill="x", pady=1)
            self._nav_buttons[key] = btn

        # Bottom info
        tk.Label(
            self.sidebar, text="v3.0 Full Enhanced",
            font=FONT_SMALL, fg=TEXT_SUB, bg=BG_PANEL
        ).pack(side="bottom", pady=10)

        # ── Main content area ────────────────────────────────
        self.content = tk.Frame(self.root, bg=BG_DARK)
        self.content.pack(side="left", fill="both", expand=True)

        # Build all pages (hidden by default)
        self._pages = {}
        self._build_home()
        self._build_encode()
        self._build_decode()
        self._build_analyze()
        self._build_email()
        self._build_logs()

    def _nav_click(self, key: str):
        for k, b in self._nav_buttons.items():
            if k == key:
                b.config(fg=ACCENT, bg=BG_CARD)
            else:
                b.config(fg=TEXT_MAIN, bg=BG_PANEL)

        for k, page in self._pages.items():
            page.pack_forget()
        self._pages[key].pack(fill="both", expand=True, padx=24, pady=20)

        if key == "logs":
            self._refresh_logs()

    # ──────────────────────────────────────────────────────────
    #  PAGE: HOME
    # ──────────────────────────────────────────────────────────
    def _build_home(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["home"] = p

        # Header Frame
        header_f = tk.Frame(p, bg=BG_DARK)
        header_f.pack(fill="x", anchor="w", pady=(0, 4))
        
        tk.Label(
            header_f, text="Advanced Audio Steganography",
            font=FONT_TITLE, fg=ACCENT, bg=BG_DARK
        ).pack(side="left")
        
        # ADDED HTML DEMO BUTTON HERE
        tk.Button(
            header_f, text="📋 Project Info", font=("Arial", 11, "bold"),
            bg="#ef4444", fg="#ffffff", relief="flat", cursor="hand2",
            padx=12, pady=4, command=open_html_demo
        ).pack(side="right")

        tk.Label(
            p, text="Hide encrypted secret messages inside WAV audio files using LSB technique.",
            font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK
        ).pack(anchor="w", pady=(0, 18))

        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 18))

        # Workflow card
        flow_card = _styled_frame(p, bg=BG_CARD)
        flow_card.pack(fill="x", pady=(0, 16), ipady=16, ipadx=16)

        _label(flow_card, "  📊  Processing Workflow", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 8))

        flow_steps = [
            ("1", "Convert Message to Binary",    "Text → ASCII bytes → bit stream"),
            ("2", "Encrypt with Fernet (AES-128)", "Symmetric key generated automatically"),
            ("3", "Embed into Audio Samples",      "Modify LSB of each audio frame byte"),
            ("4", "Generate Encoded WAV File",     "Saved to Output/ folder"),
            ("5", "Receiver Extracts LSB Bits",    "Reads embedded bit stream"),
            ("6", "Decrypt with Key",              "Fernet decryption restores plaintext"),
        ]
        for num, title, desc in flow_steps:
            row = _styled_frame(flow_card, bg=BG_CARD)
            row.pack(fill="x", padx=20, pady=3)

            tk.Label(row, text=f" ◈ {num}  ", font=("Consolas", 10, "bold"),
                     fg=ACCENT2, bg=BG_CARD).pack(side="left")
            tk.Label(row, text=f"{title:<35}", font=("Consolas", 10, "bold"),
                     fg=TEXT_MAIN, bg=BG_CARD).pack(side="left")
            tk.Label(row, text=desc, font=FONT_SMALL,
                     fg=TEXT_SUB, bg=BG_CARD).pack(side="left")

        # Feature badges
        badges_frame = _styled_frame(p, bg=BG_DARK)
        badges_frame.pack(fill="x", pady=6)
        _label(badges_frame, "  ✦  Key Features", font=FONT_HEADER,
               fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 10))

        badges_row1 = [
            ("🔐", "AES-128\nEncryption",   ACCENT),
            ("🎵", "Multi-Algorithm\nSteg",  ACCENT2),
            ("📧", "Secure Email\nDelivery", SUCCESS),
            ("🛡️", "SHA-256\nIntegrity",     WARNING),
            ("📋", "Activity\nLogging",      "#64748b"),
            ("📄", "Auto\nReports",          "#ec4899"),
        ]
        badges_row2 = [
            ("🔍", "Steganalysis\nDetection", ERROR),
            ("🧠", "AI-Adaptive\nEmbedding",  "#06b6d4"),
            ("📊", "Capacity\nEstimator",     SUCCESS),
            ("🕵️", "Anti-Forensics\nTechniques", WARNING),
            ("📦", "Metadata\nEmbedding",     ACCENT2),
            ("💻", "Standalone\nExecutable",   "#64748b"),
        ]
        for badge_set in [badges_row1, badges_row2]:
            row = _styled_frame(badges_frame, bg=BG_DARK)
            row.pack(fill="x")
            for icon, text, color in badge_set:
                card = tk.Frame(row, bg=BG_CARD, relief="flat",
                                highlightthickness=1, highlightbackground=color)
                card.pack(side="left", padx=6, pady=4, ipadx=10, ipady=8)
                tk.Label(card, text=icon, font=("Consolas", 20), bg=BG_CARD).pack()
                tk.Label(card, text=text, font=FONT_SMALL, fg=TEXT_MAIN, bg=BG_CARD,
                         justify="center").pack()

    # ──────────────────────────────────────────────────────────
    #  PAGE: ENCODE
    # ──────────────────────────────────────────────────────────
    def _build_encode(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["encode"] = p

        tk.Label(p, text="🔒  Encode Message into Audio",
                 font=FONT_TITLE, fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 4))
        tk.Label(p, text="Select a WAV file, type your secret message, and generate an encoded output.",
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK).pack(anchor="w", pady=(0, 14))
        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 16))

        # Two-column layout
        cols = _styled_frame(p, bg=BG_DARK)
        cols.pack(fill="both", expand=True)

        left  = _styled_frame(cols, bg=BG_CARD)
        right = _styled_frame(cols, bg=BG_CARD)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8), pady=0, ipady=16)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=0, ipady=16)

        # ── inset-inline-start: Input controls ──────────────────────────────
        _label(left, "  ① Algorithm & Options", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 6))

        algo_row = _styled_frame(left, bg=BG_CARD)
        algo_row.pack(fill="x", padx=16)
        _label(algo_row, "Algorithm:", font=FONT_SMALL, fg=TEXT_SUB, bg=BG_CARD).pack(side="left")
        algo_combo = ttk.Combobox(algo_row, textvariable=self.enc_algo_var,
                                  values=ALGO_NAMES, state="readonly", width=24)
        algo_combo.pack(side="left", padx=(8, 12))
        tk.Checkbutton(algo_row, text="\ud83d\udee1\ufe0f Anti-Forensics", variable=self.anti_forensics_var,
                       font=FONT_SMALL, fg=WARNING, bg=BG_CARD, selectcolor=BG_INPUT,
                       activebackground=BG_CARD, activeforeground=WARNING).pack(side="left")

        # ── Live info card ──────────────────────────────────────
        info_card = tk.Frame(left, bg="#0d1824", highlightthickness=1,
                             highlightbackground=ACCENT2)
        info_card.pack(fill="x", padx=16, pady=(8, 0))

        self._algo_desc_var = tk.StringVar()
        self._af_info_var   = tk.StringVar()

        ALGO_INFO = {
            "LSB Classic (1-bit)":
                "\u25b8  LSB Classic: 1 bit per sample. Max capacity, zero audio change.\n"
                "   Use for: general use, large messages, best compatibility.",
            "LSB Enhanced (2-bit)":
                "\u25b8  LSB Enhanced: 2 bits per sample = 2\u00d7 capacity.\n"
                "   Use for: large payloads. Slight statistical detectability.",
            "Spread Spectrum":
                "\u25b8  Spread Spectrum: bits scattered by key-derived seed.\n"
                "   Use for: high security. Harder to detect, same key required.",
            "AI-Adaptive":
                "\u25b8  AI-Adaptive: embeds only in HIGH-NOISE audio regions.\n"
                "   Use for: maximum stealth. Lower capacity than LSB.",
            "Metadata Embedding":
                "\u25b8  Metadata: hides data in WAV chunk header, NOT audio samples.\n"
                "   Use for: bit-perfect audio. Undetectable by audio analysis.",
        }
        AF_ON  = "\u25b8  Anti-Forensics ON: randomizes unused sample LSBs to defeat chi-square detection."
        AF_OFF = "\u25b8  Anti-Forensics OFF: unused bytes untouched. Faster, slight LSB bias possible."

        def _update_info(*_):
            self._algo_desc_var.set(ALGO_INFO.get(self.enc_algo_var.get(), ""))
            self._af_info_var.set(AF_ON if self.anti_forensics_var.get() else AF_OFF)

        self.enc_algo_var.trace_add("write", _update_info)
        self.anti_forensics_var.trace_add("write", _update_info)
        _update_info()

        tk.Label(info_card, textvariable=self._algo_desc_var,
                 font=FONT_SMALL, fg=ACCENT, bg="#0d1824",
                 justify="left", anchor="w").pack(fill="x", padx=10, pady=(7, 2))
        tk.Frame(info_card, bg=BORDER, height=1).pack(fill="x", padx=8)
        tk.Label(info_card, textvariable=self._af_info_var,
                 font=FONT_SMALL, fg=WARNING, bg="#0d1824",
                 justify="left", anchor="w").pack(fill="x", padx=10, pady=(2, 7))

        _sep(left, bg=BORDER).pack(fill="x", padx=16, pady=10)


        _label(left, "  ② Select Input WAV File", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))

        file_row = _styled_frame(left, bg=BG_CARD)
        file_row.pack(fill="x", padx=16)

        enc_entry = _entry(file_row, textvariable=self.enc_filepath, width=32)
        enc_entry.pack(side="left", fill="x", expand=True, ipady=5)
        _btn(file_row, "📂 Browse", self._enc_browse, color=ACCENT2, width=10
             ).pack(side="left", padx=(8, 0))

        # Capacity
        tk.Label(left, textvariable=self.enc_capacity_var,
                 font=FONT_SMALL, fg=SUCCESS, bg=BG_CARD).pack(anchor="w", padx=18, pady=4)

        _sep(left, bg=BORDER).pack(fill="x", padx=16, pady=10)

        _label(left, "  ③ Enter Secret Message", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))
        self.enc_msg_box = _scrolled_text(left, height=7)
        self.enc_msg_box.pack(fill="x", padx=16)
        self.enc_msg_box.bind("<KeyRelease>", self._enc_update_count)

        tk.Label(left, textvariable=self.enc_char_count,
                 font=FONT_SMALL, fg=TEXT_SUB, bg=BG_CARD).pack(anchor="e", padx=18, pady=2)

        _sep(left, bg=BORDER).pack(fill="x", padx=16, pady=10)

        _btn(left, "🔒  Encode & Save", self._encode_action, color=ACCENT, width=22
             ).pack(padx=16, pady=8, anchor="w")

        # ── inset-inline-end: Results ────────────────────────────────────
        _label(right, "  ④ Encoding Results", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 8))

        def _result_row(lbl, var, copy_cmd=None):
            row = _styled_frame(right, bg=BG_CARD)
            row.pack(fill="x", padx=16, pady=4)
            tk.Label(row, text=lbl, font=FONT_SMALL, fg=TEXT_SUB,
                     bg=BG_CARD, width=16, anchor="w").pack(side="left")
            e = tk.Entry(row, textvariable=var, font=FONT_CODE,
                         bg=BG_INPUT, fg=ACCENT, relief="flat", bd=0,
                         highlightthickness=1, highlightbackground=BORDER,
                         state="readonly", readonlybackground=BG_INPUT)
            e.pack(side="left", fill="x", expand=True, ipady=4)
            if copy_cmd:
                _btn(row, "📋", copy_cmd, color=BG_CARD, width=2).pack(side="left", padx=4)

        _result_row("Output File:", self.encode_output_path, self._copy_output_path)
        _result_row("Fernet Key:", self.encode_key, self._copy_key)
        _result_row("SHA-256 Hash:", self.last_hash)

        _sep(right, bg=BORDER).pack(fill="x", padx=16, pady=12)

        _label(right, "  ⑤ Status", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))
        self.enc_status = _scrolled_text(right, height=6, state="disabled")
        self.enc_status.pack(fill="both", expand=True, padx=16)

    def _enc_browse(self):
        path = filedialog.askopenfilename(
            title="Select WAV file",
            filetypes=[("WAV Audio", "*.wav"), ("All Files", "*.*")]
        )
        if path:
            self.enc_filepath.set(path)
            algo = self.enc_algo_var.get()
            cap = estimate_capacity(path, algo)
            self.enc_capacity_var.set(
                f"Capacity ({algo}): {cap:,} chars"
            )

    def _enc_update_count(self, event=None):
        n = len(self.enc_msg_box.get("1.0", "end-1c"))
        self.enc_char_count.set(f"Characters: {n:,}")

    def _encode_action(self):
        audio_path = self.enc_filepath.get().strip()
        message    = self.enc_msg_box.get("1.0", "end-1c").strip()

        if not audio_path:
            messagebox.showerror("Error", "Please select a WAV file.")
            return
        if not os.path.exists(audio_path):
            messagebox.showerror("Error", "Selected file does not exist.")
            return
        if not message:
            messagebox.showerror("Error", "Please enter a secret message.")
            return

        threading.Thread(target=self._do_encode, args=(audio_path, message), daemon=True).start()

    def _do_encode(self, audio_path: str, message: str):
        algo_name = self.enc_algo_var.get()
        use_af = self.anti_forensics_var.get()
        self._enc_log(f"⏳ Encoding with {algo_name}" + (" + Anti-Forensics" if use_af else "") + " …")
        try:
            key = Fernet.generate_key()
            f   = Fernet(key)
            cipher_text = f.encrypt(message.encode()).decode()

            file_name   = os.path.basename(audio_path)
            output_path = os.path.join("Output", file_name)

            # Prepend algorithm header so receiver can auto-detect
            ALGO_HEADER = f"ALGO:{algo_name}||"
            payload = ALGO_HEADER + cipher_text

            algo = ALGORITHMS[algo_name]
            algo["encode"](audio_path, output_path, payload, fernet_key=key)

            # Apply anti-forensics if enabled (only for sample-based algos)
            if use_af and algo_name != "Metadata Embedding":
                import wave as _w
                aw = _w.open(output_path, "rb")
                params = aw.getparams()
                frames = bytearray(aw.readframes(aw.getnframes()))
                aw.close()
                used = get_used_indices_lsb(len(cipher_text))
                apply_anti_forensics(frames, used)
                ow = _w.open(output_path, "wb")
                ow.setparams(params)
                ow.writeframes(bytes(frames))
                ow.close()
                self._enc_log("   🛡️ Anti-forensics applied")

            # Hash
            digest = sha256_file(output_path)

            # Update state vars (thread-safe via after)
            self.root.after(0, lambda: self.encode_output_path.set(os.path.abspath(output_path)))  # type: ignore
            self.root.after(0, lambda: self.encode_key.set(key.decode()))  # type: ignore
            short_digest = str(digest)[0:48] + '…'  # type: ignore
            self.root.after(0, lambda m=short_digest: self.last_hash.set(m))  # type: ignore

            digest_16 = str(digest)[0:16]  # type: ignore
            write_log(f"ENCODE | input={audio_path} | output={output_path} | sha256={digest_16}…")

            self._enc_log(f"✅ Encoded successfully!")
            self._enc_log(f"   Output : {output_path}")
            self._enc_log(f"   Key    : {key.decode()[:32]}…")
            digest_32 = str(digest)[0:32]
            self._enc_log(f"   SHA-256: {digest_32}…")
            self.root.after(0, lambda: messagebox.showinfo(
                "Success",
                f"Message encoded and saved to:\n{output_path}\n\n"
                f"🔑 Key has been copied to the results panel.\n"
                f"Share the key and audio file with the receiver."
            ))  # type: ignore
        except Exception as ex:
            err_msg = str(ex)
            self._enc_log(f"❌ Error: {err_msg}")
            self.root.after(0, lambda m=err_msg: messagebox.showerror("Encode Error", m))  # type: ignore

    def _enc_log(self, msg: str):
        def _do():
            self.enc_status.config(state="normal")
            self.enc_status.insert("end", msg + "\n")
            self.enc_status.see("end")
            self.enc_status.config(state="disabled")
        self.root.after(0, _do)  # type: ignore

    def _copy_output_path(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.encode_output_path.get())

    def _copy_key(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.encode_key.get())

    # ──────────────────────────────────────────────────────────
    #  PAGE: DECODE
    # ──────────────────────────────────────────────────────────
    def _build_decode(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["decode"] = p

        tk.Label(p, text="🔓  Decode Message from Audio",
                 font=FONT_TITLE, fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 4))
        tk.Label(p, text="Select an encoded WAV file and provide the Fernet key to reveal the hidden message.",
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK).pack(anchor="w", pady=(0, 14))
        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 16))

        card = _styled_frame(p, bg=BG_CARD)
        card.pack(fill="both", expand=True, ipady=16)

        # Auto-detect info
        _label(card, "  ① Algorithm Detection", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 6))
        info_row = _styled_frame(card, bg=BG_INPUT)
        info_row.pack(fill="x", padx=16, pady=(0, 4))
        tk.Label(info_row, text="  🧠 Algorithm:", font=FONT_SMALL, fg=TEXT_SUB,
                 bg=BG_INPUT).pack(side="left", padx=(8, 4), pady=6)
        tk.Label(info_row, textvariable=self.dec_detected_algo,
                 font=("Consolas", 10, "bold"), fg=SUCCESS, bg=BG_INPUT).pack(side="left")
        tk.Label(info_row,
                 text="  → Automatically read from the encoded file. No manual selection needed.",
                 font=FONT_SMALL, fg=TEXT_SUB, bg=BG_INPUT).pack(side="left", padx=4)

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=10)

        # File picker
        _label(card, "  ② Select Encoded WAV File", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))

        fr = _styled_frame(card, bg=BG_CARD)
        fr.pack(fill="x", padx=16)
        _entry(fr, textvariable=self.dec_filepath, width=50).pack(
            side="left", fill="x", expand=True, ipady=5)
        _btn(fr, "📂 Browse", self._dec_browse, color=ACCENT2, width=10
             ).pack(side="left", padx=(8, 0))

        tk.Label(card, textvariable=self.dec_hash_var,
                 font=FONT_SMALL, fg=TEXT_SUB, bg=BG_CARD).pack(anchor="w", padx=18, pady=4)

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=10)

        # Key entry
        _label(card, "  ③ Paste Fernet Decryption Key", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))

        key_row = _styled_frame(card, bg=BG_CARD)
        key_row.pack(fill="x", padx=16)
        _entry(key_row, textvariable=self.dec_key_var, width=58).pack(
            side="left", fill="x", expand=True, ipady=5)

        # Paste from clipboard
        def _paste_key():
            try:
                self.dec_key_var.set(self.root.clipboard_get())
            except Exception:
                pass
        _btn(key_row, "📋 Paste", _paste_key, color=BG_CARD, width=8
             ).pack(side="left", padx=(8, 0))

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=10)

        _btn(card, "🔓  Decode & Reveal", self._decode_action, color=SUCCESS, width=22
             ).pack(padx=16, pady=4, anchor="w")

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=10)

        # Result
        _label(card, "  ④ Revealed Secret Message", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 6))
        self.dec_result = _scrolled_text(card, height=8, state="disabled")
        self.dec_result.pack(fill="both", expand=True, padx=16, pady=(0, 16))

    def _dec_browse(self):
        path = filedialog.askopenfilename(
            title="Select encoded WAV file",
            filetypes=[("WAV Audio", "*.wav"), ("All Files", "*.*")]
        )
        if path:
            self.dec_filepath.set(path)
            digest = sha256_file(path)
            digest_48 = str(digest)[0:48]
            self.dec_hash_var.set(f"SHA-256: {digest_48}…")

    def _decode_action(self):
        file_path = self.dec_filepath.get().strip()
        key_str   = self.dec_key_var.get().strip()

        if not file_path:
            messagebox.showerror("Error", "Please select a WAV file.")
            return
        if not os.path.exists(file_path):
            messagebox.showerror("Error", "File not found.")
            return
        if not key_str:
            messagebox.showerror("Error", "Please enter the Fernet key.")
            return

        threading.Thread(target=self._do_decode, args=(file_path, key_str), daemon=True).start()

    def _do_decode(self, file_path: str, key_str: str):
        try:
            key = key_str.encode()

            HEADER_PREFIX = "ALGO:"
            HEADER_SEP    = "||"
            detected_algo = None
            raw_payload   = None

            # Always try LSB Classic first — it's the most common and
            # handles both new (with ALGO: header) and legacy files
            priority_order = (
                ["LSB Classic (1-bit)"] +
                [n for n in ALGORITHMS if n != "LSB Classic (1-bit)"]
            )

            for algo_name in priority_order:
                algo = ALGORITHMS[algo_name]
                try:
                    raw = algo["decode"](file_path, fernet_key=key)
                    if raw.startswith(HEADER_PREFIX) and HEADER_SEP in raw:
                        sep_idx       = raw.index(HEADER_SEP)
                        detected_algo = raw[len(HEADER_PREFIX):sep_idx]
                        raw_payload   = raw[sep_idx + len(HEADER_SEP):]
                        break
                except Exception:
                    continue

            # Fallback: legacy file encoded before v3.0 (no ALGO: header)
            if detected_algo is None:
                from steg_algorithms import lsb_decode as _lsb_decode
                try:
                    raw_payload   = _lsb_decode(file_path)
                    detected_algo = "LSB Classic (1-bit) [legacy / no header]"
                except Exception as leg_err:
                    raise ValueError(
                        f"Could not detect any hidden message in this file.\n\n"
                        f"Possible reasons:\n"
                        f"  \u2022 Wrong audio file (not encoded with this tool)\n"
                        f"  \u2022 File was re-saved or modified after encoding\n"
                        f"  \u2022 Corruption during transfer\n\n"
                        f"Detail: {leg_err}"
                    ) from leg_err


            # Step 2: Update detected algo label in UI
            self.root.after(0, lambda a=detected_algo: self.dec_detected_algo.set(a))  # type: ignore

            # Step 3: Decrypt
            f   = Fernet(key)
            msg = f.decrypt(raw_payload.encode()).decode()
            write_log(f"DECODE | algo={detected_algo} | file={file_path} | success=True")
            self.root.after(0, lambda: self._dec_show_result(msg))  # type: ignore
        except InvalidToken:
            write_log(f"DECODE | file={file_path} | success=False | reason=InvalidToken")
            self.root.after(0, lambda: messagebox.showerror(
                "Decode Error",
                "Invalid Key!\nThe provided Fernet key cannot decrypt this message.\n"
                "Make sure you copied the full key from the Encode tab."))  # type: ignore
        except Exception as ex:
            err_msg = str(ex)
            write_log(f"DECODE | file={file_path} | success=False | reason={err_msg}")
            self.root.after(0, lambda m=err_msg: messagebox.showerror("Decode Error", m))  # type: ignore

    def _dec_show_result(self, msg: str):
        self.dec_result.config(state="normal")
        self.dec_result.delete("1.0", "end")
        self.dec_result.insert("end", msg)
        self.dec_result.config(state="disabled")
        algo = self.dec_detected_algo.get()
        messagebox.showinfo("🔓 Decoded!", f"Secret message revealed successfully!\n\n🧠 Algorithm used: {algo}")

    # ──────────────────────────────────────────────────────────
    #  PAGE: ANALYZE (STEGANALYSIS)
    # ──────────────────────────────────────────────────────────
    def _build_analyze(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["analyze"] = p

        tk.Label(p, text="🔍  Steganalysis Detection",
                 font=FONT_TITLE, fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 4))
        tk.Label(p, text="Analyze a WAV file to detect hidden steganographic content.",
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK).pack(anchor="w", pady=(0, 14))
        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 16))

        # File selector
        top_row = _styled_frame(p, bg=BG_DARK)
        top_row.pack(fill="x")
        _entry(top_row, textvariable=self.analyze_filepath, width=50).pack(
            side="left", fill="x", expand=True, ipady=5)
        _btn(top_row, "📂 Browse", self._analyze_browse, color=ACCENT2, width=10
             ).pack(side="left", padx=(8, 0))
        _btn(top_row, "🔍 Analyze", self._run_analysis, color=ACCENT, width=12
             ).pack(side="left", padx=(8, 0))

        # Two columns: results text + histogram
        cols = _styled_frame(p, bg=BG_DARK)
        cols.pack(fill="both", expand=True, pady=(12, 0))

        left = _styled_frame(cols, bg=BG_CARD)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8), ipady=10)
        _label(left, "  📊  Analysis Results", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 6))
        self.analyze_results = _scrolled_text(left, height=18, state="disabled")
        self.analyze_results.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        right = _styled_frame(cols, bg=BG_CARD)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0), ipady=10)
        _label(right, "  📈  LSB Histogram", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 6))
        self.analyze_canvas = tk.Canvas(right, bg=BG_INPUT, highlightthickness=0, height=300)
        self.analyze_canvas.pack(fill="both", expand=True, padx=16, pady=(0, 12))

    def _analyze_browse(self):
        path = filedialog.askopenfilename(
            title="Select WAV file to analyze",
            filetypes=[("WAV Audio", "*.wav"), ("All Files", "*.*")])
        if path:
            self.analyze_filepath.set(path)

    def _run_analysis(self):
        path = self.analyze_filepath.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Please select a valid WAV file.")
            return
        threading.Thread(target=self._do_analysis, args=(path,), daemon=True).start()

    def _do_analysis(self, path):
        try:
            results = analyze_file(path)
            write_log(f"ANALYZE | file={path} | score={results['detection_score']}")

            score = results["detection_score"]
            if score >= 70:
                score_color = ERROR
                bar_char = "█"
            elif score >= 40:
                score_color = WARNING
                bar_char = "█"
            else:
                score_color = SUCCESS
                bar_char = "█"

            bar = bar_char * (score // 5) + "░" * (20 - score // 5)

            text = (
                f"  FILE INFO\n"
                f"  ─────────────────────────────────\n"
                f"  File      : {results['file']}\n"
                f"  Frames    : {results['frames']:,}\n"
                f"  Channels  : {results['channels']}\n"
                f"  Bit Depth : {results['sampwidth'] * 8}-bit\n"
                f"  Rate      : {results['framerate']:,} Hz\n\n"
                f"  CHI-SQUARE TEST\n"
                f"  ─────────────────────────────────\n"
                f"  χ² Statistic : {results['chi_square']}\n"
                f"  Degrees Free : {results['chi_df']}\n"
                f"  χ²/df Ratio  : {results['chi_ratio']}\n"
                f"  (Low ratio → steganography likely)\n\n"
                f"  LSB DISTRIBUTION\n"
                f"  ─────────────────────────────────\n"
                f"  0-bits  : {results['lsb_zeros']:,}  ({(1-results['lsb_ratio'])*100:.2f}%)\n"
                f"  1-bits  : {results['lsb_ones']:,}  ({results['lsb_ratio']*100:.2f}%)\n"
                f"  Entropy : {results['lsb_entropy']}\n"
                f"  Verdict : {results['lsb_verdict']}\n\n"
                f"  RUNS TEST\n"
                f"  ─────────────────────────────────\n"
                f"  Runs Ratio : {results['runs_ratio']}\n"
                f"  (Close to 1.0 = random = suspicious)\n\n"
                f"  DETECTION CONFIDENCE\n"
                f"  ─────────────────────────────────\n"
                f"  [{bar}] {score}%\n"
                f"  ▸ {results['verdict']}\n"
            )

            def _update():
                self.analyze_results.config(state="normal")
                self.analyze_results.delete("1.0", "end")
                self.analyze_results.insert("end", text)
                self.analyze_results.config(state="disabled")
                self._draw_histogram(results.get("lsb_histogram", []))
            self.root.after(0, _update)

        except Exception as ex:
            self.root.after(0, lambda m=str(ex): messagebox.showerror("Analysis Error", m))

    def _draw_histogram(self, freq):
        c = self.analyze_canvas
        c.delete("all")
        if not freq:
            return
        w = c.winfo_width() or 400
        h = c.winfo_height() or 280
        margin = 30
        max_f = max(freq) if max(freq) > 0 else 1
        bar_w = max(1, (w - 2 * margin) / 256)
        for i in range(256):
            bh = (freq[i] / max_f) * (h - 2 * margin)
            x0 = margin + i * bar_w
            y0 = h - margin - bh
            x1 = x0 + bar_w
            y1 = h - margin
            color = ACCENT if i % 2 == 0 else ACCENT2
            c.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
        c.create_text(w // 2, 12, text="Sample Value Distribution (0-255)",
                      fill=TEXT_SUB, font=FONT_SMALL)
        c.create_text(margin - 5, margin, text="▲", fill=TEXT_SUB, font=FONT_SMALL, anchor="e")
        c.create_text(w - margin, h - margin + 12, text="255→", fill=TEXT_SUB, font=FONT_SMALL)

    # ──────────────────────────────────────────────────────────
    #  PAGE: EMAIL
    # ──────────────────────────────────────────────────────────
    def _build_email(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["email"] = p

        tk.Label(p, text="📧  Send Encoded Audio via Email",
                 font=FONT_TITLE, fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 4))
        tk.Label(p, text="Send the encoded WAV file and Fernet key to the receiver's email securely.",
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK).pack(anchor="w", pady=(0, 14))
        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 16))

        card = _styled_frame(p, bg=BG_CARD)
        card.pack(fill="both", expand=True, ipady=16)

        def labeled_entry(lbl, var, placeholder="", readonly=False):
            row = _styled_frame(card, bg=BG_CARD)
            row.pack(fill="x", padx=16, pady=5)
            tk.Label(row, text=lbl, font=FONT_SMALL, fg=TEXT_SUB,
                     bg=BG_CARD, width=20, anchor="w").pack(side="left")
            e = _entry(row, textvariable=var, width=50)
            if readonly:
                e.config(state="readonly", readonlybackground=BG_INPUT)
            e.pack(side="left", fill="x", expand=True, ipady=5)

        _label(card, "  SMTP Configuration", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(12, 10))

        labeled_entry("Sender (From):", self.email_sender, readonly=False)
        
        # Password Field (with mask)
        pwd_row = _styled_frame(card, bg=BG_CARD)
        pwd_row.pack(fill="x", padx=16, pady=5)
        tk.Label(pwd_row, text="SMTP Password:", font=FONT_SMALL, fg=TEXT_SUB,
                 bg=BG_CARD, width=20, anchor="w").pack(side="left")
        pwd_entry = _entry(pwd_row, textvariable=self.email_password, show="*", width=50)
        pwd_entry.pack(side="left", fill="x", expand=True, ipady=5)
        
        labeled_entry("SMTP Server:",   self.email_smtp,   readonly=True)

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=10)

        _label(card, "  Message Details", font=FONT_HEADER,
               fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=16, pady=(0, 10))

        labeled_entry("Receiver (To):", self.email_receiver)

        # WAV path (auto-filled from encode)
        wav_row = _styled_frame(card, bg=BG_CARD)
        wav_row.pack(fill="x", padx=16, pady=5)
        tk.Label(wav_row, text="Encoded WAV File:", font=FONT_SMALL, fg=TEXT_SUB,
                 bg=BG_CARD, width=20, anchor="w").pack(side="left")
        _entry(wav_row, textvariable=self.email_wav_path, width=38).pack(
            side="left", fill="x", expand=True, ipady=5)
        _btn(wav_row, "🔗 From Encode", self._email_fill_from_encode,
             color=ACCENT2, width=14).pack(side="left", padx=(8, 0))
        _btn(wav_row, "📂 Browse", self._email_browse_wav,
             color=ACCENT2, width=10).pack(side="left", padx=(4, 0))

        # Key
        key_row = _styled_frame(card, bg=BG_CARD)
        key_row.pack(fill="x", padx=16, pady=5)
        tk.Label(key_row, text="Fernet Key:", font=FONT_SMALL, fg=TEXT_SUB,
                 bg=BG_CARD, width=20, anchor="w").pack(side="left")
        _entry(key_row, textvariable=self.email_key_var, width=38).pack(
            side="left", fill="x", expand=True, ipady=5)
        _btn(key_row, "🔗 From Encode", self._email_fill_key_from_encode,
             color=ACCENT2, width=14).pack(side="left", padx=(8, 0))

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=12)

        send_row = _styled_frame(card, bg=BG_CARD)
        send_row.pack(fill="x", padx=16)
        _btn(send_row, "📧  Send Email", self._send_email_action, color=SUCCESS, width=20
             ).pack(side="left")
        tk.Label(send_row, textvariable=self.email_status_var,
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_CARD).pack(side="left", padx=14)

        _sep(card, bg=BORDER).pack(fill="x", padx=16, pady=12)

        # Info box
        info = _styled_frame(card, bg=BG_INPUT)
        info.pack(fill="x", padx=16, pady=(0, 16))
        lines = [
            "  ℹ️  SMTP Setup Requirements:",
            "  • Gmail account with 2-Step Verification enabled",
            "  • App Password generated from Google Account → Security",
            "  • 16-character App Password saved (shown only once)",
            f"  • Preconfigured sender: {SMTP_USER}",
        ]
        for ln in lines:
            tk.Label(info, text=ln, font=FONT_SMALL, fg=TEXT_SUB,
                     bg=BG_INPUT, anchor="w").pack(fill="x", padx=8, pady=1)

    def _email_fill_from_encode(self):
        self.email_wav_path.set(self.encode_output_path.get())

    def _email_fill_key_from_encode(self):
        self.email_key_var.set(self.encode_key.get())

    def _email_browse_wav(self):
        path = filedialog.askopenfilename(
            title="Select encoded WAV", filetypes=[("WAV Audio", "*.wav")])
        if path:
            self.email_wav_path.set(path)

    def _send_email_action(self):
        receiver = self.email_receiver.get().strip()
        wav_path = self.email_wav_path.get().strip()
        key      = self.email_key_var.get().strip()

        if not re.match(r"[^@]+@[^@]+\.[^@]+", receiver):
            messagebox.showerror("Error", "Invalid receiver email address.")
            return
        if not wav_path or not os.path.exists(wav_path):
            messagebox.showerror("Error", "Please provide a valid encoded WAV file path.")
            return
        if not key:
            messagebox.showerror("Error", "Please provide the Fernet key.")
            return

        self.email_status_var.set("⏳ Sending …")
        threading.Thread(
            target=self._do_send_email,
            args=(receiver, wav_path, key), daemon=True
        ).start()

    def _do_send_email(self, receiver: str, wav_path: str, key: str):
        try:
            # ── Get SMTP credentials from UI (with fallback to env vars) ──
            smtp_user = self.email_sender.get().strip()
            smtp_pass = self.email_password.get().strip()
            
            if not smtp_user or not smtp_pass:
                raise ValueError("Please enter SMTP email and password.")
            
            # ── Auto-detect algorithm directly from the WAV file ──────────
            detected_algo = detect_algo_from_wav(wav_path)
            send_email(receiver, key, wav_path, algo=detected_algo, 
                      smtp_user=smtp_user, smtp_password=smtp_pass)
            write_log(f"EMAIL | to={receiver} | wav={wav_path} | algo={detected_algo}")
            
            # Clear password after successful send (security best practice)
            self.root.after(0, lambda: self.email_password.set(""))  # type: ignore
            self.root.after(0, lambda: self.email_status_var.set(""))  # type: ignore
            self.root.after(0, lambda a=detected_algo: messagebox.showinfo(
                "Email Sent ✅",
                f"✅ Email sent successfully to:\n{receiver}\n\n"
                f"📎 Attached: {os.path.basename(wav_path)}\n"
                f"🔐 Decryption key included in email body.\n"
                f"🧠 Algorithm auto-detected: {a}\n\n"
                f"The receiver can decode it using the\n"
                f"[Decode] tab of the AudioSteg application."
            ))  # type: ignore
        except Exception as ex:
            err_msg = str(ex)
            write_log(f"EMAIL | to={receiver} | error={err_msg}")
            self.root.after(0, lambda: self.email_status_var.set(""))  # type: ignore
            self.root.after(0, lambda m=err_msg: messagebox.showerror("Email Error", m))  # type: ignore

    # ──────────────────────────────────────────────────────────
    #  PAGE: LOGS
    # ──────────────────────────────────────────────────────────
    def _build_logs(self):
        p = _styled_frame(self.content, bg=BG_DARK)
        self._pages["logs"] = p

        tk.Label(p, text="📋  Activity Logs & Reports",
                 font=FONT_TITLE, fg=ACCENT, bg=BG_DARK).pack(anchor="w", pady=(0, 4))
        tk.Label(p, text="Full audit trail of all encode, decode, and email operations.",
                 font=FONT_BODY, fg=TEXT_SUB, bg=BG_DARK).pack(anchor="w", pady=(0, 14))
        _sep(p, bg=BORDER).pack(fill="x", pady=(0, 16))

        toolbar = _styled_frame(p, bg=BG_DARK)
        toolbar.pack(fill="x", pady=(0, 10))
        _btn(toolbar, "🔄 Refresh",         self._refresh_logs,   color=ACCENT,  width=14).pack(side="left", padx=(0, 8))
        _btn(toolbar, "📄 Generate Report", self._gen_report,     color=WARNING, width=18).pack(side="left", padx=(0, 8))
        _btn(toolbar, "🗑️ Clear Logs",      self._clear_logs,     color=ERROR,   width=14).pack(side="left")

        self.log_box = _scrolled_text(p, height=22, state="disabled")
        self.log_box.pack(fill="both", expand=True)

        tk.Label(p, textvariable=self.log_status,
                 font=FONT_SMALL, fg=SUCCESS, bg=BG_DARK).pack(anchor="w", pady=4)

    def _refresh_logs(self):
        self.log_box.config(state="normal")
        self.log_box.delete("1.0", "end")
        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.log_box.insert("end", content if content else "(No log entries yet)")
        else:
            self.log_box.insert("end", "(No log file found)")
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def _gen_report(self):
        if not os.path.exists(LOG_FILE):
            messagebox.showwarning("No Logs", "No activity log found to generate a report.")
            return

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = os.path.join(LOG_DIR, f"report_{ts}.txt")

        with open(LOG_FILE, "r", encoding="utf-8") as fh:
            log_content = fh.read()

        sep = "=" * 70
        now_str = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_abs = os.path.abspath(LOG_FILE)

        report = (
            f"{sep}\n"
            f"       ADVANCED AUDIO STEGANOGRAPHY — ACTIVITY REPORT\n"
            f"{sep}\n"
            f"Generated : {now_str}\n"
            f"Log File  : {log_abs}\n"
            f"{sep}\n"
            f"\n"
            f"{log_content}\n"
            f"\n"
            f"{sep}\n"
            f"END OF REPORT\n"
        )

        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write(report)

        write_log(f"REPORT | generated={report_path}")
        self._refresh_logs()
        self.log_status.set(f"✅ Report saved: {report_path}")
        messagebox.showinfo("Report Generated", f"Report saved to:\n{report_path}")

    def _clear_logs(self):
        if not messagebox.askyesno("Clear Logs", "Are you sure you want to clear all logs?"):
            return
        with open(LOG_FILE, "w", encoding="utf-8") as fh:
            fh.write("")
        write_log("Logs cleared by user.")
        self._refresh_logs()
        self.log_status.set("🗑️ Logs cleared.")


# ──────────────────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # ── Validate SMTP credentials (for email functionality) ────────────────
    if not SMTP_USER or not SMTP_PASSWORD:
        # Silently log the missing credentials - email feature will be disabled
        write_log("INFO: SMTP credentials not configured. Email functionality disabled.")
    
    root = tk.Tk()
    app  = AudioStegApp(root)
    root.mainloop()
