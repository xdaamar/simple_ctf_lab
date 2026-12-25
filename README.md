<div align="center">

<pre>
   ███████╗ ██████╗██╗          █████╗ ██████╗ ███████╗███╗   ██╗ █████╗
   ██╔════╝██╔════╝██║         ██╔══██╗██╔══██╗██╔════╝████╗  ██║██╔══██╗
   ███████╗██║     ██║         ███████║██████╔╝█████╗  ██╔██╗ ██║███████║
   ╚════██║██║     ██║         ██╔══██║██╔══██╗██╔══╝  ██║╚██╗██║██╔══██║
   ███████║╚██████╗███████╗    ██║  ██║██║  ██║███████╗██║ ╚████║██║  ██║
   ╚══════╝ ╚═════╝╚══════╝    ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝
</pre>

<h3>Portable Cyber Security, CTF &amp; Penetration Testing Arena</h3>

<p>
  <strong>31 Hands-On Challenges</strong> &bull;
  <strong>6 Security Domains</strong> &bull;
  <strong>Zero External Dependencies</strong> &bull;
  <strong>Neo-Brutalism Command Center</strong>
</p>

<p>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+"></a>
  <img src="https://img.shields.io/badge/Dependencies-ZERO-34D399?style=for-the-badge&labelColor=111111" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Challenges-31_Labs-FFE600?style=for-the-badge&labelColor=111111" alt="31 Labs">
  <img src="https://img.shields.io/badge/Web-OWASP_Top_10-FF6B6B?style=for-the-badge&labelColor=111111" alt="OWASP Top 10">
  <img src="https://img.shields.io/badge/OS-Windows_%7C_Linux_%7C_Kali-38BDF8?style=for-the-badge&labelColor=111111" alt="Cross-Platform">
</p>

<table>
  <tr>
    <td align="center">
      <img src="assets/icons/flag.png" width="20" height="20" align="absmiddle" alt="Flag Icon">&nbsp;
      <strong>Standard Flag Format:</strong> <code>SCL{...}</code> &nbsp;|&nbsp;
      <img src="assets/icons/terminal.png" width="20" height="20" align="absmiddle" alt="Author Icon">&nbsp;
      <strong>Author:</strong> <a href="https://github.com/xdaamar"><code>@xdaamar</code></a>
    </td>
  </tr>
</table>

</div>

---

## <img src="assets/icons/bolt.png" width="24" height="24" align="absmiddle" alt="Overview"> System Architecture

**SCL Arena** is engineered as a lightweight, self-contained penetration testing laboratory built entirely with the **Python 3 standard library**. A single **Neo-Brutalism Command Center** (`lab_dashboard.py` on port `:8000`) orchestrates **six isolated challenge engines** (`:8081` through `:8086`). Each lab remains sealed behind an **Ice / Frozen Lock** until explicitly started, allowing learners to host the entire arena on Windows or Linux while attacking target ports cleanly from a **Kali Linux VM** or local web browser.

<div align="center">
  <img src="assets/architecture_diagram.jpg" width="94%" alt="SCL Arena Technical Architecture Diagram">
  <br>
  <sub><em>End-to-end orchestration from Attacker Workstation (Browser &amp; Kali Linux) through the SCL Arena Command Center to 6 Independent Lab Engines.</em></sub>
</div>

---

## <img src="assets/icons/rocket.png" width="24" height="24" align="absmiddle" alt="Features"> Core Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/icons/snowflake.png" width="20" height="20" align="absmiddle" alt="Ice Lock">&nbsp;
      <strong>Ice / Frozen Lab Lock System</strong><br>
      Every category page stays visually frozen behind a blurred frost overlay until the user starts its dedicated lab engine—preventing accidental spoilers and mimicking real CTF instance deployment.
    </td>
    <td width="50%" valign="top">
      <img src="assets/icons/globe.png" width="20" height="20" align="absmiddle" alt="Standalone Web">&nbsp;
      <strong>12 Standalone Realistic Web Targets</strong><br>
      No shared navigation bar across challenges. Each vulnerability lives inside an independent, realistic light-mode or dark-mode web application (banking portal, cloud drive, NOC monitor, API gateway, certificate engine).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/icons/terminal.png" width="20" height="20" align="absmiddle" alt="Multi-Engine">&nbsp;
      <strong>Multi-Engine Network Isolation</strong><br>
      Each security domain binds independently (default <code>0.0.0.0</code>) with configurable IP and port settings—ready out of the box for Host-to-Kali VM network labs.
    </td>
    <td width="50%" valign="top">
      <img src="assets/icons/key.png" width="20" height="20" align="absmiddle" alt="Dynamic Flags">&nbsp;
      <strong>Dynamic Per-Instance Random Flags (Anti-Spoil)</strong><br>
      Zero hardcoded flags exist in this repository. Running setup generates 31 cryptographically random <code>SCL{...}</code> flags unique to your machine and verifies submissions strictly via SHA-256 hashes.
    </td>
  </tr>
</table>

---

## <img src="assets/icons/search.png" width="24" height="24" align="absmiddle" alt="Preview"> Interface &amp; Target Preview

### Startup Console (Colored ASCII Banner)
<div align="center">
  <img src="assets/screenshots/01_cmd_startup.png" width="80%" alt="SCL Arena Colored Console Startup">
</div>

### Command Center, Elemental Cards &amp; Cracking Ice Lock
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/02_dashboard_home.png" width="100%" alt="SCL Arena Dark Cyber Neo-Brutalism Home">
      <br><sub><strong>Dark Cyber Command Center</strong> — 6 category cards with unique live elemental FX (fire, ice, desert wind, glitch, radar, blast)</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/03_lab_frozen_lock.png" width="100%" alt="SCL Arena Animated Cracking Ice Lock">
      <br><sub><strong>Animated Cracking Ice Lock</strong> — Spiderweb frost cracks &amp; floating shards seal challenges until Start Lab is clicked</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/07_lab_unlocked.png" width="100%" alt="SCL Arena Unlocked Challenge Grid">
      <br><sub><strong>Unlocked Lab Workspace</strong> — Compact challenge card grid with live engine control &amp; Kali Linux target hints</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/08_challenge_briefing.png" width="100%" alt="SCL Arena Mission Briefing Page">
      <br><sub><strong>CTF Mission Briefing</strong> — Dedicated story page, target launcher, flag format reminder &amp; SHA-256 verifier</sub>
    </td>
  </tr>
</table>

### Realistic Standalone Web Targets (Light &amp; Dark Themes)
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/04_web_novabank.png" width="100%" alt="WEB-01 NovaBank Corporate Portal">
      <br><sub><strong>WEB-01: NovaBank Corporate Portal</strong> — Light Mode SQL Injection Target</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/05_web_vaultkey.png" width="100%" alt="WEB-08 VaultKey JWT API Gateway">
      <br><sub><strong>WEB-08: VaultKey API Gateway</strong> — Dark Mode JWT Token Sandbox</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="assets/screenshots/06_web_certigen.png" width="70%" alt="WEB-10 CertiGen Official Certificate SSTI">
  <br><sub><strong>WEB-10: CertiGen Official Certificate</strong> — Formal Light Mode Server-Side Template Injection Target</sub>
</div>

---

## <img src="assets/icons/check.png" width="24" height="24" align="absmiddle" alt="Setup"> 1-Click Installation &amp; Setup

Only **Python 3.8+** is required. No `pip install` or virtual environment setup is needed.

### Windows (1-Click Launcher)
1. Clone this repository or download the ZIP archive:
   ```cmd
   git clone https://github.com/xdaamar/simple_ctf_lab.git
   cd simple_ctf_lab
   ```
2. Double-click **`setup_windows.bat`**.  
   The launcher verifies Python 3, generates fresh Forensics and Cryptography artifacts, displays the colored ASCII console, and opens **`http://127.0.0.1:8000`** automatically.

### Linux / Kali Linux (1-Command Setup)
```bash
git clone https://github.com/xdaamar/simple_ctf_lab.git
cd simple_ctf_lab
chmod +x setup_linux.sh && ./setup_linux.sh
```

### Manual CLI Launch Options
```bash
python3 lab_dashboard.py               # Start dashboard + auto-open browser
python3 lab_dashboard.py --no-browser  # Start headless without opening browser
python3 check_flag.py                  # Interactive CLI scoreboard & flag verifier
```

---

## <img src="assets/icons/flag.png" width="24" height="24" align="absmiddle" alt="Challenges"> Challenge Matrix (31 Labs)

> All flags follow the unified format **`SCL{...}`**.

| Domain | Port | Labs | Included Techniques &amp; Vulnerabilities |
| :--- | :---: | :---: | :--- |
| <img src="assets/icons/globe.png" width="18" height="18" align="absmiddle"> **Web Exploitation** | `:8081` | **12** | SQLi Login Bypass, IDOR, Path Traversal / LFI, Weak Base64 Cookie, `/robots.txt` Recon, UNION SQLi, OS Command Injection, JWT `alg=none` &amp; Weak Secret, Reflected XSS, SSTI, SSRF, Broken Access Control |
| <img src="assets/icons/search.png" width="18" height="18" align="absmiddle"> **Digital Forensics** | `:8082` | **6** | PNG `tEXt` Metadata, File Carving ZIP-in-PNG (`binwalk`), HTTP Access Log Analysis, Corrupted PNG Magic Bytes, PCAP Packet Analysis (`tshark`/Wireshark), Raw Disk Image Carving |
| <img src="assets/icons/key.png" width="18" height="18" align="absmiddle"> **Cryptography** | `:8083` | **7** | Base64 + ROT13, Single-Byte XOR Bruteforce, MD5 Wordlist Cracking, Mini RSA, RSA Small Exponent (`e=3`), RSA Fermat Factorization, RSA Unbalanced (Pollard's Rho) |
| <img src="assets/icons/settings.png" width="18" height="18" align="absmiddle"> **Reverse Engineering** | `:8084` | **2** | Serial Key Constraint Analysis (`vault_check.py`), Multi-Step Encoder Reversal (`decoder_mystery.py`) |
| <img src="assets/icons/shield.png" width="18" height="18" align="absmiddle"> **Linux Hardening** | `:8085` | **1** | 1-by-1 Interactive Server Config Audit (`sshd_config`, `sudoers`, `crontab`, `ufw`, `/etc/passwd` UID 0) + Optional Docker Container |
| <img src="assets/icons/bug.png" width="18" height="18" align="absmiddle"> **Binary Exploitation** | `:8086` | **3** | Stack Buffer Overflow (Variable Overwrite), 32-bit Integer Overflow, Format String Stack Leak (`%p` / `%s`) |

---

## <img src="assets/icons/terminal.png" width="24" height="24" align="absmiddle" alt="Kali Workflow"> Attacking from a Kali Linux VM

1. Start **SCL Arena** on your Host machine and check the detected network IP (for example `192.168.56.1`).
2. Open a category in the Dashboard and click **Start Lab** to thaw the Ice Lock and launch that module's engine.
3. Run standard pentesting tools from Kali Linux against the active port:
   ```bash
   # Web Exploitation (:8081)
   curl -s http://192.168.56.1:8081/robots.txt
   ffuf -u "http://192.168.56.1:8081/profile?id=FUZZ" -w <(seq 1 120) -fr "Data tidak ditemukan"

   # Digital Forensics Artifact Server (:8082)
   wget http://192.168.56.1:8082/capture_scl.pcap
   tshark -r capture_scl.pcap -Y "http"

   # TCP Services — Crypto (:8083), Hardening (:8085), PWN (:8086)
   nc 192.168.56.1 8083
   nc 192.168.56.1 8086
   ```

---

## <img src="assets/icons/folder.png" width="24" height="24" align="absmiddle" alt="Structure"> Repository Structure

```text
simple_ctf_lab/
├── lab_dashboard.py        # Neo-Brutalism Command Center, Ice Lock & Engine Manager
├── flag_engine.py          # Dynamic Per-Instance Random Flag & Artifact Generator
├── check_flag.py           # SHA-256 Flag Verifier (Format: SCL{...})
├── setup_windows.bat       # 1-Click Setup & Launcher for Windows
├── setup_linux.sh          # 1-Click Setup & Launcher for Linux / Kali
├── assets/                 # Architecture Diagram, Screenshots & Flaticon UI Icons
├── 01_web_exploitation/    # 12 Standalone Realistic Web Targets (OWASP Top 10)
├── 02_forensics/           # Artifact Generator & HTTP Download Server
├── 03_crypto/              # Crypto Generator, Wordlist & TCP Server
├── 04_re_misc/             # Reverse Engineering Generator & Artifact Server
├── 05_hardening/           # Server Configs, TCP Audit & Optional Docker Lab
└── 06_pwn/                 # C Source Reference & Interactive PWN TCP Server
```

---

## <img src="assets/icons/lock.png" width="24" height="24" align="absmiddle" alt="Disclaimer"> Legal &amp; Educational Disclaimer

This project is designed strictly for **authorized cybersecurity education, CTF preparation, and local penetration testing practice**. Never test exploitation techniques against systems or networks without explicit written authorization.

<div align="center">
  <br>
  <sub>Icons styled from Flaticon Uicons &bull; Crafted by <a href="https://github.com/xdaamar"><strong>@xdaamar</strong></a></sub>
</div>
