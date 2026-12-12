<h1 align="center">🦉 ODive</h1>

<p align="center"><b>LFI / RFI / Path Traversal Scanner</b><br/>
encodings · PHP wrappers · log poisoning · confidence scoring · multi-param auto-scan · offline sandbox</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-requests-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODive/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only applications you own or are explicitly authorised to test. Cloud-metadata RFI probes stay off unless you pass `--cloud-ssrf`. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODive is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODive finds Local / Remote File Inclusion and path-traversal bugs the thorough
way. It carries a built-in library of ~65 sensitive paths (Linux, Windows,
PHP/web-app, generic secrets), generates up to ten traversal encodings per depth
(plain, URL, double, null-byte, `....//`, backslash, `%5C`, overlong UTF-8,
mixed and IIS `%u00XX`), layers in PHP stream wrappers (`php://filter`,
`php://input`, `data://`, `expect://`, `phar://`, `zip://`), and scores every
hit by confidence instead of just flagging a status code.

---

## 💭 Why I built this

Most LFI checks fire one `../../../etc/passwd` and call it a day. Real targets
sit behind a WAF, a `str_replace`, or a parameter that only trips on a specific
encoding — so a single payload misses them, and a dumb scanner drowns you in
200-OK false positives. I wanted one tool that walks every encoding at every
depth, understands wrappers and log poisoning, tells me *how sure* it is
(keyword match vs. base64 blob vs. size anomaly), and can prove its own
generators and detector work offline before I ever touch a target. That's ODive.

---

## ✨ Features

- **Full LFI scan** — every built-in path × every encoding × optional wrappers, threaded, with a live progress bar
- **RFI probe** — remote-URL inclusion & SSRF reflection (cloud metadata opt-in)
- **Log poisoning** — inject PHP via `User-Agent`/`Referer`, then read the log back through LFI
- **Quick probe** — single path, content preview
- **Header LFI** — inject through `X-Original-URL`, `Referer`, etc.
- **Multi-param auto-scan** — discover query params and test each one
- **Confidence scoring** — HIGH (keyword) / MEDIUM (base64 blob, size anomaly) / LOW (generic marker)
- **Offline sandbox** — self-test the generators + detector with no network
- Reports in **TXT · JSON · CSV · HTML**
- Interactive menu **+** non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ and [requests](https://pypi.org/project/requests/)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODive` from the
[v1.0 release](https://github.com/owlsecx/ODive/releases/tag/v1.0):

```bash
chmod +x ODive
./ODive --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODive.git
cd ODive
python3 -m odive --help        # run in place
pip install .                  # or install the `ODive` command
```

---

## 🚀 Usage

```bash
ODive                                                           # interactive menu
ODive --sandbox                                                 # offline self-test, no network
ODive --url 'http://t/page.php?file=home' --param file --quick /etc/passwd
ODive --url 'http://t/page.php?file=home' --param file --scan --os linux --wrappers
ODive --url 'http://t/page.php?file=a&page=b' --multiparam
ODive --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odive/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODive.desktop
odive/
odive/__init__.py
odive/__main__.py
odive/action_full_scan.py
odive/action_header_probe.py
odive/action_log_poisoning.py
odive/action_multiparam.py
odive/action_path_browser.py
odive/action_quick_probe.py
odive/action_rfi.py
odive/action_sandbox.py
odive/banner.py
odive/cli_non_interactive_mode.py
odive/colour_design_system.py
odive/detection_engine.py
odive/finding.py
odive/help.py
odive/http_engine.py
odive/identity_constants.py
odive/input_helpers.py
odive/main_menu.py
odive/optional_deps.py
odive/path_library.py
odive/payload_generators.py
odive/report_writers.py
odive/scan_core.py
odive/scan_settings.py
```

---

## 🔍 Transparency

ODive is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses the Python standard library plus requests.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/ODive/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

ODive is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
