# SOP-01: Install and first run

**Purpose:** get the POAM system running on one machine and confirm it works.
**Who:** system owner or ISSO. **Time:** about 10 minutes. **Needs:** Python 3.10 or newer, git, internet access for the install only.

## Steps

1. Get the code.

   ```powershell
   git clone https://github.com/hnic29/oss-rmf-poam.git
   ```

   ```powershell
   cd oss-rmf-poam
   ```

2. Create a virtual environment and install the scanner. The POAM engine needs nothing beyond Python. This step installs Checkov and the two test helpers.

   Windows:

   ```powershell
   python -m venv .venv; .venv\Scripts\python -m pip install -r requirements-dev.txt
   ```

   Linux or macOS:

   ```bash
   python3 -m venv .venv && .venv/bin/python -m pip install -r requirements-dev.txt
   ```

   From here on the Windows form is shown. On Linux or macOS replace `.venv\Scripts\python` with `.venv/bin/python`.

3. Run the acceptance check. It scans the bundled sample template with Checkov, runs the whole pipeline and prints one line per check.

   ```powershell
   .venv\Scripts\python scripts\acceptance.py
   ```

   **Expected:** the last line reads `RESULT: 22/22 checks passed = 100.0 %`.

4. Open the dashboard on the demo data.

   ```powershell
   .venv\Scripts\python -m poam --db work\demo\poam.db serve
   ```

   Browse to <http://127.0.0.1:8080/>. **Expected:** 24 POAMs, 14 active, 9 closed. Stop the server with Ctrl+C.

## If something fails

| Symptom | Cause | Fix |
|---|---|---|
| `Checkov produced no SARIF` | Checkov is not installed in this environment | Repeat step 2 and use the `.venv` Python, not the system one. |
| `cannot reset ...work\demo` | A `poam serve` is still running on the demo database | Stop it, then rerun. |
| `Alert email delivered over SMTP` fails | `aiosmtpd` missing | Repeat step 2. |
| Port 8080 in use | Another program has the port | Add `--port 8090`. |

## Record

Keep the output of step 3 as installation evidence (control CM-6, CA-2).
