#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bin=proverif
if [[ -v PROVERIF_BIN ]]; then bin="$PROVERIF_BIN"; fi
command -v "$bin" >/dev/null || { printf '%s\n' 'Install ProVerif 2.05 or set PROVERIF_BIN.' >&2; exit 127; }
mkdir -p results/native
tool_help="$("$bin" -help 2>&1)"
printf '%s\n' "$tool_help" | sed -n '1p' > results/native/tool_version.txt
grep -Eiq 'proverif 2\.05([[:space:].]|$)' results/native/tool_version.txt || {
  printf '%s\n' 'The recorded evidence requires ProVerif 2.05.' >&2
  exit 2
}
sha256sum code/proverif/dti_r_authentication.pv code/proverif/dti_r_unlinkability.pv > results/native/model_sha256.txt
"$bin" code/proverif/dti_r_authentication.pv | tee results/native/authentication.txt
"$bin" code/proverif/dti_r_unlinkability.pv | tee results/native/unlinkability.txt
python3 - <<'PY'
import re
from pathlib import Path
r = Path('results/native')
auth = (r / 'authentication.txt').read_text()
link = (r / 'unlinkability.txt').read_text()
checks = [
    re.search(r'^RESULT not attacker\(real_id.*is true', auth, re.M),
    re.search(r'^RESULT not attacker\(application_payload.*is true', auth, re.M),
    *(re.search(r'^RESULT .*'+a+r'.*==>.*'+b+r'.*is true',auth,re.M)
      for a,b in [('server_accept_device','device_start'),('device_accept_server','server_send_bar'),('server_commit','device_send_aka')]),
    re.search(r'^RESULT observational equivalence is true', link, re.I|re.M),
]
if not all(checks) or re.search(r'^RESULT .* (?:is false|cannot be proved)', auth+'\n'+link, re.M):
    raise SystemExit('The required verdicts were not all verified. Inspect the native logs.')
print('All six required revised model verdicts were verified.')
PY
