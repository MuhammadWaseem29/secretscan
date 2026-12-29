#!/usr/bin/env bash
# ============================================================================
# secretfinder.sh — MASTER secret hunt over JS / sources (Phase 3)
# ALL tools in one pass — nothing missed: truffleHog · gitleaks · SecretFinder · regex pack · sourcemap unpack
#
# Runs EVERY scanner so nothing is missed:
#   1. ripgrep regex pack (HHU patterns — instant, offline)
#   2. gitleaks      (800+ rules, offline, fast)
#   3. truffleHog    (900+ detectors — incl. verified-active checks)
#   4. SecretFinder  (m4ll0k — JS-focused: api keys, tokens, cloud creds)
#   5. sourcemap     (unpack *.map + sourcesContent → rescan original sources)
#   6. nuclei credentials pack — 940 regexes from coffinxp/nuclei-templates
#      (credentials-disclosure-all.yaml; auto-refresh: SECRETFINDER_UPDATE=1)
#
# Usage:
#   bash scripts/secretfinder.sh <dir-with-JS> [output-dir]
#   bash scripts/secretfinder.sh sandboxs/api.microsoft.com-01/js        # out: <dir>/secrets/
#
# Output:
#   <out>/secrets-report.md     human summary, grouped by tool, masked secrets
#   <out>/secrets.jsonl         machine findings (one JSON per line)
#   <out>/sourcemaps/           reconstructed original sources from *.map
#
# Rules:
#   - Phase 3 MUST run this after JS harvest, before PLAN.md hypotheses.
#   - Feed every confirmed hit into js-analysis/signals.md + exploit/PLAN.md.
#   - NEVER paste found secrets into reports/chat (§058) — reference file+line.
# ============================================================================
set -uo pipefail

SCAN_DIR="${1:-}"
OUT_DIR="${2:-}"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || echo "$(cd "$(dirname "$0")/.." && pwd)")"
TOOLS="$ROOT/.tools"
BIN_LOCAL="$ROOT/.bin"
export PATH="$BIN_LOCAL:/usr/local/bin:$PATH"

[ -n "$SCAN_DIR" ] || { echo "usage: $0 <dir-with-JS> [output-dir]"; exit 1; }
[ -d "$SCAN_DIR" ] || { echo "FAIL: $SCAN_DIR not a directory"; exit 1; }
OUT_DIR="${OUT_DIR:-$SCAN_DIR/secrets}"
mkdir -p "$OUT_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[*] secret hunt on: $SCAN_DIR"
echo "[*] output:         $OUT_DIR"

# ============================================================================
# 0. SELF-PROVISIONING — install anything missing (sources.md guardrails apply)
# ============================================================================
ensure() {  # ensure <cmd> — returns 0 if usable after attempt
  command -v "$1" >/dev/null 2>&1 && return 0
  echo "[i] installing missing tool: $1" >&2
  case "$1" in
    trufflehog)
      local ASSET
      ASSET="$(curl -sS --max-time 30 https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest \
        | python3 -c 'import json,sys
for a in json.load(sys.stdin).get("assets",[]):
    if "linux_amd64.tar.gz" in a["name"]: print(a["browser_download_url"]); break' 2>/dev/null)"
      [ -n "$ASSET" ] && curl -sSL --max-time 120 "$ASSET" | tar xz -C "$BIN_LOCAL" trufflehog 2>/dev/null
      ;;
    gitleaks)
      local ASSET
      ASSET="$(curl -sS --max-time 30 https://api.github.com/repos/gitleaks/gitleaks/releases/latest \
        | python3 -c 'import json,sys
for a in json.load(sys.stdin).get("assets",[]):
    n=a["name"].lower()
    if "linux_x64" in n and n.endswith(".tar.gz"): print(a["browser_download_url"]); break' 2>/dev/null)"
      [ -n "$ASSET" ] && curl -sSL --max-time 120 "$ASSET" | tar xz -C "$BIN_LOCAL" gitleaks 2>/dev/null
      ;;
    rg)
      apt-get install -y -q ripgrep >/dev/null 2>&1 || true
      ;;
  esac
  command -v "$1" >/dev/null 2>&1
}

command -v rg         >/dev/null 2>&1 || ensure rg
command -v gitleaks   >/dev/null 2>&1 || ensure gitleaks
command -v trufflehog >/dev/null 2>&1 || ensure trufflehog
command -v node       >/dev/null 2>&1 || echo "[!] node missing — sourcemap unpack disabled" >&2
SF="$TOOLS/SecretFinder/SecretFinder.py"
[ -f "$SF" ] || {
  echo "[i] cloning SecretFinder" >&2
  git clone -q --depth 1 https://github.com/m4ll0k/SecretFinder "$TOOLS/SecretFinder" 2>/dev/null
  python3 -m pip install -q --break-system-packages jsbeautifier colorama requests requests_file lxml 2>/dev/null
}

: > "$TMP/hits.jsonl"

# helper: append a finding  app <tool> <kind> <file> <line> <masked>
app() {  # tool kind file line masked
  python3 - "$1" "$2" "$3" "$4" "$5" <<'PY' >> "$TMP/hits.jsonl"
import json, sys
print(json.dumps({"tool": sys.argv[1], "kind": sys.argv[2], "file": sys.argv[3],
                  "line": sys.argv[4], "secret": sys.argv[5]}, ensure_ascii=False))
PY
}
mask() { awk '{ if (length($0)>12) print substr($0,1,12) "…REDACTED"; else print "…REDACTED" }'; }

# ============================================================================
# 1. SOURCEMAPS — reconstruct original sources first (they contain the most)
# ============================================================================
echo; echo "════ [1/6] SOURCEMAP UNPACK ════════════════════════════════════════"
SM_OUT="$OUT_DIR/sourcemaps"
MAPS="$(find "$SCAN_DIR" -type f -name '*.map' 2>/dev/null)"
if command -v node >/dev/null 2>&1 && [ -n "$MAPS" ]; then
  echo "$MAPS" | while read -r m; do
    [ -s "$m" ] || continue
    node - "$m" "$SM_OUT" <<'JS' 2>/dev/null
const fs = require("fs"), path = require("path");
const [mapPath, outDir] = process.argv.slice(2);
try {
  const m = JSON.parse(fs.readFileSync(mapPath, "utf8"));
  const base = path.basename(mapPath).replace(/\.map$/i, "").replace(/[^\w.-]/g, "_");
  let n = 0;
  (m.sources || []).forEach((s, i) => {
    if (!m.sourcesContent || !m.sourcesContent[i]) return;
    let rel = String(s).replace(/^[a-z]+:\/\//i, "").replace(/^\/?(\.\.\/)+/g, "").replace(/[^\w./-]/g, "_");
    const out = path.join(outDir, base + "__" + rel);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, m.sourcesContent[i]);
    n++;
  });
  console.error(`[+] ${path.basename(mapPath)}: ${n} original source(s) → ${outDir}`);
} catch (e) { console.error(`[!] ${mapPath}: ${e.message}`); }
JS
  done
  N_SM="$(find "$SM_OUT" -type f 2>/dev/null | wc -l | xargs)"
  echo "[+] sourcemap sources reconstructed: $N_SM file(s)"
  # sourceMappingURL refs that have NO local .map — the agent should fetch them (Phase 3 rule)
  MISSING="$(rg -o 'sourceMappingURL=[^\s'"'"'"]+\.map' "$SCAN_DIR" -r '$0' --no-heading -NI 2>/dev/null | sort -u | wc -l | xargs)"
  echo "[i] sourceMappingURL refs found in JS: $MISSING (fetch missing .map files per Phase 3.3, re-run)"
elif [ -z "$MAPS" ]; then
  echo "[i] no local .map files — check sourceMappingURL refs in JS (Phase 3.3) and download them"
fi

# ============================================================================
# 2. REGEX PACK — instant HHU patterns (rg; grep fallback)
# ============================================================================
echo; echo "════ [2/6] REGEX PACK (rg) ═════════════════════════════════════════"
SCAN_SET="$SCAN_DIR"
[ -d "$SM_OUT" ] && SCAN_SET="$SCAN_DIR
$SM_OUT"

declare -A PATTERNS=(
  ["aws-access-key"]='AKIA[0-9A-Z]{16}'
  ["aws-secret"]='(?i)aws(.{0,20})?["'"'"'][0-9a-zA-Z/+]{40}["'"'"']'
  ["google-api-key"]='AIza[0-9A-Za-z_-]{35}'
  ["gcp-service-account"]='(?i)"type": *"service_account"'
  ["firebase"]='(?i)(firebase|database_url|firebaseio)'
  ["azure-storage-key"]='(?i)AccountKey=[A-Za-z0-9+/=]{88}'
  ["azure-client-secret"]='(?i)(client_secret|clientSecret)["'"'"']?\s*[:=]\s*["'"'"'][A-Za-z0-9~_.-]{20,}'
  ["slack-token"]='xox[baprs]-[0-9A-Za-z-]{10,}'
  ["github-token"]='gh[pousr]_[A-Za-z0-9]{36}'
  ["gitlab-token"]='glpat-[A-Za-z0-9_-]{20,}'
  ["jwt"]='eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}'
  ["private-key"]='-----BEGIN (RSA|EC|OPENSSH|PGP|DSA) PRIVATE KEY'
  ["stripe-live"]='sk_live_[0-9a-zA-Z]{24,}'
  ["stripe-test"]='sk_test_[0-9a-zA-Z]{10,}'
  ["sendgrid"]='SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}'
  ["twilio"]='(?i)(twilio[a-z0-9_]{0,20})[\"'"'"']?\s*[:=]\s*[\"'"'"']?[0-9a-f]{32}'
  ["mailgun"]='key-[0-9a-zA-Z]{32}'
  ["heroku"]='(?i)heroku.{0,25}[0-9a-f]{32}'
  ["discord-webhook"]='discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{30,}'
  ["telegram-bot"]='[0-9]{8,10}:AA[A-Za-z0-9_-]{33}'
  ["npm-token"]='npm_[A-Za-z0-9]{36}'
  ["graph-microsoft"]='(?i)(graph\.microsoft\.com|login\.microsoftonline[^"'"'"' ]*client)'
  ["msrc-candidate"]='(?i)(microsoftonline|windows\.net|azurewebsites|azureedge|blob\.core\.windows)'
  ["internal-host"]='(?i)(internal|intranet|admin|staging|dev)\.[a-z0-9.-]+\.(com|net|org|microsoft\.com)'
  ["hardcoded-creds"]='(?i)(password|passwd|pwd|secret|token|api_key|apikey|auth)["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"'\s]{8,}["'"'"']'
  ["sql-connstr"]='(?i)(mongodb(\+srv)?|postgres|mysql|redis|amqp)://[^\s"'"'"']+:[^\s"'"'"']+@'
)

RG="rg -i -n --no-heading"
command -v rg >/dev/null 2>&1 || RG="grep -rEin"
for KIND in "${!PATTERNS[@]}"; do
  if command -v rg >/dev/null 2>&1; then
    rg -i -n --no-heading -e "${PATTERNS[$KIND]}" $SCAN_SET 2>/dev/null | head -50 | \
    while IFS= read -r line; do
      f="${line%%:*}"; rest="${line#*:}"; ln="${rest%%:*}"; snippet="${rest#*:}"
      [ -f "$f" ] || continue
      echo "$snippet" | mask | while read -r m; do :; done
      MASKED="$(printf '%s' "$snippet" | cut -c1-12)…REDACTED"
      app "rg" "$KIND" "$f" "$ln" "$MASKED"
    done
  fi
done
echo "[i] regex pack done ($(wc -l < "$TMP/hits.jsonl" | xargs) hits so far)"

# ============================================================================
# 3. NUCLEI CREDENTIALS PACK — 940 regexes (coffinxp/nuclei-templates)
# ============================================================================
# 4. GITLEAKS — 800+ deterministic rules
echo; echo "════ [3/6] NUCLEI CREDENTIALS PACK (940 regexes) ═══════════════════"
PACK="$ROOT/scripts/credentials-regexes.txt"
if [ ! -s "$PACK" ] || [ "${SECRETFINDER_UPDATE:-0}" = "1" ]; then
  echo "[i] credentials pack missing/refresh — downloading coffinxp/nuclei-templates" >&2
  YA="$(mktemp)"
  curl -sSL --max-time 60 https://raw.githubusercontent.com/coffinxp/nuclei-templates/main/credentials-disclosure-all.yaml -o "$YA" 2>/dev/null
  [ -s "$YA" ] && python3 "$ROOT/scripts/gen-credentials-pack.py" "$YA" "$PACK"
  rm -f "$YA"
fi
if [ -s "$PACK" ]; then
  python3 - "$PACK" $SCAN_SET >> "$TMP/hits.jsonl" <<'PYNUCL'
import json, re, sys
from pathlib import Path
pack_path, dirs = sys.argv[1], sys.argv[2:]
pats = []
skipped = 0
for i, line in enumerate(open(pack_path, encoding="utf-8")):
    r = line.rstrip("\n")
    if not r: continue
    try: pats.append((i + 1, re.compile(r)))
    except re.error: skipped += 1
files = []
for d in dirs:
    p = Path(d)
    if p.is_file(): files.append(p)
    else: files += [x for x in p.rglob("*") if x.is_file()]
hits = 0
seen = set()
for f in files:
    try: content = f.read_text(encoding="utf-8", errors="replace")
    except Exception: continue
    for idx, pat in pats:
        for m in list(pat.finditer(content))[:20]:
            snippet = m.group(0)[:12] + "…REDACTED"
            key = (str(f), idx, snippet)
            if key in seen: continue
            seen.add(key)
            line_no = content.count("\n", 0, m.start()) + 1
            print(json.dumps({"tool": "nuclei-pack", "kind": f"cred#{idx}", "file": str(f), "line": str(line_no), "secret": snippet}, ensure_ascii=False))
            hits += 1
print("skipped-compile: " + str(skipped), file=sys.stderr)
print(f"[i] nuclei pack: {hits} hits ({len(pats)} patterns, {skipped} skipped)", file=sys.stderr)
PYNUCL
  echo "[i] nuclei pack done ($(grep -c '"tool": "nuclei-pack"' "$TMP/hits.jsonl" 2>/dev/null | xargs) hits)"
else
  echo "[!] credentials pack unavailable — skipped"
fi
echo; echo "════ [4/6] GITLEAKS ════════════════════════════════════════════════"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect -s "$SCAN_DIR" --no-git --redact -f json --report-path "$TMP/gitleaks.json" -v >/dev/null 2>&1 || true
  [ -s "$TMP/gitleaks.json" ] && python3 - "$TMP/gitleaks.json" <<'PY' >> "$TMP/hits.jsonl"
import json, sys
for f in json.load(open(sys.argv[1])):
    app = {"tool": "gitleaks", "kind": f.get("RuleID") or f.get("Description") or "gitleaks",
           "file": f.get("File") or (f.get("SourceMetadata") or {}).get("Data", {}).get("File", ""),
           "line": str(f.get("StartLine", "")), "secret": (f.get("Secret") or "")[:12] + "…REDACTED"}
    print(json.dumps(app, ensure_ascii=False))
PY
  echo "[i] gitleaks done ($(grep -c '"tool": "gitleaks"' "$TMP/hits.jsonl" 2>/dev/null | xargs) hits)"
else
  echo "[!] gitleaks unavailable — skipped"
fi

# ============================================================================
# 4. TRUFFLEHOG — 900+ detectors (verification off = fast/offline)
# ============================================================================
echo; echo "════ [5/6] TRUFFLEHOG ══════════════════════════════════════════════"
if command -v trufflehog >/dev/null 2>&1; then
  trufflehog filesystem "$SCAN_DIR" --json --no-verification 2>/dev/null | \
  python3 -c '
import json, sys
for line in sys.stdin:
    try: d = json.loads(line)
    except Exception: continue
    sm = (d.get("SourceMetadata") or {}).get("Data") or {}
    print(json.dumps({"tool": "trufflehog", "kind": d.get("DetectorName", "trufflehog"),
        "file": sm.get("file") or sm.get("Path") or "", "line": str(sm.get("line", "")),
        "secret": (d.get("Raw") or "")[:12] + "…REDACTED"}, ensure_ascii=False))
' >> "$TMP/hits.jsonl" || true
  echo "[i] trufflehog done ($(grep -c '"tool": "trufflehog"' "$TMP/hits.jsonl" 2>/dev/null | xargs) hits)"
else
  echo "[!] trufflehog unavailable — skipped"
fi

# ============================================================================
# 5. SECRETFINDER — JS-focused deep pass (per .js file)
# ============================================================================
echo; echo "════ [6/6] SECRETFINDER (JS) ═══════════════════════════════════════"
if [ -f "$SF" ]; then
  JS_FILES="$(find $SCAN_SET -type f \( -name '*.js' -o -name '*.mjs' \) 2>/dev/null | head -200)"
  N=0
  for js in $JS_FILES; do
    OUT="$(timeout 60 python3 "$SF" -i "$js" -o cli 2>/dev/null | grep -E '^\[|Secret|secret|Found|Utils' | head -30)" || true
    if [ -n "$OUT" ]; then
      REL="${js#$SCAN_DIR/}"
      while IFS= read -r l; do
        app "secretfinder" "js-regex" "$js" "-" "$(printf '%s' "$l" | cut -c1-12)…REDACTED"
        N=$((N+1))
      done <<< "$OUT"
    fi
  done
  echo "[i] SecretFinder done ($N signal lines)"
else
  echo "[!] SecretFinder unavailable — skipped"
fi

# ============================================================================
# 6. DEDUPE + REPORT
# ============================================================================
echo; echo "════ DEDUPE + REPORT ═══════════════════════════════════════════════"
python3 - "$TMP/hits.jsonl" "$OUT_DIR" <<'PY'
import json, sys
hits_file, out_dir = sys.argv[1], sys.argv[2]
seen, uniq = set(), []
for line in open(hits_file, encoding="utf-8"):
    try: d = json.loads(line)
    except Exception: continue
    key = (d["tool"], d["kind"], d["file"], d["line"], d["secret"])
    if key in seen: continue
    seen.add(key); uniq.append(d)
with open(f"{out_dir}/secrets.jsonl", "w", encoding="utf-8") as f:
    for d in uniq: f.write(json.dumps(d, ensure_ascii=False) + "\n")

by_tool = {}
for d in uniq: by_tool.setdefault(d["tool"], []).append(d)
md = ["# Secrets scan — findings (MASKED — real values in source files only)", "",
      f"Total unique findings: **{len(uniq)}**", ""]
for tool in ["rg", "gitleaks", "trufflehog", "secretfinder"]:
    items = by_tool.get(tool, [])
    if not items: continue
    md.append(f"## {tool} ({len(items)})\n")
    md.append("| Kind | File | Line | Secret (masked) |")
    md.append("|---|---|---|---|")
    for d in items[:100]:
        md.append(f"| {d['kind']} | `{d['file']}` | {d['line']} | `{d['secret']}` |")
    md.append("")
open(f"{out_dir}/secrets-report.md", "w", encoding="utf-8").write("\n".join(md))
print(f"unique findings: {len(uniq)}  → {out_dir}/secrets-report.md")
for t, items in by_tool.items():
    print(f"  {t:<12} {len(items)}")
PY

echo
echo "════ NEXT STEPS (agent rules) ══════════════════════════════════════"
echo "- Confirmed active/valid secrets (verify scope per authorization.md) → 06 exploit + PLAN.md H-entry"
echo "- Structural signals (internal hosts, admin endpoints, sourceMappingURL misses) → 03 signals.md + backends.md"
echo "- False positives → memory/kills.md (never re-claim)"
echo "- NEVER paste real secrets into reports/chat — file+line references only (§058)"
