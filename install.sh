#!/usr/bin/env bash
# =============================================================================
# Ragnarok — dependency installer
# Valhalla Security Labs · github.com/BeardedVikingTX
#
# Installs all Python requirements. Works three ways:
#   ./install.sh            # auto: use active venv, else install to the system
#                           # (Kali/PEP-668 handled with --break-system-packages)
#   ./install.sh --venv     # create ./.venv and install into it (recommended)
#   ./install.sh --user     # install into the per-user site (~/.local)
#
# Safe to re-run (idempotent). Never captures or stores any password.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REQ="$HERE/requirements.txt"
PY="${PYTHON:-python3}"

c_grn='\033[0;32m'; c_yel='\033[0;33m'; c_red='\033[0;31m'; c_cya='\033[0;36m'; c_off='\033[0m'
say()  { printf "${c_cya}▶${c_off} %s\n" "$*"; }
ok()   { printf "${c_grn}✓${c_off} %s\n" "$*"; }
warn() { printf "${c_yel}!${c_off} %s\n" "$*"; }
die()  { printf "${c_red}✗ %s${c_off}\n" "$*" >&2; exit 1; }

[ -f "$REQ" ] || die "requirements.txt not found next to install.sh"
command -v "$PY" >/dev/null 2>&1 || die "$PY not found. Install Python 3.10+ first."

MODE="auto"
case "${1:-}" in
  --venv) MODE="venv" ;;
  --user) MODE="user" ;;
  --help|-h) sed -n '2,12p' "$0"; exit 0 ;;
  "") ;;
  *) die "Unknown option: $1  (use --venv, --user, or no argument)" ;;
esac

PIP=()  # the pip invocation we will use, filled in below

# -- 1. already inside a venv? just use it --------------------------------------
if [ -n "${VIRTUAL_ENV:-}" ] && [ "$MODE" = "auto" ]; then
  ok "Active virtualenv detected: $VIRTUAL_ENV"
  PIP=("$PY" -m pip install)

# -- 2. --venv  (or a ./.venv already present in auto mode) ----------------------
elif [ "$MODE" = "venv" ] || { [ "$MODE" = "auto" ] && [ -d "$HERE/.venv" ]; }; then
  VENV="$HERE/.venv"
  if [ ! -d "$VENV" ]; then
    say "Creating virtualenv at $VENV"
    "$PY" -m venv "$VENV" || die "venv creation failed (install python3-venv: sudo apt install python3-venv)"
  fi
  ok "Using virtualenv: $VENV"
  PIP=("$VENV/bin/python" -m pip install)
  ACTIVATE_HINT="source .venv/bin/activate"

# -- 3. --user -------------------------------------------------------------------
elif [ "$MODE" = "user" ]; then
  say "Installing into per-user site (~/.local)"
  PIP=("$PY" -m pip install --user)

# -- 4. auto, no venv: install to the system (Kali-aware) ------------------------
else
  say "No virtualenv active — installing to the system interpreter"
  PIP=("$PY" -m pip install)
fi

# --- upgrade pip quietly (ignore failures on locked system pip) ----------------
"${PIP[@]}" --upgrade pip >/dev/null 2>&1 || true

# --- do the install, with automatic PEP-668 fallback ---------------------------
say "Installing requirements…"
if "${PIP[@]}" -r "$REQ"; then
  ok "Requirements installed."
else
  warn "First attempt failed — retrying with --break-system-packages (Kali / PEP-668)…"
  if "${PIP[@]}" --break-system-packages -r "$REQ"; then
    ok "Requirements installed (system packages overridden)."
  else
    die "Install failed. Try a virtualenv instead:  ./install.sh --venv"
  fi
fi

# --- verify the imports actually resolve ---------------------------------------
VERIFY_PY="$PY"
[ -n "${VENV:-}" ] && VERIFY_PY="$VENV/bin/python"
say "Verifying imports…"
"$VERIFY_PY" - <<'PYEOF'
import importlib.util, sys
core = ["yaml", "pydantic", "rich"]
opt  = ["anthropic", "keyring", "cryptography", "nmap2json"]
miss_core = [m for m in core if not importlib.util.find_spec(m)]
miss_opt  = [m for m in opt  if not importlib.util.find_spec(m)]
if miss_core:
    print("  MISSING CORE:", ", ".join(miss_core)); sys.exit(1)
print("  core OK:", ", ".join(core))
print("  optional OK:", ", ".join(m for m in opt if m not in miss_opt) or "(none)")
if miss_opt:
    print("  optional missing (features degrade gracefully):", ", ".join(miss_opt))
PYEOF

ok "Done."
echo
echo "External CLI tools are NOT pip packages — install separately if you use those stages:"
echo "  subfinder · httpx · nmap · ffuf · katana · nikto · nuclei · zaproxy · apktool · apksigner"
echo
if [ -n "${ACTIVATE_HINT:-}" ]; then
  warn "Activate the venv before running Ragnarok:"
  echo "    $ACTIVATE_HINT"
  echo "    python3 ragnarok.py --program <name>"
fi
