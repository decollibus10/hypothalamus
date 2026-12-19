#!/bin/sh
set -e
root="$(git rev-parse --show-toplevel)"
hooks="$(git rev-parse --git-path hooks)"
mkdir -p "$hooks"
cat > "$hooks/pre-push" <<'HOOK'
#!/bin/sh
root="$(git rev-parse --show-toplevel)" || exit 1
scan="$root/scripts/pre_push_secret_scan.py"
[ -f "$scan" ] || { echo "pre-push: scanner missing, blocking push" >&2; exit 1; }
python3 "$scan" --root "$root" || exit 1
exit 0
HOOK
chmod +x "$hooks/pre-push" "$root/scripts/pre_push_secret_scan.py"
echo "installed $hooks/pre-push"
