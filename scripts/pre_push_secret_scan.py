#!/usr/bin/env python3
import argparse
import os
import re
import shutil
import subprocess
import sys

IP_TAILSCALE = r"\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
IP_192 = r"\b192\.168\.\d{1,3}\.\d{1,3}\b"
IP_10 = r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
IP_172 = r"\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"
STREETS = "Ln|Lane|St|Street|Rd|Road|Ave|Avenue|Dr|Drive|Ct|Court|Blvd|Way|Pl|Place|Ter|Terrace"
PLACEHOLDER_VALUE = re.compile(
    r"^(your|my|example|changeme|change-me|placeholder|xxx|<|\$|\{|\*|todo|dummy|fake|redacted)",
    re.I,
)

RULES = [
    ("openai-key", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{20,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("stripe-key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("tailscale-ip", re.compile(IP_TAILSCALE)),
    ("private-ip-192", re.compile(IP_192)),
    ("private-ip-10", re.compile(IP_10)),
    ("private-ip-172", re.compile(IP_172)),
    ("home-path-posix", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")),
    ("home-path-windows", re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[A-Za-z0-9._-]+")),
    ("street-address", re.compile(r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:" + STREETS + r")\b")),
    ("gps-pair", re.compile(r"(?<![\d.])[-+]?(?:[0-8]?\d|90)\.\d{4,}\s*,\s*[-+]?(?:1[0-7]\d|[0-9]?\d|180)\.\d{4,}(?![\d.])")),
    ("benefit-reference", re.compile(r"NJ[D]OL|Medi[c]aid|unemploy[m]ent|\$20[7]\b", re.I)),
    ("benefit-reference-case", re.compile(r"\b[S]NAP\b|\bE[B]T\b")),
    ("personal-identifier", re.compile(r"decol[l]ibus|\bTha[r]p\b|Marl[b]oro|\bmo[o]f\b|\bhat[c]h\b|\bc1[0]de\b|cdstar[f]orge|cdeco[l]libus|Christ[i]an\b", re.I)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
    ("phone-number", re.compile(r"(?<![\d.-])\(?\b[2-9]\d{2}\)?[-. ]\d{3}[-. ]\d{4}\b(?![\d.-])")),
    ("hardcoded-secret", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|auth)\w*\s*[=:]\s*[\"']([^\"'\s]{8,})[\"']")),
    ("env-style-secret", re.compile(r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*([^\s#\"']{8,})\s*$")),
]

SKIP_BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".pyc", ".db", ".sqlite"}


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace")


def mask(text):
    text = text.strip()
    if len(text) > 80:
        text = text[:80] + "..."
    return text


def scan_line(line, where, findings):
    for name, rx in RULES:
        for m in rx.finditer(line):
            if name in ("hardcoded-secret", "env-style-secret") and PLACEHOLDER_VALUE.match(m.group(1)):
                continue
            shown = m.group(0)
            if name.endswith("key") or name in ("github-token", "slack-token", "jwt", "hardcoded-secret", "env-style-secret"):
                shown = shown[:6] + "..." + "[masked]"
            findings.append((where, name, mask(shown)))


def tree_files(root):
    out = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], root)
    if out.returncode == 0:
        return [p for p in out.stdout.split("\0") if p]
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in names:
            found.append(os.path.relpath(os.path.join(base, n), root))
    return found


def scan_tree(root, findings):
    count = 0
    for rel in tree_files(root):
        path = os.path.join(root, rel)
        scan_line(rel, "path:" + rel, findings)
        if not os.path.isfile(path) or os.path.splitext(rel)[1].lower() in SKIP_BINARY_EXT:
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        if b"\0" in data[:8192]:
            continue
        count += 1
        for i, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            scan_line(line, f"{rel}:{i}", findings)
    return count


def scan_history(root, findings):
    head = run(["git", "rev-parse", "--verify", "-q", "HEAD"], root)
    if head.returncode != 0:
        return 0
    log = run(["git", "log", "--all", "-p", "--no-color", "--full-history"], root)
    commit = "?"
    count = 0
    for line in log.stdout.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:10]
            count += 1
        if line.startswith("-") and not line.startswith("---"):
            continue
        scan_line(line, f"history:{commit}", findings)
    return count


def scan_external(root, findings, notes):
    if shutil.which("gitleaks"):
        res = run(["gitleaks", "detect", "--source", ".", "--no-banner", "--redact", "--exit-code", "1"], root)
        notes.append(f"gitleaks: exit {res.returncode}")
        if res.returncode != 0:
            findings.append(("gitleaks", "gitleaks", (res.stdout + res.stderr).strip()[-300:]))
    else:
        notes.append("gitleaks: not installed, skipped")
    if shutil.which("trufflehog"):
        res = run(["trufflehog", "git", "file://" + os.path.abspath(root), "--fail", "--no-update", "--only-verified=false"], root)
        notes.append(f"trufflehog: exit {res.returncode}")
        if res.returncode != 0:
            findings.append(("trufflehog", "trufflehog", (res.stdout + res.stderr).strip()[-300:]))
    else:
        notes.append("trufflehog: not installed, skipped")


def main():
    ap = argparse.ArgumentParser(description="Pre-push secret and privacy scan: working tree, untracked files, full git history.")
    ap.add_argument("--root", default=None)
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--no-external", action="store_true")
    args, _ = ap.parse_known_args()
    root = args.root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    findings, notes = [], []
    files = scan_tree(root, findings)
    commits = 0 if args.no_history else scan_history(root, findings)
    if not args.no_external:
        scan_external(root, findings, notes)
    seen = set()
    unique = [f for f in findings if not (f in seen or seen.add(f))]
    print(f"scanned {files} text files, {commits} commits")
    for n in notes:
        print(n)
    for where, rule, excerpt in unique:
        print(f"FINDING {where} [{rule}] {excerpt}")
    print(f"findings: {len(unique)}")
    if unique:
        print("PUSH BLOCKED: remove the findings above and re-run.", file=sys.stderr)
        return 1
    print("clean: push allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
