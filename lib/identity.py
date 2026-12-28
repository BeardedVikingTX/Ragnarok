"""
Ragnarök — lib/identity.py
Valhalla Security Labs

Resolves the test-researcher persona ("bot identity") the Stage-4 crawler uses
to recognize and (only when explicitly enabled) fill login / registration forms
on AUTHORIZED, in-scope targets.

Config defaults live in config.yaml [bot_identity]; the user overrides them
locally (chmod 600 vault) via:
    --set-bot-full-name "First Middle Last"
    --set-phone 555-123-4567
    --set-email-address you@yourdomain      --set-email-password ****  (vault only)
    --set-email-in-imap 993                  --set-email-smtp-port 465
    --set-email-host mail.yourdomain

Full names are split into first / middle / last so a form that asks for any of
those fields can be filled. SECURITY: the email password is read from the vault
and returned here for IMAP/login use only — never log it, never echo it, never
write it to an artifact.
"""

from __future__ import annotations

from typing import Any, Optional


def split_name(full_name: str) -> dict[str, str]:
    """Split a full name into first / middle / last / middle_initial.
      "Ragnarok BB_Runner"        -> first=Ragnarok, last=BB_Runner
      "Aubrey Wayne Love"         -> first=Aubrey, middle=Wayne, last=Love
      "Aubrey W. Love II"         -> first=Aubrey, middle=W., last=Love II (suffix kept on last)
    """
    parts = [p for p in str(full_name or "").strip().split() if p]
    out = {"first": "", "middle": "", "last": "", "middle_initial": ""}
    if not parts:
        return out
    if len(parts) == 1:
        out["first"] = parts[0]
        return out
    if len(parts) == 2:
        out["first"], out["last"] = parts[0], parts[1]
    else:
        out["first"] = parts[0]
        # Keep a trailing suffix (II, III, Jr, Sr) attached to the last name.
        suffixes = {"ii", "iii", "iv", "jr", "jr.", "sr", "sr.", "v"}
        if parts[-1].lower().strip(".") in {s.strip(".") for s in suffixes} and len(parts) >= 4:
            out["last"] = " ".join(parts[-2:])
            out["middle"] = " ".join(parts[1:-2])
        else:
            out["last"] = parts[-1]
            out["middle"] = " ".join(parts[1:-1])
    if out["middle"]:
        out["middle_initial"] = (out["middle"].split()[0][0] + ".") if out["middle"].split() else ""
    return out


def _vget(values: dict, dotted: str, default: Any = None) -> Any:
    cur: Any = values or {}
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def resolve_identity(cfg: dict, values: Optional[dict] = None) -> dict:
    """
    Merge config.yaml [bot_identity] defaults with local vault overrides
    (identity.* and email.*). Returns a single resolved persona dict. The
    merged runtime cfg already has values folded in, so callers can pass cfg
    alone; `values` is accepted for the management CLI which works pre-merge.
    """
    bi = ((cfg or {}).get("mail", {}) or {}).get("identity", {}) or {}
    loc_cfg = bi.get("location", {}) or {}
    v = values or {}

    full_name = _vget(v, "identity.full_name") or bi.get("full_name", "Ragnarok BB_Runner")
    name = split_name(full_name)

    phone = _vget(v, "identity.phone") or bi.get("phone", "")
    avatar = bi.get("avatar_path", "images/ragnarok_avatar.png")
    alias = bi.get("alias", "RAGNAROK")

    # Email / inbox (address + host + ports are non-secret; password is a secret).
    email_address = _vget(v, "email.address") or _vget(v, "mail.username")
    email_host = _vget(v, "email.host") or _vget(v, "mail.host")
    if not email_host and email_address and "@" in email_address:
        email_host = email_address.split("@", 1)[1]
    email_pw = _vget(v, "email.password") or _vget(v, "mail.password")
    imap_port = _vget(v, "email.imap_port") or _vget(v, "mail.imap.port") or 993
    smtp_port = _vget(v, "email.smtp_port") or _vget(v, "mail.smtp.port") or 465

    return {
        "alias": alias,
        "full_name": full_name,
        "first_name": name["first"],
        "middle_name": name["middle"],
        "middle_initial": name["middle_initial"],
        "last_name": name["last"],
        "avatar_path": avatar,
        "phone": phone,
        "location": {
            "city": loc_cfg.get("city", "Fort Worth"),
            "state": loc_cfg.get("state", "TX"),
            "zip": loc_cfg.get("zip", "76179"),
            "country": loc_cfg.get("country", "USA"),
        },
        "email": {
            "address": email_address,
            "host": email_host,
            "imap_port": int(imap_port) if str(imap_port).isdigit() else imap_port,
            "smtp_port": int(smtp_port) if str(smtp_port).isdigit() else smtp_port,
            "password": email_pw,   # SECRET — never log / never serialize to artifacts
        },
    }


def public_identity(identity: dict) -> dict:
    """Identity with the email password stripped — safe for artifacts / logs /
    the 'what a manual registration would use' record in site_mapping."""
    out = {k: v for k, v in identity.items() if k != "email"}
    email = dict(identity.get("email") or {})
    email.pop("password", None)
    out["email"] = email
    return out
