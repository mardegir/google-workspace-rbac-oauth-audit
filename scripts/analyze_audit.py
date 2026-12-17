import csv
import os
import sys
from datetime import datetime, timezone

HIGH_RISK_SCOPES = {
    "mail.google.com": "Full Gmail access",
    "gmail.modify": "Read/send/delete Gmail",
    "gmail.send": "Send emails as user",
    "auth/drive": "Full Google Drive access",
    "admin.directory": "Admin Directory management",
    "cloud-platform": "Full Google Cloud access",
    "apps.security": "Admin security controls",
}

INACTIVE_DAYS_THRESHOLD = 90


def read_csv(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def truthy(val):
    return str(val).strip().lower() in ("true", "1", "yes")


def get_ci(row, *candidates, default=""):
    lower_map = {k.lower(): v for k, v in row.items() if k}
    for key in candidates:
        if key.lower() in lower_map and lower_map[key.lower()] != "":
            return lower_map[key.lower()]
    return default


def assess_scopes(scope_str):
    hits = []
    text = str(scope_str or "")
    for needle, label in HIGH_RISK_SCOPES.items():
        if needle in text:
            # Не помечаем drive.file как полный доступ к Drive
            if needle == "auth/drive" and "auth/drive.file" in text and text.count("auth/drive") == text.count("auth/drive.file"):
                continue
            hits.append(label)
    return sorted(set(hits))


def main():
    raw_dir = sys.argv[1] if len(sys.argv) > 1 else "./raw_export"
    users = read_csv(os.path.join(raw_dir, "users_security.csv"))
    roles = read_csv(os.path.join(raw_dir, "admin_roles.csv"))
    assignments = read_csv(os.path.join(raw_dir, "admin_assignments.csv"))
    tokens = read_csv(os.path.join(raw_dir, "oauth_tokens.csv"))

    role_map = {}
    for r in roles:
        rid = get_ci(r, "roleId", "id")
        rname = get_ci(r, "roleName", "name", default=rid)
        if rid:
            role_map[rid] = rname

    super_admins = []
    delegated_admins = []
    admins_no_2sv = []
    users_no_2sv = []
    dormant_users = []

    now = datetime.now(timezone.utc)
    for u in users:
        email = get_ci(u, "primaryEmail", "email")
        suspended = truthy(get_ci(u, "suspended"))
        if suspended:
            continue

        is_admin = truthy(get_ci(u, "isAdmin"))
        is_del = truthy(get_ci(u, "isDelegatedAdmin"))
        enrolled_2sv = truthy(get_ci(u, "isEnrolledIn2Sv"))
        last_login = get_ci(u, "lastLoginTime")

        if is_admin:
            super_admins.append(email)
        if is_del:
            delegated_admins.append(email)

        if not enrolled_2sv:
            users_no_2sv.append(email)
            if is_admin or is_del:
                admins_no_2sv.append(email)

        if last_login and not last_login.startswith("1970-01-01"):
            try:
                dt = datetime.fromisoformat(last_login.replace("Z", "+00:00"))
                if (now - dt).days >= INACTIVE_DAYS_THRESHOLD:
                    dormant_users.append((email, (now - dt).days))
            except ValueError:
                pass

    risky_tokens = []
    for t in tokens:
        user = get_ci(t, "user", "primaryEmail")
        app_name = get_ci(t, "displayText", "clientId", default="Unknown App")
        scopes = get_ci(t, "scopes")
        risks = assess_scopes(scopes)
        if risks:
            risky_tokens.append((user, app_name, risks))

    print("\n================ GWS SECURITY AUDIT SUMMARY ================")
    print(f"Active users audited:         {len([u for u in users if not truthy(get_ci(u, 'suspended'))])}")
    print(f"Super Admins:                 {len(super_admins)} -> {super_admins}")
    print(f"Delegated Admins (RBAC):      {len(delegated_admins)} -> {delegated_admins}")
    print(f"Admins WITHOUT 2SV [HIGH]:    {len(admins_no_2sv)} -> {admins_no_2sv}")
    print(f"Users WITHOUT 2SV [MEDIUM]:   {len(users_no_2sv)}")
    print(f"Dormant users (>=90d):        {len(dormant_users)}")
    print(f"Role assignments exported:    {len(assignments)}")
    for a in assignments:
        who = get_ci(a, "assignedToUser", "assignedTo", "user", "email")
        rid = get_ci(a, "roleId")
        rname = get_ci(a, "roleName", default=role_map.get(rid, rid))
        scope = get_ci(a, "scopeType", default="CUSTOMER")
        ou_id = get_ci(a, "orgUnitId", "orgUnitPath")
        scope_label = f"{scope} ({ou_id})" if ou_id else scope
        print(f"  - {who}: {rname} [{scope_label}]")

    print(f"Total OAuth tokens found:     {len(tokens)}")
    print(f"High-risk OAuth tokens:       {len(risky_tokens)}")
    for user, app_name, risks in risky_tokens:
        print(f"  [RISK] {user} -> {app_name}: {', '.join(risks)}")
    print("============================================================\n")


if __name__ == "__main__":
    main()
