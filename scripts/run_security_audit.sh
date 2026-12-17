#!/bin/bash
set -euo pipefail

GAM="$HOME/bin/gam7/gam"
if command -v gam >/dev/null 2>&1; then
    GAM="$(command -v gam)"
fi

OUT_DIR="${1:-./raw_export}"
mkdir -p "$OUT_DIR"

echo "[1/4] Экспорт пользователей (2SV, права, последний вход)..."
"$GAM" print users fields primaryEmail,orgUnitPath,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,suspended,lastLoginTime > "$OUT_DIR/users_security.csv"

echo "[2/4] Экспорт ролей администраторов..."
"$GAM" print adminroles > "$OUT_DIR/admin_roles.csv"

echo "[3/4] Экспорт назначений ролей (RBAC)..."
"$GAM" print admins > "$OUT_DIR/admin_assignments.csv"

echo "[4/4] Экспорт OAuth-токенов пользователей..."
"$GAM" all users print tokens > "$OUT_DIR/oauth_tokens.csv"

echo "[DONE] Выгрузка сохранена в $OUT_DIR. Запуск анализатора..."
python3 "$(dirname "$0")/analyze_audit.py" "$OUT_DIR"
