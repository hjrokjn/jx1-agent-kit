#!/usr/bin/env bash
# audit.sh — BẮT BUỘC chạy trước khi push.
#   1) secret (mật khẩu / khoá / token / API / IP thật / MAC): quét TOÀN repo — kể cả sources/ và FILE BINARY —
#      + quét LỊCH SỬ git (giá trị đã xoá ở commit sau vẫn còn trong history).
#   2) thông tin cá nhân (IP nội bộ, tên máy, tên người, SĐT, email, số dài): quét TOÀN repo đã track
#      + pattern riêng của bạn trong scripts/.pii-local (không commit). THIẾU file này ⇒ FAIL
#      (bỏ qua có ý thức bằng: ALLOW_NO_PII_FILE=1 ./scripts/audit.sh).
#   3) rác & file quá lớn (cảnh báo, không chặn).
# Exit 1 nếu có phát hiện. Dùng: ./scripts/audit.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2

# Danh sách từ khoá riêng của chủ repo (KHÔNG commit). Ưu tiên file NGOÀI repo để an toàn khi
# chia sẻ cả thư mục; vẫn nhận scripts/.pii-local hoặc đường dẫn trong $PII_LOCAL.
LOCAL=""
for _c in "${PII_LOCAL:-}" "$HOME/.jx1-repo-pii.txt" "$ROOT/scripts/.pii-local"; do
  if [ -n "$_c" ] && [ -f "$_c" ]; then LOCAL="$_c"; break; fi
done
fail=0
hist_warn=0

# Bộ lọc dòng: CHỈ bỏ qua khi giá trị đã là placeholder rõ ràng.
# Trước đây danh sách này chứa cả PASSWORD|PASS|ví dụ|VD:|placeholder ⇒ bỏ qua nguyên dòng văn xuôi
# có mật khẩu thật. Không dùng lại các token đó ở cấp dòng nữa.
ALLOW_LINE='127\.0\.0\.1|0\.0\.0\.0|<[A-Z_]+>|<MAT_KHAU>|<MK_[A-Z_]+>|<PASSWORD>|xxx|XXX|<REDACTED>|\.\.\.|placeholder-|^[^:]+:[0-9]+: *description:|RFC1918'

echo "== 1. Secret / khoá / IP thật / MAC (toàn repo, kể cả binary) =="
SEC='((^|[^A-Za-z0-9_])(pass|pwd|passwd|password|matkhau|mk|db_pass|dbpass)["'"'"']? *[:=] *[^ <"'"'"']{3,})'
SEC="$SEC"'|((^|[^A-Za-z0-9_])(mật khẩu|mat khau)["'"'"']? *[:=] *[^ <"'"'"']{3,})'
SEC="$SEC"'|((^|[^A-Za-z0-9_])(pass|pwd|password|mật khẩu|mat khau)[ 	]+["'"'"'`]?[0-9][A-Za-z0-9!@#$%^&*_.-]{2,})'
# Bổ sung sau audit run-2: dạng "từ khoá + VÀI TỪ Ở GIỮA + giá trị" (vd: "pass giải nén `x`") và dạng
# từ khoá + giá trị CHỨA CHỮ SỐ (vd: "pass 12345") — đều là mật khẩu thật nhưng 3 dòng trên bỏ sót.
SEC="$SEC"'|((^|[^A-Za-z0-9_-])(pass|pwd|password|mật khẩu|mat khau)[^A-Za-z0-9_]{0,24}["'"'"'`][A-Za-z0-9!@#$%^&*_.-]{3,}["'"'"'`])'
SEC="$SEC"'|((^|[^A-Za-z0-9_-])(pass|pwd|password|mật khẩu|mat khau)[^A-Za-z0-9_]{0,24}[A-Za-z][A-Za-z0-9!@#$%^&*_.-]*[0-9][A-Za-z0-9!@#$%^&*_.-]{1,})' 
SEC="$SEC"'|((^|[^A-Za-z0-9_])(pass|pwd|password|mật khẩu|mat khau)[ 	]+["'"'"'`][A-Za-z0-9!@#$%^&*_.-]{3,}["'"'"'`])'
SEC="$SEC"'|((^|[^A-Za-z0-9_])(api[_-]?key|apikey|access[_-]?key|client[_-]?secret|auth[_-]?token|bearer|token|secret)["'"'"']? *[:=] *[^ <"'"'"']{6,})'
SEC="$SEC"'|(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})'
SEC="$SEC"'|([0-9]{8,10}:AA[A-Za-z0-9_-]{25,})'
SEC="$SEC"'|(BEGIN [A-Z ]*PRIVATE KEY)'
SEC="$SEC"'|(sshpass +-p +[^ ]+)|((mysql|mariadb|mysqldump|mongo|psql)[^ ]*( [^ ]+){0,4} +-p[^ ]{4,})'
SEC="$SEC"'|((mongodb|redis|postgres|mysql|mssql|amqp)://[^ ]+)'
SEC="$SEC"'|((^|[^0-9])((25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})([^0-9]|$))'
SEC="$SEC"'|(([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})'

# 1a. cây làm việc: `git grep -a` quét file đã TRACK, kể cả binary (grep -I của bản cũ bỏ qua binary).
if git rev-parse --git-dir >/dev/null 2>&1; then
  hits=$(git grep -InEa "$SEC" -- . ':!scripts/audit.sh' 2>/dev/null | grep -vE "$ALLOW_LINE" || true)
else
  hits=$(grep -rInEa "$SEC" . --exclude=audit.sh 2>/dev/null | grep -vE "$ALLOW_LINE" || true)
fi
if [ -n "$hits" ]; then echo "$hits"; echo "!! NGHI CÓ SECRET / IP THẬT"; fail=1; else echo "OK"; fi

echo
echo "== 1b. Lịch sử git (CẢNH BÁO — giá trị đã xoá vẫn nằm trong history) =="
if git rev-parse --git-dir >/dev/null 2>&1; then
  ncommits=$(git rev-list --all --count 2>/dev/null || echo 0)
  if [ "$ncommits" -gt 2000 ]; then
    echo "!! BỎ QUA: $ncommits commit — quét lịch sử quá lớn, chạy tay: git log -p --all | grep -nE '<pattern>'"
    hist_warn=1
  else
    hist=$(git grep -InEa "$SEC" $(git rev-list --all 2>/dev/null) -- . ':!scripts/audit.sh' 2>/dev/null | sed 's/^[0-9a-f]\{7,40\}://' | sort -u | grep -vE "$ALLOW_LINE" || true)
    if [ -n "$hist" ]; then
      echo "$hist" | head -40
      echo "!! CẢNH BÁO: lịch sử còn $(printf '%s\n' "$hist" | wc -l | tr -d ' ') dòng nghi secret."
      echo "   Xoá ở commit mới KHÔNG xoá khỏi history. Chỉ xử lý nếu đây là credential THẬT của bạn:"
      echo "   1) rotate; 2) git filter-repo --replace-text; 3) force-push. Giá trị mặc định của"
      echo "   pack/wiki cộng đồng thì chỉ cần biết là còn (không chặn push)."
      hist_warn=1
    else echo "OK"; fi
  fi
else echo "OK (không phải git repo)"; fi

echo
echo "== 2. Thông tin cá nhân / hạ tầng (toàn repo đã track) =="
PII='((^|[^0-9])(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]+\.[0-9]+)|([A-Z]:\\\\Users\\\\[A-Za-z0-9._-]+)|((^|[^A-Za-z0-9_])/(Users|home)/[A-Za-z0-9._-]+)|(\+84[0-9 .-]{6,})|((^|[^0-9])0[0-9]{9}([^0-9]|$))|([[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,})|((^|[^0-9])[0-9]{9,13}([^0-9]|$))'
ALLOW_PII='127\.0\.0\.1|<[A-Z_]+>|RFC1918|192\.168\.1\.x|jx1offline@gmail\.com|noreply@example\.com|0-255|0\.0\.0\.0|\.html\.txt|wiki-beta__|jx1-scripts__|tutorials__|jxtools__|simbot__|/Users/<|/home/<|/home/jxser'
if git rev-parse --git-dir >/dev/null 2>&1; then
  pii=$(git grep -InEa "$PII" -- . 2>/dev/null | grep -vE "$ALLOW_PII" || true)
else
  pii=$(grep -rInEa "$PII" . 2>/dev/null | grep -vE "$ALLOW_PII" || true)
fi
if [ -f "$LOCAL" ]; then
  local_hits=$(grep -rInEia --exclude-dir=.git -f <(grep -vE '^\s*(#|$)' "$LOCAL") . 2>/dev/null || true)
  [ -n "$local_hits" ] && pii="$pii
$local_hits"
fi
if [ -n "${pii// /}" ]; then echo "$pii"; echo "!! LỘ THÔNG TIN CÁ NHÂN/HẠ TẦNG"; fail=1; else echo "OK"; fi
if [ -z "$LOCAL" ]; then
  echo "!! KHÔNG TÌM THẤY DANH SÁCH TỪ KHOÁ RIÊNG (scripts/.pii-local hoặc ~/.jx1-repo-pii.txt)."
  echo "   Mục 2 khi đó CHỈ chạy pattern chung ⇒ không đủ để kết luận 'sạch'. Tạo file, hoặc"
  echo "   chấp nhận rủi ro một cách có ý thức: ALLOW_NO_PII_FILE=1 ./scripts/audit.sh"
  [ "${ALLOW_NO_PII_FILE:-0}" = "1" ] || fail=1
fi

echo
echo "== 3. File > 400KB (cảnh báo) =="
find "$ROOT" -type f -not -path "*/.git/*" -size +400k -exec ls -lh {} \; | awk '{print $5, $9}' | sed "s|$ROOT/||"

echo
echo "== 4. Rác không nên commit (cảnh báo) =="
find "$ROOT" -type f -not -path "*/.git/*" \( -name "*.tgz" -o -name "*.zip" -o -name ".DS_Store" -o -name "*.bak" -o -name "*Zone.Identifier" \) -print | sed "s|$ROOT/||"

echo
echo "== 5. Tổng quan =="
printf "files: %s | size: %s | skills: %s | sources: %s | pii-local: %s\n" \
  "$(find "$ROOT" -type f -not -path '*/.git/*' | wc -l | tr -d ' ')" "$(du -sh "$ROOT" | cut -f1)" \
  "$(ls "$ROOT/skills" | wc -l | tr -d ' ')" "$(du -sh "$ROOT/sources" | cut -f1)" \
  "$([ -f "$LOCAL" ] && echo có || echo KHÔNG)"

echo
if [ "$fail" -ne 0 ]; then echo "==> FAIL: xử lý mục 1/2 trước khi push"
elif [ "$hist_warn" -ne 0 ]; then echo "==> PASS (có CẢNH BÁO lịch sử ở mục 1b — đọc trước khi push)"
else echo "==> PASS: sẵn sàng push"; fi
exit $fail
