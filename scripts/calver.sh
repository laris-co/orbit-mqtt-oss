#!/usr/bin/env bash
# CalVer for Orbit: v{yy}.{m}.{d}[-alpha.{HMM}], Bangkok time. HMM = hour*100 + minute, no leading
# zero (09:37 -> 937). A second stable cut on one day takes the next free day number (D may pass 31:
# it is a counter then, not a date). The version lives in orbit/internal/version/VERSION (no "v");
# the binary embeds it, and the image workflow tags images with it.
#
#   scripts/calver.sh            check: current, newest tag, target. Writes nothing.
#   scripts/calver.sh --apply    write the alpha target to VERSION and stop (no commit, no tag, no push)
#   scripts/calver.sh --stable [--apply]
#   scripts/calver.sh --beta   [--apply]
set -euo pipefail
cd "$(dirname "$0")/.."
FILE=orbit/internal/version/VERSION
APPLY=0; CH=alpha
for a in "$@"; do
  case $a in
    --apply) APPLY=1 ;;
    --stable) CH=stable ;;
    --beta) CH=beta ;;
    -h|--help) sed -n 2,12p "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
read -r YY M D H MI < <(TZ=Asia/Bangkok date '+%y %-m %-d %-H %-M')
CUR=$(tr -d '[:space:]' < "$FILE")
TAG=$(git tag -l 'v[0-9]*' --sort=-creatordate | head -1)
taken() { [ "$1" = "$CUR" ] || git rev-parse -q --verify "refs/tags/v$1" >/dev/null; }
if [ "$CH" = stable ]; then
  d=$D; while taken "$YY.$M.$d"; do d=$((d + 1)); done
  NEXT="$YY.$M.$d"
else
  NEXT="$YY.$M.$D-$CH.$((H * 100 + MI))"
  if taken "$NEXT"; then echo "v$NEXT is already taken this minute; try again in a minute" >&2; exit 1; fi
fi
echo "current  v$CUR   ($FILE)"
echo "tag      ${TAG:-none}"
echo "target   v$NEXT  ($CH, $(TZ=Asia/Bangkok date '+%H:%M %Z'))"
if [ $APPLY = 1 ]; then
  echo "$NEXT" > "$FILE"
  echo "wrote    $FILE   (not committed: commit it with the change it versions)"
fi
