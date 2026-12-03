#!/bin/sh
# YARAify false-positive pruning during rule fetch: exact rule names
# and the ForgeAuto family are removed from single-rule feed files only.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
filter="$here/../docker/filter-rules.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0

ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fails=$((fails + 1)); }
# expect <ok-msg> <fail-msg> <command...>
expect() {
    okm="$1"; badm="$2"; shift 2
    if "$@"; then ok "$okm"; else bad "$badm"; fi
}

rule() { printf 'rule %s\n{\n    condition:\n        true\n}\n' "$1"; }

run_filter() {
    python3 "$filter" --prune-yaraify-false-positives "$1" > "$tmp/log" 2>&1
}

# Positive, boundary and negative controls in one fixture tree.
d="$tmp/out"; mkdir -p "$d"
rule MULTI_Malware_Unknown_ForgeAuto_0fd7af39_Extrait > "$d/yaraify-MULTI_Malware_Unknown_ForgeAuto_0fd7af39_Extrait.yar"
printf 'private ' > "$d/yaraify-private.yar"; rule WIN_Malware_ForgeAuto_1ec7d1c2 >> "$d/yaraify-private.yar"
rule MULTI_Sample_Unique_ab12cd34 > "$d/yaraify-MULTI_Sample_Unique_ab12cd34.yar"
rule NotForgeAuto_Prefix > "$d/yaraify-NotForgeAuto_Prefix.yar"
rule Some_Rule > "$d/yaraify-mentions.yar"; printf '// MULTI_Malware_Unknown_ForgeAuto_x RANSOMWARE\n' >> "$d/yaraify-mentions.yar"
rule MULTI_Malware_Unknown_ForgeAuto_ffff0000_Extrait > "$d/yaraforge-core.yar"
{ rule MULTI_Malware_Unknown_ForgeAuto_bundled; rule Innocent_Sibling; } > "$d/yaraify-bundle.yar"
printf 'rule RANSOMWARE {\nmeta:\n    description = "This rule is too broad."\ncondition: true }\n' > "$d/yaraify-renamed.yar"
printf 'rule RANSOMWARE : include { condition: true }\n' > "$d/yaraify-include-tag.yar"
printf 'rule\n/* Description of the rule. */\nDetectEncryptedVariants { condition: true }\n' > "$d/yaraify-DetectEncryptedVariants.yar"
rule RANSOMWARE_Example > "$d/yaraify-RANSOMWARE.yar"
rule DetectEncryptedVariants > "$d/other-source-DetectEncryptedVariants.yar"
{ rule RANSOMWARE; rule Innocent_Sibling; } > "$d/yaraify-ransomware-bundle.yar"
printf 'rule RANSOMWARE { condition: true } rule Innocent_Sibling { condition: true }\n' > "$d/yaraify-same-line-bundle.yar"
printf 'rule RANSOMWARE { condition: true } rule /* comment */\nInnocent_Sibling { condition: true }\n' > "$d/yaraify-split-header-bundle.yar"
cat > "$d/yaraify-after-comment-bundle.yar" <<'EOF'
rule RANSOMWARE { condition: true }
/*
description = " */ rule Innocent_Sibling { condition: true } // "
EOF
cat > "$d/yaraify-includes-sibling.yar" <<'EOF'
include "sibling.yar"
rule RANSOMWARE { condition: true }
EOF
set -- Web_Generic_Binary_URL_Download dependsonpythonailib test_Malaysia test_rule_vldslv
for name in "$@"; do
    printf '// This rule is documented here.\n' > "$d/yaraify-$name.yar"
    rule "$name" >> "$d/yaraify-$name.yar"
done
cat > "$d/yaraify-test_Distinct.yar" <<'EOF'
/*
rule RANSOMWARE { condition: true }
*/
rule test_Distinct {
    strings:
        $text = /rule "RANSOMWARE"\/{2}/
    condition:
        $text
}
EOF
rule Suspicious_Process > "$d/yaraify-Suspicious_Process.yar"

run_filter "$d" || bad "filter exited non-zero: $(cat "$tmp/log")"

expect "ForgeAuto rule file pruned" "ForgeAuto rule file survived" \
    test ! -e "$d/yaraify-MULTI_Malware_Unknown_ForgeAuto_0fd7af39_Extrait.yar"
expect "private ForgeAuto rule pruned" "private ForgeAuto rule survived" \
    test ! -e "$d/yaraify-private.yar"
expect "other yaraify rule kept" "other yaraify rule wrongly pruned" \
    test -e "$d/yaraify-MULTI_Sample_Unique_ab12cd34.yar"
expect "name without the _ForgeAuto_ token kept" "NotForgeAuto_Prefix wrongly pruned" \
    test -e "$d/yaraify-NotForgeAuto_Prefix.yar"
expect "comment mention does not prune" "comment mention pruned the file" \
    test -e "$d/yaraify-mentions.yar"
expect "non-yaraify source untouched" "non-yaraify file pruned" \
    test -e "$d/yaraforge-core.yar"
expect "multi-rule bundle kept by the guard" "bundle guard failed: multi-rule file removed" \
    test -e "$d/yaraify-bundle.yar"
expect "bundle skip is reported" "bundle skip not reported" \
    grep -q 'SKIP yaraify-bundle.yar' "$tmp/log"
expect "RANSOMWARE rule pruned by declaration" "RANSOMWARE rule survived" \
    test ! -e "$d/yaraify-renamed.yar"
expect "RANSOMWARE rule with include tag pruned" "RANSOMWARE rule with include tag survived" \
    test ! -e "$d/yaraify-include-tag.yar"
expect "DetectEncryptedVariants rule pruned" "DetectEncryptedVariants rule survived" \
    test ! -e "$d/yaraify-DetectEncryptedVariants.yar"
expect "similar rule name kept despite filename" "similar rule name wrongly pruned" \
    test -e "$d/yaraify-RANSOMWARE.yar"
expect "same rule name in another source kept" "same rule name in another source wrongly pruned" \
    test -e "$d/other-source-DetectEncryptedVariants.yar"
expect "bundle containing exact rule kept" "bundle containing exact rule wrongly pruned" \
    test -e "$d/yaraify-ransomware-bundle.yar"
expect "same-line rule declarations kept" "same-line sibling lost" \
    test -e "$d/yaraify-same-line-bundle.yar"
expect "split rule header kept" "split-header sibling lost" \
    test -e "$d/yaraify-split-header-bundle.yar"
expect "declaration after block comment kept" "sibling after block comment lost" \
    test -e "$d/yaraify-after-comment-bundle.yar"
expect "bundle with included source kept" "bundle with included source lost" \
    test -e "$d/yaraify-includes-sibling.yar"
for name in "$@"; do
    expect "$name rule pruned" "$name rule survived" test ! -e "$d/yaraify-$name.yar"
done
expect "unlisted test rule kept" "unlisted test rule wrongly pruned" \
    test -e "$d/yaraify-test_Distinct.yar"
expect "contextual process rule kept" "contextual process rule wrongly pruned" \
    test -e "$d/yaraify-Suspicious_Process.yar"
expect "drop count reported" "drop count wrong: $(cat "$tmp/log")" \
    grep -q "dropped 9 yaraify rule(s)" "$tmp/log"

# Empty output dir: the glob does not match; must not fail.
e="$tmp/empty"; mkdir -p "$e"
run_filter "$e" || bad "empty rule dir: filter exited non-zero"
expect "empty rule dir is a no-op" "empty rule dir failed: $(cat "$tmp/log")" \
    grep -q 'dropped 0 ' "$tmp/log"

# Invalid output paths must fail clearly instead of reporting a successful no-op.
missing="$tmp/missing"
if run_filter "$missing"; then
    bad "missing rule dir unexpectedly succeeded: $(cat "$tmp/log")"
else
    expect "missing rule dir reports an error" "missing rule dir error was unclear: $(cat "$tmp/log")" \
        grep -Fq "$missing" "$tmp/log"
fi
file="$tmp/not-a-dir"; : > "$file"
if run_filter "$file"; then
    bad "non-directory rule path unexpectedly succeeded: $(cat "$tmp/log")"
else
    expect "non-directory rule path reports an error" "non-directory error was unclear: $(cat "$tmp/log")" \
        grep -Fq "$file" "$tmp/log"
fi

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
echo "ALL OK"
