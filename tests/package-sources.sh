#!/bin/sh
# Exercise source selection without touching system repositories.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/bin" "$root/scripts"
cp deploy/monitoring/grafana.asc "$root/scripts/"
for script in setup-grafana-apt.sh setup-grafana-dnf.sh; do
    sed -e "s|/etc/apt|$root/etc/apt|g" \
        -e "s|/etc/pki|$root/etc/pki|g" \
        -e "s|/etc/yum.repos.d|$root/etc/yum.repos.d|g" \
        "deploy/monitoring/$script" > "$root/scripts/$script"
done
cat > "$root/bin/apt-get" <<'EOF'
#!/bin/sh
for arg do
    case "$arg" in
        Dir::Etc::sourcelist=*)
            source=${arg#*=}
            cat "$source" >> "$HP_TEST_LOG"
            [ "${HP_TEST_FAIL_ALL:-0}" != 1 ] || exit 1
            if [ "${HP_TEST_MIRROR:-0}" = 1 ]; then
                grep -q 'mirrors.tuna.tsinghua.edu.cn' "$source"
                exit $?
            fi
            grep -q 'packages.grafana.com' "$source"
            exit $?
            ;;
    esac
done
exit 0
EOF
cat > "$root/bin/apt-cache" <<'EOF'
#!/bin/sh
echo 'package | version | source'
EOF
cat > "$root/bin/dnf" <<'EOF'
#!/bin/sh
for arg do
    case "$arg" in
        --setopt=reposdir=*)
            dir=${arg#--setopt=reposdir=}
            cat "$dir/honeypot-grafana.repo" >> "$HP_TEST_LOG"
            [ "${HP_TEST_FAIL_ALL:-0}" != 1 ] || exit 1
            grep -q 'packages.grafana.com' "$dir/honeypot-grafana.repo"
            exit $?
            ;;
    esac
done
exit 1
EOF
printf '#!/bin/sh\nexit 0\n' > "$root/bin/rpm"
chmod +x "$root/bin/"*
PATH="$root/bin:$PATH"
HP_TEST_LOG="$root/log"
export PATH HP_TEST_LOG
touch "$HP_TEST_LOG"

sh "$root/scripts/setup-grafana-apt.sh"
grep -q 'packages.grafana.com/oss/deb' "$root/etc/apt/sources.list.d/honeypot-grafana.list"
grep -q 'https://apt.grafana.com' "$HP_TEST_LOG"
grep -q 'https://packages.grafana.com' "$HP_TEST_LOG"
HP_TEST_MIRROR=1 sh "$root/scripts/setup-grafana-apt.sh"
grep -q 'mirrors.tuna.tsinghua.edu.cn/grafana/apt' "$root/etc/apt/sources.list.d/honeypot-grafana.list"
cp "$root/etc/apt/sources.list.d/honeypot-grafana.list" "$root/previous"
if HP_TEST_FAIL_ALL=1 sh "$root/scripts/setup-grafana-apt.sh"; then
    echo 'APT unexpectedly succeeded with both sources unavailable' >&2
    exit 1
fi
cmp "$root/previous" "$root/etc/apt/sources.list.d/honeypot-grafana.list"

: > "$HP_TEST_LOG"
sh "$root/scripts/setup-grafana-dnf.sh"
grep -q 'baseurl=https://packages.grafana.com/oss/rpm' "$root/etc/yum.repos.d/honeypot-grafana.repo"
grep -q 'baseurl=https://rpm.grafana.com' "$HP_TEST_LOG"
cp "$root/etc/yum.repos.d/honeypot-grafana.repo" "$root/previous"
if HP_TEST_FAIL_ALL=1 sh "$root/scripts/setup-grafana-dnf.sh"; then
    echo 'DNF unexpectedly succeeded with both sources unavailable' >&2
    exit 1
fi
cmp "$root/previous" "$root/etc/yum.repos.d/honeypot-grafana.repo"
echo 'Package source selection checks passed.'
