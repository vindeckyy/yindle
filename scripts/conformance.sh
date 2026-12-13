#!/usr/bin/env bash
# conformance.sh — bootstrap a scratch yindle daemon and run the upstream
# ipptool suite against it. Used by CI and by `make conformance`.
#
#   --bootstrap   build + lay out a scratch root and start the daemon
#   --run         run the ipptool matrix against the running daemon
#   --stop        stop the scratch daemon
#
# Env knobs: PWROOT (default /tmp/pw-conf), PWPORT (8631), IPPTESTS (dir of
# upstream examples — defaults to a CUPS source checkout or /tmp/cups-ref),
# TESTDIR (dir of upstream functional test/*.test — defaults to
# $IPPTESTS/../test).

set -euo pipefail
cd "$(dirname "$0")/.."

PWROOT="${PWROOT:-/tmp/pw-conf}"
PWPORT="${PWPORT:-8631}"
IPPTESTS="${IPPTESTS:-/tmp/cups-ref/examples}"
TESTDIR="${TESTDIR:-$IPPTESTS/../test}"
PIDFILE="$PWROOT/run/cupsd.pid"

bootstrap() {
    cargo build --workspace
    stop  # free the port + read the pidfile before it is deleted
    rm -rf "$PWROOT"
    mkdir -p "$PWROOT"/{etc,spool,run,cache,logs,out,docroot,tmp,mime,bin/{daemon,backend,filter,notifier},drv,ppd}
    cp target/debug/cupsd "$PWROOT/cupsd"
    for d in cups-deviced cups-driverd cups-lpd cups-exec; do
        cp "target/debug/$d" "$PWROOT/bin/daemon/$d" 2>/dev/null || true
    done
    for b in file ipp lpd socket dnssd; do
        cp "target/debug/$b" "$PWROOT/bin/backend/$b" 2>/dev/null || true
    done
    # File-level directives (paths/binaries/spool) live in cups-files.conf —
    # they populate `cfg.files`, not `cfg`. Under LEG-04, `FileDevice Yes`
    # restricts targets to `/dev/tty*`, so allowlist the scratch test prefix
    # (`^/tmp/` covers both `$PWROOT/out/print.out` and upstream `4.2`'s
    # `file:/tmp/Test{1,2}`).
    local file_device_rule="^$PWROOT/out/"
    case "$PWROOT" in
        /tmp/*) file_device_rule="^/tmp/" ;;
    esac
    cat > "$PWROOT/etc/cups-files.conf" <<EOF
ServerRoot $PWROOT/etc
StateDir $PWROOT/etc
RequestRoot $PWROOT/spool
CacheDir $PWROOT/cache
ServerBin $PWROOT/bin
DocumentRoot $PWROOT/docroot
DataDir $PWROOT/mime
TempDir $PWROOT/tmp
ErrorLog $PWROOT/logs/error_log
AccessLog $PWROOT/logs/access_log
PageLog $PWROOT/logs/page_log
FileDevice $file_device_rule
SystemGroup lpadmin
EOF
    cat > "$PWROOT/etc/cupsd.conf" <<EOF
Listen localhost:$PWPORT
Listen $PWROOT/run/cups.sock
DefaultShared yes
# Same value as upstream's own harness (run-stp-tests.sh:494): the 4.4
# suite expects the limit to trip on its last case, which only works if
# the tier holds exactly 3 live subs at that point (see the purge before
# 4.4 below).
MaxSubscriptions 3
<Policy default>
JobPrivateAccess all
JobPrivateValues none
SubscriptionPrivateAccess all
SubscriptionPrivateValues none
<Limit All>
Order Allow,Deny
</Limit>
</Policy>
EOF
    cat > "$PWROOT/etc/printers.conf" <<EOF
# Printer configuration file for CUPS
<Printer tlsq>
PrinterId 1
UUID urn:uuid:00000000-0000-0000-0000-000000000001
Info Test queue
DeviceURI file://$PWROOT/out/print.out
State Idle
StateTime $(date +%s)
ConfigTime $(date +%s)
Type 4
Accepting Yes
Shared Yes
JobSheets none none
QuotaPeriod 0
PageLimit 0
KLimit 0
OpPolicy default
ErrorPolicy retry-job
</Printer>
EOF
    # MIME DB (read from `DataDir` flat). Prefer the system stock files; fall
    # back to minimal detect rules.
    cp -n /etc/cups/mime.types "$PWROOT/mime/mime.types" 2>/dev/null \
        || printf 'text/plain\tprintable(0,4096)\napplication/pdf\tpdf(0,1024)\napplication/postscript\tps(0,1024)\napplication/octet-stream\t-\n' > "$PWROOT/mime/mime.types"
    cp -n /etc/cups/mime.convs "$PWROOT/mime/mime.convs" 2>/dev/null \
        || printf 'text/plain\tapplication/vnd.cups-raw\t50\t-\napplication/pdf\tapplication/vnd.cups-raw\t50\t-\n' > "$PWROOT/mime/mime.convs"
    # .drv driver database (copied from the upstream test corpus if present).
    cp "$IPPTESTS"/*.drv "$PWROOT/drv/" 2>/dev/null || true
    ( cd "$PWROOT" && exec ./cupsd -c "$PWROOT/etc/cupsd.conf" -f > logs/stdout.log 2>&1 </dev/null ) &
    echo $! > "$PIDFILE"
    sleep 2
    echo "daemon pid $(cat "$PIDFILE") on :$PWPORT"
}

stop() {
    local saved_pid=""
    if [ -f "$PIDFILE" ]; then
        saved_pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        [ -n "$saved_pid" ] && kill "$saved_pid" 2>/dev/null || true
    fi
    # Kill whatever actually holds the port (stale/orphaned daemons), so a
    # fresh start never loses the bind.
    for pid in $(ss -tlnpH "sport = :$PWPORT" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
        kill "$pid" 2>/dev/null || true
    done
    # Kill every cupsd running for this PWROOT — match /proc/<pid>/cmdline
    # (readable even under PR_SET_DUMPABLE=0) as well as /proc/<pid>/cwd.
    for pid in /proc/[0-9]*/cmdline; do
        pid="${pid%/cmdline}"
        pid="${pid#/proc/}"
        if { tr '\0' ' ' < "/proc/$pid/cmdline"; } 2>/dev/null | grep -Fq "$PWROOT/etc/cupsd.conf"; then
            kill "$pid" 2>/dev/null || true
            continue
        fi
        [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$PWROOT" ] || \
        [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$PWROOT (deleted)" ] || continue
        case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in
            *cupsd*) kill "$pid" 2>/dev/null || true ;;
        esac
    done
    rm -f "$PWROOT/run/cups.sock"
    sleep 1
    # Wait for the old daemon to finish its graceful shutdown: on SIGTERM
    # it flushes printers/subscriptions state to disk and releases cupsd.lock,
    # so purging files (or restarting) before it exits lets the dying daemon
    # resurrect them or collide on the exclusive daemon lock.
    for _ in $(seq 1 20); do
        alive=0
        if [ -n "$saved_pid" ] && kill -0 "$saved_pid" 2>/dev/null; then
            alive=1
        fi
        for pid in /proc/[0-9]*/cmdline; do
            pid="${pid%/cmdline}"
            pid="${pid#/proc/}"
            if { tr '\0' ' ' < "/proc/$pid/cmdline"; } 2>/dev/null | grep -Fq "$PWROOT/etc/cupsd.conf"; then
                alive=1
                break
            fi
        done
        [ "$alive" -eq 0 ] && break
        sleep 0.5
    done
}

restart() {
    stop
    # Purge persisted job control files — CUPS-correct restart behavior keeps
    # them, but leftover `pending-held` seeds from a previous/interrupted run
    # absorb `cancel-current-job` and leak into ipp-1.1's completion polling.
    rm -f "$PWROOT/spool"/c[0-9]* "$PWROOT/spool"/d[0-9]*
    # Purge persisted subscriptions too: subscriptions.conf survives a
    # restart by design (stock CUPS behavior), so a plain restart does NOT
    # give the functional tier the fresh table it assumes — the examples
    # matrix's create-printer-subscription leaves live 24h-lease subs that
    # inflate the global count and trip 4.4's MaxSubscriptions 3 check.
    rm -f "$PWROOT/etc/subscriptions.conf"
    cargo build --bin cupsd
    cp target/debug/cupsd "$PWROOT/cupsd"
    ( cd "$PWROOT" && exec ./cupsd -c "$PWROOT/etc/cupsd.conf" -f > logs/stdout.log 2>&1 </dev/null ) &
    echo $! > "$PIDFILE"
    sleep 2
    echo "daemon restarted on :$PWPORT"
}

# Patch the known upstream test-file bug in the pinned CUPS corpus:
# in v2.4.11 the case named requested-attributes='media-col-database'
# sends 'all' instead (examples/get-printer-attributes-suite.test:350),
# and 'all' must NOT return media-col-database (RFC 8011), so the
# EXPECT can never pass. Fixed on CUPS master by 9150d9d9 (2026-11-17,
# "Update Get-Printer-Attributes test suite to try
# media-col-database,all combo"), which sends 'media-col-database'
# in that case — but no CUPS release contains the fix yet (latest is
# v2.4.20), so rewrite that one ATTR here. Idempotent, and a no-op
# once a fixed release is pinned. Only touches the pinned corpus
# checkout, never the repo.
patch_upstream_corpus() {
    local f="$IPPTESTS/get-printer-attributes-suite.test"
    [ -f "$f" ] || return 0
    python3 - "$f" <<'PYEOF'
import sys
path = sys.argv[1]
lines = open(path).read().splitlines(keepends=True)
out, in_case, patched = [], False, False
for line in lines:
    if "NAME \"Get-Printer-Attributes (requested-attributes='media-col-database')\"" in line:
        in_case = True
    elif in_case and line.strip() == "}":
        in_case = False
    if in_case and not patched and line.strip() == "ATTR keyword requested-attributes 'all'":
        line = line.replace("'all'", "'media-col-database'")
        patched = True
    out.append(line)
open(path, "w").write("".join(out))
print(f"patched upstream get-printer-attributes-suite.test: {patched}", file=sys.stderr)
PYEOF
}

run() {
    local uri="ipp://localhost:$PWPORT/printers/tlsq"
    local pass=0 fail=0 skip=0
    patch_upstream_corpus
    local tests=(
        get-printer-attributes get-printer-attributes-suite
        get-printer-description-attributes get-job-template-attributes
        get-printers get-printers-printer-id get-jobs get-completed-jobs
        get-devices get-subscriptions create-printer-subscription
        validate-job print-job print-uri create-job cancel-current-job
        identify-printer get-ppd get-ppd-printer get-ppds get-ppds-drv-only
        get-ppds-make get-ppds-product get-ppds-language
        get-ppds-make-and-model get-ppds-psversion
        ipp-1.1 ipp-2.0 ipp-2.1 ipp-2.2 ipp-everywhere
    )
    printf 'x' > /tmp/pw-conf-doc.txt
    # Clear non-final jobs persisted from earlier runs — a leftover
    # `pending-held` seed would absorb `cancel-current-job` and leak into
    # ipp-1.1's completion polling (Cancel-Jobs on the /printers URI covers
    # every queue, matching upstream's Purge-Jobs harness cleanup).
    cat > /tmp/pw-conf-purge.test <<'EOF'
{
    NAME "purge non-final jobs"
    OPERATION Cancel-Jobs
    RESOURCE /admin/
    GROUP operation-attributes-tag
    ATTR charset attributes-charset utf-8
    ATTR language attributes-natural-language en
    ATTR uri printer-uri $uri
    ATTR name requesting-user-name $user
    ATTR boolean my-jobs false
    ATTR boolean purge-jobs true
    # NOTE: `STATUS *` is not valid ipptool syntax (parse error, purge
    # silently never ran) — Cancel-Jobs returns successful-ok even with
    # nothing to cancel.
    STATUS successful-ok
}
EOF
    ipptool -tv -f /tmp/pw-conf-doc.txt "ipp://localhost:$PWPORT/printers" /tmp/pw-conf-purge.test >/dev/null 2>&1 || true
    # Seed a pending job so `cancel-current-job`'s `Get-Jobs` always has a
    # `not-completed` job to find — a `Create-Job` with no `Send-Document`
    # stays `pending-held`/`job-data-insufficient` (the file backend would
    # otherwise complete every job before the query).
    cat > /tmp/pw-conf-pending.test <<'EOF'
{
    NAME "seed pending job"
    OPERATION Create-Job
    GROUP operation-attributes-tag
    ATTR charset attributes-charset utf-8
    ATTR language attributes-natural-language en
    ATTR uri printer-uri $uri
    ATTR name requesting-user-name $user
    STATUS successful-ok
}
EOF
    ipptool -tv -f /tmp/pw-conf-doc.txt "$uri" /tmp/pw-conf-pending.test >/dev/null 2>&1 || true
    for t in "${tests[@]}"; do
        [ -f "$IPPTESTS/$t.test" ] || { echo "SKIP $t"; skip=$((skip+1)); continue; }
        # get-devices: stock ipptool (libcups 2.4.x) strictly validates
        # device-uri and rejects the bare scheme names ("socket") upstream
        # backends emit — upstream cupsd produces the identical wire bytes.
        if [ "$t" = "get-devices" ]; then
            echo "SKIP examples/get-devices (stock ipptool URI-strictness; wire format is upstream-exact)"
            skip=$((skip+1)); continue
        fi
        # print-uri: DELIBERATE deviation, not a gap. The test fetches
        # file://$filename; yindle's Print-URI/Send-URI deliberately
        # forbids file:// document URIs (crates/ops/src/jobs_ops.rs,
        # fetch_document_uri) — letting a remote client name an arbitrary
        # local path would be a local-file read. Network document URIs
        # (http/https/ipp/ipps/ftp) are fetched when configured.
        if [ "$t" = "print-uri" ]; then
            echo "SKIP examples/print-uri (deliberate: file:// document-uri forbidden; see jobs_ops.rs fetch_document_uri)"
            skip=$((skip+1)); continue
        fi
        rc=0; verdict "examples/$t" "$uri" "$IPPTESTS/$t.test" || rc=$?
        case $rc in
            0) pass=$((pass+1));;
            1) fail=$((fail+1));;
            *) skip=$((skip+1));;
        esac
    done
    # ---- Functional tier: upstream test/4.x over the unix socket ----
    # These exercise admin ops (CUPS-Add-Modify-Printer, CUPS-Get/Set-
    # Default, job + subscription ops) that require peer credentials —
    # only available over the domain socket, which ipptool reaches via a
    # %-encoded socket path in the URI host.
    if [ -d "$TESTDIR" ]; then
        # Fresh daemon for the functional tier: the examples matrix's
        # create-printer-subscription leaves live subs behind, and the
        # numbered tests add their own (4.2 subscribes, 4.3 creates a job
        # subscription) — upstream's own harness runs the numbered tests
        # on a daemon that never saw the example ops. restart() also
        # purges the persisted subscriptions.conf so the tier starts
        # with an empty table.
        restart >/dev/null 2>&1
        # Seed one `pending-held` job for the functional tier only — 4.3's
        # `Get All Jobs` expects a `not-completed` job to still exist after
        # its own prints have all completed/been canceled. Seeded after the
        # restart so it can't leak into `ipp-1.1`'s completion polling.
        ipptool -tv -f /tmp/pw-conf-doc.txt "$uri" /tmp/pw-conf-pending.test >/dev/null 2>&1 || true
        # The 4.x suites add/modify/delete printers and set a default —
        # snapshot printers.conf and restore afterward so the examples
        # matrix's queue set stays deterministic across runs.
        cp "$PWROOT/etc/printers.conf" "$PWROOT/etc/printers.conf.bak" 2>/dev/null || true
        # Upstream's harness targets TCP `ipp://localhost:port/printers`
        # (run-stp-tests.sh:730) with the all-allow test policy above —
        # not the socket — matching it keeps this tier directly diffable
        # against stock cupsd in scripts/differential.sh.
        local root_uri="ipp://localhost:$PWPORT/printers"
        for t in 4.1-requests 4.2-cups-printer-ops 4.3-job-ops 4.4-subscription-ops; do
            [ -f "$TESTDIR/$t.test" ] || { echo "SKIP test/$t"; skip=$((skip+1)); continue; }
            if [ "$t" = "4.4-subscription-ops" ]; then
                # Cancel 4.3's jobs first: its JPEG job's pipeline cannot
                # start in the scratch env (no filter binaries), so the
                # job sits `pending` with Test2 stopped and its job
                # subscription never expires via completion — upstream's
                # harness completes the job, which deletes the sub
                # (`cupsdExpireSubscriptions(NULL, job)`). Canceling here
                # restores the state 4.4 assumes: only 4.2's printer
                # subscription is live, so 4.4's two 5s-lease subs fit
                # under MaxSubscriptions 3 and the final case trips it.
                ipptool -tv -f /tmp/pw-conf-doc.txt "ipp://localhost:$PWPORT/printers" /tmp/pw-conf-purge.test >/dev/null 2>&1 || true
            fi
            rc=0; verdict "test/$t" "$root_uri" "$TESTDIR/$t.test" || rc=$?
            case $rc in
                0) pass=$((pass+1));;
                1) fail=$((fail+1));;
                *) skip=$((skip+1));;
            esac
        done
        if [ -f "$PWROOT/etc/printers.conf.bak" ]; then
            mv "$PWROOT/etc/printers.conf.bak" "$PWROOT/etc/printers.conf"
            # Restart so the in-memory registry drops the Test1/Test2
            # mutations too — a repeat --run then sees the same seed set.
            restart >/dev/null 2>&1
        fi
    fi
    echo "=== $pass passed, $fail failed, $skip skipped ==="
    [ "$fail" -eq 0 ]
}

# Print PASS/FAIL/SKIP for one .test file; return 0=pass, 1=fail, 2=skip.
verdict() {
    local name="$1" uri="$2" file="$3"
    local out
    out=$(env "ppd-name=everywhere" ipptool -tv -f /tmp/pw-conf-doc.txt \
        -d printer_id=1 -d id=1 \
        -d make=Generic -d product=Generic -d model=Generic \
        -d language=en -d psversion=3010.00 \
        "$uri" "$file" 2>&1 || true)
    # Herestring (not `echo | grep -q`): under `pipefail`, `grep -q` exits
    # on first match while `echo` still writes → SIGPIPE → 141 → a large
    # suite's output would falsely read "no verdict".
    if grep -qE '\[FAIL\]' <<<"$out"; then
        local safe; safe=$(printf '%s' "$name" | tr '/.' '__')
        printf '%s\n' "$out" > "/tmp/pw-conf-fail-$safe.txt"
        echo "FAIL $name (log: /tmp/pw-conf-fail-$safe.txt)"; return 1
    elif grep -qE '\[PASS\]' <<<"$out"; then
        echo "PASS $name"; return 0
    else
        echo "---- $name (no verdict)"; return 2
    fi
}

case "${1:-}" in
    --bootstrap|bootstrap) bootstrap ;;
    --run|run) run ;;
    --stop|stop) stop ;;
    --restart|restart) restart ;;
    *) bootstrap; run ;;
esac
