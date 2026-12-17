#!/usr/bin/env bash

#
# Shared set-up for the Zode netns tests (zl-zipline#250, #254).
# Source it after lib/common_funcs.sh. The layout matches pregen/zodes.zplc
# and pregen/zodes-pair.zplc:
#
#   zpr-relay ---- br0 ---- zpr-zb
#   (relay Zode       \--- zpr-zc
#    + visa service)
#
# The relay hosts the visa service in its own namespace, on its own TUN
# (zl-zipline#229): the relay's `ph zode` puts both its own ZPR address and
# vs.zpr on tun0, so vs.zpr is a local actor of the relay, and the visa
# service runs next to it.
# The relay's VS-API session to vs.zpr, and the visa service's VSS session
# to the relay, stay in the host (over lo). The other Zodes sit on one
# substrate segment (a bridge
# in the relay's namespace) and dial the relay through their configured
# initial link. A Zode in the relay's topology joins through it
# (zl-zipline#252): the relay hands it bootstrap visas for its own
# visa-service session.
#
# Each Zode is a `ph zode` with its own certificate (CN = its policy node
# name), signed by the test CA unless a test says otherwise.
#

export RUST_BACKTRACE=1
DEBUG_TARGETS=${DEBUG_TARGETS:-all=INFO}
KM_IMPL=${KM_IMPL:-noise}

# Every binary under test defaults to the repository's debug build
# (`cargo build --workspace` at the root, or `make build`); the *_BIN
# variables override any of them, and target/ need not exist when they do.
ZPR_TARGET_DIR="$(realpath "$(dirname "$0")/../..")/target/debug"
PH_BIN="${PH_BIN:-$ZPR_TARGET_DIR/ph}"
PH_DEBUG_BIN="${PH_DEBUG_BIN:-$ZPR_TARGET_DIR/ph-cli}"
VS_BIN="${VS_BIN:-$ZPR_TARGET_DIR/vs}"
VS_ADMIN_BIN="${VS_ADMIN_BIN:-$ZPR_TARGET_DIR/vs-admin}"
VALKEY_SERVER_BIN="${VALKEY_SERVER_BIN:-$(realpath -s "$(dirname "$0")/valkey-server")}"
PREGEN=$(realpath "$(dirname "$0")/pregen")

ZODE_PORT=5000

VS_ZPR_ADDR=fd5a:5052::1
RELAY_ZPR_ADDR=fd5a:5052::2
ZB_ZPR_ADDR=fd5a:5052::3
ZC_ZPR_ADDR=fd5a:5052::4
ADMIN_URL="https://[$VS_ZPR_ADDR]:8182"

RELAY_SUBSTRATE_ADDR=10.2.0.1
ZB_SUBSTRATE_ADDR=10.2.0.2
ZC_SUBSTRATE_ADDR=10.2.0.3

# The policy the visa service starts with. A script may set it after
# sourcing this file.
ZODE_POLICY_BIN=zodes.bin2

# What ph logs when it refuses a Stream ID Request that does not come from
# the visa's previous hop (gap 7, zl-zipline#253; mgmt/node.rs
# prepare_next_hop_bind), and the counter of every refused request.
# What a Zode logs when it gets topology from the visa service, and when
# it registers its VSS with it (vss_rpc.rs, vss_worker.rs).
TOPOLOGY='received topology update with [1-9][0-9]* links'
REGISTERED='registered VSS'

# The pattern for a Zode's link-state report (zode_links.rs) that lists
# its link to peer CN $1 in state $2 (Up, Down or Failed).
function link_report() {
  echo "reported Zode link states to the visa service: \\[.*$1=$2"
}

# What the visa service logs (connection_control.rs disconnect_locked) when
# it disconnects the actor at ZPR address $1 for reason $2 (e.g.
# NodeShutdown, a Zode's graceful stop).
function disconnected() { echo "disconnect actor at $(ere_escape "$1") for reason $2"; }

PREV_HOP_REFUSED="refusing Stream ID Request from .*: not the visa's previous hop"
REJECTED='Stream ID Request Rejected'
# What ph logs each time it counts a refusal in REJECTED, for any reason
# (mgmt/node.rs).
REFUSED='refused Stream ID Request [0-9]+ from'

# The bulk transfer of the demo test (zl-zipline#231): BULK_COUNT echo
# requests of BULK_SIZE payload bytes, BULK_INTERVAL seconds apart (about
# 2 MB each way in about 10 s). BULK_PAYLOAD is what one direction carries,
# the yardstick for the relay's received-byte counter.
BULK_COUNT=2000
BULK_SIZE=1000
BULK_INTERVAL=0.005
BULK_PAYLOAD=$((BULK_COUNT * BULK_SIZE))

# Check that every binary and fixture the Zode tests use is present.
function zode_preflight() {
  local F
  # create_zode_network applies no link impairment: refuse the classic
  # tests' override rather than test an unimpaired link in its name.
  if [ -n "${NETEM_PARAMS:-}" ]; then
    echo "NETEM_PARAMS is not supported by the Zode tests"
    exit 1
  fi
  for F in "$VS_BIN" "$VS_ADMIN_BIN" "$VALKEY_SERVER_BIN" "$PREGEN/$ZODE_POLICY_BIN"
  do
    if [ ! -e "$F" ]; then
      echo "required file not found: $F"
      exit 1
    fi
  done
  for F in "$PH_BIN" "$PH_DEBUG_BIN"
  do
    if [ ! -x "$F" ]; then
      echo "required binary not found or not executable: $F"
      exit 1
    fi
  done
}

# Common start of every Zode test, called right after enter_test_namespace:
# check prerequisites, move into a fresh working directory that the EXIT
# trap removes, and make the test CA.
function zode_begin() {
  zode_preflight
  trap zode_cleanup EXIT
  TMPDIR=$(mktemp -d)
  pushd "$TMPDIR" > /dev/null
  create_ca_key_and_cert ca
}

# Kill every helper process this test started that common_funcs'
# get_descendants does not match: ph-cli (e.g. a resident `auth-agent`),
# the Python fake IdPs and echo servers, and zpr-attr-server. Killing only
# the background job that started one (its PID in $!) leaves it running,
# holding its log pipeline open.
function kill_zode_helpers() {
  local PID
  for PID in $(pstree -pT "$$" | grep -oE '(ph-cli|python3|zpr-attr-server)\([0-9]+\)' | grep -oE '[0-9]+')
  do
    kill -9 "$PID" 2> /dev/null || true
  done
}

# The EXIT trap: print every log under the working directory when
# ZPR_TEST_VERBOSE is set, including those of a test's legs in
# subdirectories, then common_funcs' cleanup (which stops everything and
# removes the directory). cleanup prints the top-level valkey.log and
# vs.log itself, so they are left to it.
function zode_cleanup() {
  if [ "${ZPR_TEST_VERBOSE:-no}" != "no" ]; then
    local LOG
    while read -r LOG
    do
      case "$LOG" in
        valkey.log | vs.log) ;;
        *) emitlog "$LOG" ;;
      esac
    done < <(cd "$TMPDIR" && find . -name '*.log' -printf '%P\n' | sort)
  fi
  kill_zode_helpers
  cleanup
}

# Stop every process the test started and remove its namespaces, so a test
# can run its next leg from a clean start. The same first steps as
# common_funcs' cleanup, which the EXIT trap still runs at the end.
function zode_stop_all() {
  local PID
  kill_zode_helpers
  for PID in $(get_descendants) $(jobs -p)
  do
    kill -9 "$PID" 2> /dev/null || true
  done
  wait -f
  destroy_network
}

# Make a second CA, unrelated to the test CA, as $1.key and $1.crt in the
# working directory. A certificate it signs fails verification against the
# test CA (create_ca_key_and_cert copies the test CA from pregen instead).
function create_other_ca() {
  "$ZPR_PKI_BIN" gencakey > "$1.key"
  "$ZPR_PKI_BIN" gencacert /CN="$1" 1 < "$1.key" > "$1.crt"
}

# Build the namespaces in the diagram above. Arguments are NAME:ADDR pairs,
# one per Zode on the bridge (e.g. zb:10.2.0.2); each gets namespace
# zpr-NAME with ADDR/24 on its veth0.
#
# No TUN gets an address here: each `ph zode` applies its own ZPR
# addresses, the relay's vs.zpr included (Assembly::
# ensure_local_zpr_addrs_on_tun), which this layout tests.
function create_zode_network() {
  local PAIR NAME ADDR NS

  new_netns zpr-relay

  # The Zodes' shared segment.
  in_ns zpr-relay ip link add br0 type bridge
  in_ns zpr-relay ip addr add "$RELAY_SUBSTRATE_ADDR/24" dev br0
  in_ns zpr-relay ip link set br0 up

  for PAIR in "$@"
  do
    NAME=${PAIR%%:*}
    ADDR=${PAIR#*:}
    NS=zpr-$NAME
    new_netns "$NS"
    connect_ns "$NS" veth0 zpr-relay "veth-$NAME"
    in_ns zpr-relay ip link set "veth-$NAME" master br0
    in_ns zpr-relay ip link set "veth-$NAME" up
    in_ns "$NS" ip addr add "$ADDR/24" dev veth0
    in_ns "$NS" ip link set veth0 up
  done

  for NS in "${!NETNS_PID[@]}"
  do
    init_zode_ns "$NS"
  done
}

# What every Zode's namespace $1 needs besides its substrate: loopback up,
# and the TUN `ph zode` attaches to (tun0, no address: see
# create_zode_network).
function init_zode_ns() {
  in_ns "$1" ip link set lo up
  in_ns "$1" ip tuntap add name tun0 mode tun multi_queue
  in_ns "$1" ip link set tun0 up
}

# Write the visa service's config, certificate and admin API key, start
# valkey and the visa service with the Zode policy in the relay's
# namespace, and wait until the relay has registered with the visa service.
# A test that needs its own vs-config.toml or admin keys (vs_keys.toml)
# writes them first; they are kept. Run from the test's working directory,
# after launch_relay: the visa service binds its listeners to vs.zpr, which
# must already be on the relay's TUN. Returns non-zero if the relay does
# not register.
function launch_zode_vs() {
  # The visa service still serves TLS on VS-API and admin with this
  # certificate.
  create_actor_key_and_cert ca vs.zpr
  [ -e vs-config.toml ] || emit_vs_config ca vs.zpr > vs-config.toml
  [ -e vs_keys.toml ] || write_vs_admin_key

  in_ns zpr-relay "$VALKEY_SERVER_BIN" \
    --save "" \
    --appendonly no 2>&1 | tee valkey.log | prefix_log valkey &
  # Wait for valkey's port, in the relay's namespace.
  wait_for 15 in_ns zpr-relay bash -c 'exec 3<>/dev/tcp/127.0.0.1/6379'

  start_vs --clear-state

  wait_for 30 check_registered relay.log || {
    echo "the relay did not register with the visa service"
    return 1
  }
}

# Start the visa service with the Zode policy in the relay's namespace,
# appending to vs.log; extra arguments go to vs (launch_zode_vs passes
# --clear-state, a restart keeps the state in valkey). SSL_CERT_FILE lets it
# fetch an OIDC trusted service's JWKS from a fake IdP whose certificate the
# test CA signed.
function start_vs() {
  in_ns zpr-relay env XDG_DATA_HOME=/tmp SSL_CERT_FILE="$PWD/ca.crt" "$VS_BIN" \
    -c vs-config.toml \
    "$@" \
    "$PREGEN/$ZODE_POLICY_BIN" 2>&1 | tee -a vs.log | prefix_log vs &
  sleep 2
}

# The PID of this run's visa service. Anchored on $VS_BIN, as
# ph_pid_for_socket is on $PH_BIN: env execs it.
function vs_pid() {
  pgrep_own -f "^$(ere_escape "$VS_BIN") -c vs-config.toml" | head -n 1
}

# Restart the visa service, keeping its state: kill it at once, wait for it
# to be gone, and start it again. Every node's VS-API session breaks and
# reconnects with a new authentication.
function restart_zode_vs() {
  local PID
  PID=$(vs_pid)
  if [ -z "$PID" ]; then
    echo "no running visa service"
    return 1
  fi
  kill -9 "$PID"
  wait_for 10 process_exited "$PID"
  start_vs
}

# The fake IdP the OIDC Zode tests use (lib/fake-idp.py). Every consumer
# dials the policy's issuer on its own loopback, so one instance runs in
# each namespace that needs it; they share the signing keys, the TLS
# certificate and one state directory, so one `fake-idp.py --rotate` or
# `--revoke-refresh` reaches them all.
IDP_PORT=9000
IDP_ISSUER="https://127.0.0.1:$IDP_PORT"
FAKE_IDP=$(realpath "$(dirname "$0")/lib/fake-idp.py")

# Make the fake IdP's TLS certificate for 127.0.0.1, signed by the test CA,
# and its state directory. Run after create_ca_key_and_cert.
function create_idp_cert() {
  mkdir -p idp-state
  openssl req -new -newkey rsa:2048 -nodes -keyout idp.key \
    -subj "/CN=127.0.0.1" -out idp.csr 2> /dev/null
  openssl x509 -req -in idp.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 1 -out idp.crt \
    -extfile <(printf "subjectAltName=IP:127.0.0.1") 2> /dev/null
}

# Start a fake IdP in namespace zpr-$1 that mints tokens for subject $2,
# and wait until it answers discovery. Returns non-zero if it does not.
# It signs with the first key until `fake-idp.py --rotate` switches it to
# the second, which the policies' seed JWKS leaves out.
function launch_zode_idp() {
  in_ns "zpr-$1" python3 "$FAKE_IDP" \
    --port "$IDP_PORT" \
    --state-dir idp-state \
    --tls-cert idp.crt --tls-key idp.key \
    --signing-key "$PREGEN/fake-idp-rsa.key" \
    --signing-key-2 "$PREGEN/fake-idp-rsa-2.key" \
    --client-id zpr-test-client \
    --sub "$2" --email "$2@example.com" --hd example.com \
    2>&1 | tee "idp-$1.log" | prefix_log "idp-$1" &
  wait_for 15 in_ns "zpr-$1" curl --silent --cacert ca.crt \
    --output /dev/null "$IDP_ISSUER/.well-known/openid-configuration"
}

# Mint an admin API key the way vsapikey does (vs/src/apikey.rs): the visa
# service reads vs_keys.toml from its config directory, and vs-admin reads
# vs-admin.key.
function write_vs_admin_key() {
  python3 - <<'PYEOF'
import base64, hashlib, secrets

key_id = secrets.token_bytes(4).hex()
secret = secrets.token_bytes(32)
b64 = base64.urlsafe_b64encode(secret).rstrip(b"=").decode()
with open("vs_keys.toml", "w") as f:
    f.write(f'[keys.{key_id}]\n')
    f.write('owner = "integration-test"\n')
    f.write('permission = "readwrite"\n')
    f.write('status = "active"\n')
    f.write('created = "2026-11-12"\n')
    f.write(f'secret_hash = "{hashlib.sha256(secret).hexdigest()}"\n')
    f.write('description = "zode tests"\n')
with open("vs-admin.key", "w") as f:
    f.write(f"zpr_vsapi.{key_id}.{b64}\n")
PYEOF
  chmod 600 vs-admin.key
}

# Hot-install the compiled policy $1 (a file name in pregen) with vs-admin,
# from inside the relay's netns. Fails if the visa service rejects it.
function install_zode_policy() {
  echo "Installing policy: $1"
  in_ns zpr-relay \
    "$VS_ADMIN_BIN" --svc-url "$ADMIN_URL" --ca-cert ca.crt \
    --api-key-file vs-admin.key --format compact install "$PREGEN/$1"
}

# Start the relay Zode (`relay = true`, ZODE_LINKS.md rule 4) with its own
# ZPR address first and vs.zpr after it (zl-zipline#229), and wait until
# vs.zpr is on its TUN. $1 is its `forwarding` setting, `true` (the
# default) or `false`: a relay that does not forward refuses forward-only
# visas (visa_mgmt.rs insert_visa). Any further arguments go to `ph` as
# they are (e.g. a security-testing flag); pass $1 to use them. Returns
# non-zero if vs.zpr never appears. Its key and certificate are made on the
# first launch and reused on a relaunch, and the log is appended to, so a
# relaunch keeps the earlier lines. On a relaunch vs.zpr is already on the
# TUN (the TUN persists, and `ph` never removes its addresses), so the wait
# returns at once: the caller waits for the relay's `registered VSS` count
# to rise instead.
function launch_relay() {
  local FORWARDING=${1:-true}
  [ -e relay.crt ] || create_actor_key_and_cert ca relay

  in_ns zpr-relay "$PH_BIN" \
    zode \
    --logging "$DEBUG_TARGETS" \
    --control-path relay.sock \
    --ca-file ca.crt \
    --certificate-file relay.crt \
    --private-key-file relay.key \
    --auth-private-key "$PREGEN/node-rsa-key.pem" \
    --km-impl "$KM_IMPL" \
    --relay true \
    --forwarding "$FORWARDING" \
    --tun-if tun0 \
    --zpr-addr "$RELAY_ZPR_ADDR" \
    --zpr-addr "$VS_ZPR_ADDR" \
    "${@:2}" 2>&1 | tee -a relay.log | prefix_log relay &

  wait_for 15 relay_has_vs_addr || {
    echo "the relay did not put $VS_ZPR_ADDR on its TUN"
    return 1
  }
}

# True once vs.zpr is on the relay's tun0.
function relay_has_vs_addr() {
  in_ns zpr-relay ip -6 addr show dev tun0 | grep -q "inet6 $VS_ZPR_ADDR/"
}

# Section 7 check 1 (zl-zipline#229): the relay's traffic to vs.zpr stays
# in the host. vs.zpr is a local address of the relay, so the kernel routes
# it over lo, never through the TUN and `ph`.
function assert_vs_route_local() {
  local ROUTE
  ROUTE=$(in_ns zpr-relay ip -6 route get "$VS_ZPR_ADDR")
  if [[ "$ROUTE" == *" dev lo "* ]]; then
    echo "assertion OK: the relay routes $VS_ZPR_ADDR over lo"
  else
    echo "ASSERTION FAILED: the relay routes $VS_ZPR_ADDR as '$ROUTE', not over lo"
    return 1
  fi
}

# Assert that the relay's namespace has an established TCP connection from
# address $1 to [$2]:$3 ($4 is the assertion message). This checks the
# source address the client bound, which `ss` shows as the local address.
function assert_relay_conn() {
  local CONNS
  CONNS=$(in_ns zpr-relay ss -Htn state established)
  if grep -qE "\[$(ere_escape "$1")\]:[0-9]+ +\[$(ere_escape "$2")\]:$3( |\$)" <<< "$CONNS"; then
    echo "assertion OK: $4"
  else
    echo "ASSERTION FAILED: $4 (no connection from [$1] to [$2]:$3)"
    echo "$CONNS"
    return 1
  fi
}

# Start Zode NAME in namespace zpr-NAME with an initial link to the relay.
# $1 = name (its certificate CN), $2 = substrate address, $3 = ZPR address,
# $4 = its RSA authentication key, $5 = the CA that signs its certificate
# (default `ca`, the test CA). Its own --ca-file is always the test CA, so
# with another signing CA the Zode still accepts the relay, and it is the
# relay that must refuse the Zode. Any further arguments go to `ph` as they
# are (e.g. --io-engine io_uring); pass $5 to use them. Its key and
# certificate are made on the first launch and reused on a restart. The log
# is appended to, so a restart keeps the earlier lines.
function launch_zode() {
  local NAME=$1 SUBSTRATE=$2 ZPR_ADDR=$3 AUTH_KEY=$4 SIGNING_CA=${5:-ca}
  [ -e "$NAME.crt" ] || create_actor_key_and_cert "$SIGNING_CA" "$NAME"

  in_ns "zpr-$NAME" "$PH_BIN" \
    zode \
    --logging "$DEBUG_TARGETS" \
    --control-path "$NAME.sock" \
    --self-addr "$SUBSTRATE:$ZODE_PORT" \
    --initial-link "relay@$RELAY_SUBSTRATE_ADDR:$ZODE_PORT" \
    --ca-file ca.crt \
    --certificate-file "$NAME.crt" \
    --private-key-file "$NAME.key" \
    --auth-private-key "$AUTH_KEY" \
    --km-impl "$KM_IMPL" \
    --tun-if tun0 \
    --zpr-addr "$ZPR_ADDR" \
    "${@:6}" 2>&1 | tee -a "$NAME.log" | prefix_log "$NAME" &
}

# Send signal $2 to Zode NAME ($1, the relay included) without waiting for
# it to exit. Prints its PID, for wait_zode_exit. Fails if no such Zode
# runs.
function signal_zode() {
  local PID
  PID=$(ph_pid_for_socket "$1.sock")
  if [ -z "$PID" ]; then
    echo "no running Zode $1" >&2
    return 1
  fi
  kill "-$2" "$PID" || return 1
  echo "$PID"
}

# Wait up to 15 s until Zode NAME ($1, with PID $2) has exited, and remove
# its socket, so it can be launched again. Fails if it is still running.
function wait_zode_exit() {
  if ! wait_for 15 process_exited "$2"; then
    echo "Zode $1 (PID $2) did not exit"
    return 1
  fi
  rm -f "$1.sock"
}

# Kill Zode NAME ($1) at once, as a crash or force-quit would, and wait for
# it to be gone (up to wait_zode_exit's 15 s).
function kill_zode() {
  local PID
  PID=$(signal_zode "$1" KILL) || return 1
  wait_zode_exit "$1" "$PID"
}

# True once the Zode logging to $1 has registered with the visa service.
function check_registered() {
  grep -q "$REGISTERED" "$1"
}

# The number of Active links Zode NAME ($1) has to substrate address $2,
# from `ph-cli link show --connections`. Prints "query-failed" and fails
# when ph-cli does, so a dead control socket never reads as zero links.
function active_links_to() {
  local OUT
  if ! OUT=$("$PH_DEBUG_BIN" -p "$1.sock" link show --connections 2> /dev/null); then
    echo "query-failed"
    return 1
  fi
  grep -cE "^ *[0-9]+: $(ere_escape "$2"):[0-9]+ \(Active\)" <<< "$OUT" || true
}

# Succeed when Zode $1 has exactly $3 Active links to substrate address $2.
function has_active_links() {
  [[ "$(active_links_to "$1" "$2")" == "$3" ]]
}

# Wait up to $1 seconds for Zode $2 to have exactly $4 Active links to
# substrate address $3; $5 is the assertion message.
function assert_active_links() {
  if wait_for "$1" has_active_links "$2" "$3" "$4"; then
    echo "assertion OK: $5"
  else
    echo "ASSERTION FAILED: $5 (expected $4 Active links from $2 to $3, got $(active_links_to "$2" "$3"))"
    "$PH_DEBUG_BIN" -p "$2.sock" link show --connections || true
    return 1
  fi
}

# The KIND, DIALS and STATE columns of Zode NAME's ($1) `ph-cli link show`
# row for peer CN $2 (zl-zipline#321), e.g. "topology peer up"; nothing
# when it has no such row.
function zode_link_columns() {
  "$PH_DEBUG_BIN" -p "$1.sock" link show 2> /dev/null |
    awk -v cn="$2" '$1 == cn { print $2, $3, $4; exit }'
}

# Succeed when Zode $1 lists its link to peer CN $2 with KIND, DIALS and
# STATE $3.
function has_zode_link() {
  [[ "$(zode_link_columns "$1" "$2")" == "$3" ]]
}

# Wait up to $1 seconds for Zode $2's `ph-cli link show` to list its link
# to peer CN $3 as $4 (KIND DIALS STATE); $5 is the assertion message.
function assert_zode_link() {
  if wait_for "$1" has_zode_link "$2" "$3" "$4"; then
    echo "assertion OK: $5"
  else
    echo "ASSERTION FAILED: $5 (expected \"$4\", got \"$(zode_link_columns "$2" "$3")\")"
    "$PH_DEBUG_BIN" -p "$2.sock" link show || true
    return 1
  fi
}

# Succeed when Zode $1's `ph-cli link show` lists a refused link from peer
# CN $2, with this Zode at end $3, for reason $4 (zl-zipline#321).
function lists_refusal() {
  "$PH_DEBUG_BIN" -p "$1.sock" link show 2> /dev/null |
    sed -n '/^Refused (last [0-9]*):$/,$p' |
    grep -qE -- " $(ere_escape "$2") +$3 +$(ere_escape "$4")\$"
}

# Succeed when log $1 matches the extended regex $2 more than $3 times.
function log_count_above() {
  local N
  N=$(grep -cE -- "$2" "$1" || true)
  (( N > $3 ))
}

# Wait up to $1 seconds for log $2 to match the extended regex $3 more than
# $4 times (pass the count from before the step); $5 is the message.
function wait_log_after() {
  if wait_for "$1" log_count_above "$2" "$3" "$4"; then
    echo "assertion OK: $5"
  else
    echo "ASSERTION FAILED: $5 (no new match for '$3' in $2)"
    return 1
  fi
}

# Wait until the visa service's reconciler has gone quiet: log $1 gains no
# new match for the sweep pattern $2 for 2 s running, or 20 s pass. A
# login, logout or session replacement returns before its revocation pass
# runs (zl-zipline#289), so a step that counts the next sweep takes its
# baseline only after this, or an earlier pass's sweep could be taken for
# its own.
function settle_sweeps() {
  local LAST N STABLE=0 I
  LAST=$(log_count "$1" "$2")
  for (( I = 0; I < 20; I++ )); do
    sleep 1
    N=$(log_count "$1" "$2")
    if (( N == LAST )); then
      (( ++STABLE >= 2 )) && return 0
    else
      STABLE=0
      LAST=$N
    fi
  done
  echo "warning: the visa service kept sweeping for 20 s; continuing"
}

# The number of lines of log $1 matching the extended regex $2.
function log_count() {
  grep -cE -- "$2" "$1" || true
}

# Assert that log $1 matches the extended regex $2 exactly $3 times (pass
# the count from before the step plus what the step must add); $4 is the
# message.
function assert_log_count() {
  local N
  N=$(log_count "$1" "$2")
  if (( N == $3 )); then
    echo "assertion OK: $4"
  else
    echo "ASSERTION FAILED: $4 (expected $3 matches for '$2' in $1, got $N)"
    return 1
  fi
}

# Assert that log $1 does not match the extended regex $2 ($3 = message).
function assert_no_log() {
  if grep -qE -- "$2" "$1"; then
    echo "ASSERTION FAILED: $3 (unexpected match for '$2' in $1):"
    grep -E -- "$2" "$1" | head -n 5
    return 1
  fi
  echo "assertion OK: $3"
}

# The visa IDs of the relay's last hand-off to Zode $2, as "FORWARD REVERSE",
# from the relay's log $1 (bootstrap_handoff.rs: `handed bootstrap visas
# [A, B] to "CN"`). Prints nothing if there was none.
function last_handoff_ids() {
  grep -oE "handed bootstrap visas \[[0-9, ]+\] to \"$2\"" "$1" | tail -n 1 \
    | grep -oE '\[[0-9, ]+\]' | tr -d '[],' || true
}

# Succeed when $1 is exactly two different visa IDs, both from the visa
# service: at least MIN_VISA_ID (config.rs), the visa service's lowest ID.
# $2 is the assertion message.
function assert_issued_ids() {
  local IDS
  read -r -a IDS <<< "$1"
  if (( ${#IDS[@]} == 2 )) && (( IDS[0] >= 1000 && IDS[1] >= 1000 )) \
    && (( IDS[0] != IDS[1] )); then
    echo "assertion OK: $2 ($1)"
  else
    echo "ASSERTION FAILED: $2 (got '$1')"
    return 1
  fi
}

# Succeed when the hand-off $1 holds two visa-service IDs ([assert_issued_ids])
# that share none with the other hand-off $2: every join gets new visas
# (J6), and no joiner gets another's. $3 names the hand-off in the message.
function assert_new_ids() {
  assert_issued_ids "$1" "$3 holds two visa-service IDs" || return 1
  local ID
  for ID in $1
  do
    if [[ " $2 " == *" $ID "* ]]; then
      echo "ASSERTION FAILED: $3 reuses visa $ID of the other hand-off ($2)"
      return 1
    fi
  done
  echo "assertion OK: $3 shares no ID with the other hand-off ($1; other $2)"
}

# Check the joiner's visa table as it starts (J1, J4), from its log $1:
# every visa inserted into its table (visa_table.rs logs each insert) up to
# the first installed hand-off is exactly the hand-off $2, and the log never
# shows a visa with ID 1 or 2, below any the visa service issues (ph granted
# itself those before zl-zipline#279).
function assert_joiner_table() {
  local INSERTED
  INSERTED=$(sed -nE '/installed bootstrap visas/q; s/.*Visa inserted into VisaTable ID: ([0-9]+),.*/\1/p' "$1" \
    | sort -n | tr '\n' ' ')
  if [[ "$INSERTED" == "$(tr ' ' '\n' <<< "$2" | sort -n | tr '\n' ' ')" ]]; then
    echo "assertion OK: the joiner's table holds only its bootstrap visas ($2)"
  else
    echo "ASSERTION FAILED: the joiner's table holds [$INSERTED], not only its bootstrap visas ($2)"
    return 1
  fi
  assert_no_log "$1" 'Visa inserted into VisaTable ID: [12],' "the joiner holds no visa with ID 1 or 2"
}

# J11 after a join of Zode $2 with the hand-off $3 ("FORWARD REVERSE"): wait
# up to $1 seconds for the Zode's own VS-API visa (J5a) to supersede the
# forward bootstrap visa and for its VS-API stream to be rebound onto it,
# and then, as long again, for the relay (log relay.log) to rebind its side
# of that stream off the reverse bootstrap visa. Then check that no rebind
# failed on that Zode, in its log and its `Rebind Failed` counter. With the
# stream off the bootstrap visa, its expiry (5 minutes) does not break the
# session, so there is no J10 rejoin.
#
# The relay's wait is there because the relay is the ingress of the reverse
# visa of the Zode's new pair, and under "ingress last" it gets that visa
# only on the next tick of its VSS worker (VSS_HEARTBEAT_INTERVAL), after
# the Zode has rebound. A caller that changes the policy as soon as this
# returns could otherwise take the link away before the relay's rebind,
# which the relay then rightly refuses, and a whole-run "no rebind failed
# at the relay" check counts that refusal (zl-zipline#324).
function assert_superseded() {
  local FORWARD=${3%% *}
  local REVERSE=${3##* }
  wait_log_after "$1" "$2.log" "visa [0-9]+ supersedes visa ${FORWARD}([^0-9]|\$)" 0 \
    "$2's own VS-API visa supersedes bootstrap visa $FORWARD (J5a)" || return 1
  wait_log_after "$1" "$2.log" "rebound a stream from visa $FORWARD onto visa [0-9]+" 0 \
    "$2's VS-API stream moves off bootstrap visa $FORWARD (J11)" || return 1
  wait_log_after "$1" relay.log "rebound a stream from visa $REVERSE onto visa [0-9]+" 0 \
    "the relay's VS-API stream moves off bootstrap visa $REVERSE (J11)" || return 1
  assert_no_log "$2.log" 'its rebind onto visa [0-9]+ failed' "no rebind failed on $2" || return 1
  assert_counter_zero "$2" "Rebind Failed"
}

# Print Zode $1's counter $2, as `ph-cli counters` names it: the sum over
# the management counts and every fastpath's counts, since a counter the
# fastpaths keep (the ZBOLT ones, say) is listed once per fastpath. Prints
# nothing if the Zode does not answer or has no such counter.
function zode_counter() {
  "$PH_DEBUG_BIN" -p "$1.sock" counters 2> /dev/null |
    awk -v name="$2" '
      index($0, name ": ") == 1 && substr($0, length(name) + 3) ~ /^[0-9]+$/ {
        sum += substr($0, length(name) + 3); found = 1
      }
      END { if (found) print sum }'
}

# Succeed when Zode $1's counter $2 (as `ph-cli counters` names it, summed
# by zode_counter) is zero.
function assert_counter_zero() {
  local VALUE
  VALUE=$(zode_counter "$1" "$2")
  if [[ "$VALUE" == 0 ]]; then
    echo "assertion OK: $1's '$2' counter is 0"
  else
    echo "ASSERTION FAILED: $1's '$2' counter is '$VALUE', not 0"
    return 1
  fi
}

# Assert that Zode $1's counter $2 is at least $3 ($4 is the message).
# A missing counter (no value) fails.
function assert_counter_at_least() {
  local VALUE
  VALUE=$(zode_counter "$1" "$2")
  if [[ "$VALUE" =~ ^[0-9]+$ ]] && ((VALUE >= $3)); then
    echo "assertion OK: $4 ($1's '$2' counter is $VALUE)"
  else
    echo "ASSERTION FAILED: $4 ($1's '$2' counter is '$VALUE', not at least $3)"
    return 1
  fi
}

# Assert that Zode $1's counter $2 does not move over $3 seconds ($4 is
# the message): whatever drives it has stopped. A missing counter fails.
function assert_counter_steady() {
  local BEFORE AFTER
  BEFORE=$(zode_counter "$1" "$2")
  sleep "$3"
  AFTER=$(zode_counter "$1" "$2")
  if [[ -n "$AFTER" && "$AFTER" == "$BEFORE" ]]; then
    echo "assertion OK: $4 ($1's '$2' counter stays at $AFTER)"
  else
    echo "ASSERTION FAILED: $4 ($1's '$2' counter went from '$BEFORE' to '$AFTER' in $3 s)"
    return 1
  fi
}

# Assert that Zode $1's counter $2 stays within $3 per run, where a run is
# started only by a topology update naming the Zode's peer, so the runs
# are counted as the Zode's TOPOLOGY_WITH_PEER lines ($4 is the message).
# Used for ZBOLT punch and probe runs (docs/ZBOLT.md). A run that sent
# more than $3 fails this even if it has stopped by the time the counter
# is read. A missing counter fails.
function assert_counter_within_runs() {
  local VALUE RUNS
  VALUE=$(zode_counter "$1" "$2")
  RUNS=$(log_count "$1.log" "$TOPOLOGY_WITH_PEER")
  if [[ "$VALUE" =~ ^[0-9]+$ ]] && ((VALUE <= RUNS * $3)); then
    echo "assertion OK: $4 ($1's '$2' counter is $VALUE for $RUNS topology updates naming its peer)"
  else
    echo "ASSERTION FAILED: $4 ($1's '$2' counter is '$VALUE', more than $3 for each of $RUNS topology updates naming its peer)"
    return 1
  fi
}

# Assert that no Zode named in the arguments refused a Stream ID Request:
# none as not from the visa's previous hop (gap 7) and none for any other
# reason in its log, and its `Stream ID Request Rejected` counter, which
# counts every refusal, is zero. The log covers every process of a Zode
# that restarted (launch_zode and launch_relay append to it), the counter
# only the running one. Checks every Zode before failing.
function assert_no_refusals() {
  local ZODE RESULT=0
  for ZODE in "$@"
  do
    assert_no_log "$ZODE.log" "$PREV_HOP_REFUSED" "$ZODE refused no request from a previous hop" || RESULT=1
    assert_no_log "$ZODE.log" "$REFUSED" "$ZODE logged no refused Stream ID Request" || RESULT=1
    assert_counter_zero "$ZODE" "$REJECTED" || RESULT=1
  done
  return "$RESULT"
}

# Ping $2 from Zode $1's namespace, from its own ZPR address, and assert
# that it answers ($3 is the assertion message). The first echo makes the
# Zode request a visa, so up to $4 (default 3) one-second warm-up echoes
# may go unanswered before the five that must all be answered.
function zode_ping() {
  wait_for "${4:-3}" in_ns "zpr-$1" ping -q -n -c 1 -W 1 "$2" > /dev/null 2>&1 || true
  if in_ns "zpr-$1" ping -q -n -c 5 -w 10 "$2" > /dev/null; then
    echo "assertion OK: $3"
  else
    echo "ASSERTION FAILED: $3 ($1 did not get all five echo replies from $2)"
    return 1
  fi
}

# Ping $2 from Zode $1's namespace and assert that none of five echoes is
# answered ($3 is the assertion message). ping's exit status cannot tell
# "no reply" from "some replies", so this reads the received count from its
# summary; no summary (ping itself failed) fails the assertion too.
function zode_no_ping() {
  local OUT RECEIVED
  OUT=$(in_ns "zpr-$1" ping -q -n -c 5 -W 1 "$2" 2>&1 || true)
  RECEIVED=$(sed -nE 's/.*, ([0-9]+) received.*/\1/p' <<< "$OUT")
  if [[ "$RECEIVED" == 0 ]]; then
    echo "assertion OK: $3"
  else
    echo "ASSERTION FAILED: $3 ($1 pinging $2: $(tail -n 2 <<< "$OUT" | head -n 1))"
    return 1
  fi
}

# Drop the substrate traffic between Zodes $1 and $2 only (names with a
# <NAME>_SUBSTRATE_ADDR above, e.g. zb), in both directions: each one's
# veth0 drops what it sends to the other's substrate address. Both still
# reach the relay over the same bridge.
function block_pair() {
  local FROM TO TO_ADDR
  for FROM in "$1" "$2"
  do
    TO=$1
    [[ "$FROM" == "$1" ]] && TO=$2
    TO_ADDR=${TO^^}_SUBSTRATE_ADDR
    in_ns "zpr-$FROM" tc qdisc add dev veth0 root handle 1: prio
    in_ns "zpr-$FROM" tc filter add dev veth0 parent 1: protocol ip u32 \
      match ip dst "${!TO_ADDR}/32" action drop
  done
}

# Undo block_pair $1 $2: remove the filter from both Zodes' veth0.
function unblock_pair() {
  in_ns "zpr-$1" tc qdisc del dev veth0 root
  in_ns "zpr-$2" tc qdisc del dev veth0 root
}

# Print the bytes the relay has received on its substrate: the RX byte
# counter of br0 in the relay's namespace (zl-zipline#231; the netns
# counterpart of the dashboard's relay container rx). br0 counts only the
# frames the bridge passes up to the relay's own stack (addressed to the
# relay, or broadcast and multicast), not those it bridges from one Zode's
# port to another's. So zb-zc traffic over their direct link, which crosses
# the bridge, is not counted, while the same traffic through the relay is.
# The veth-NAME port counters would count both. Never make br0 promiscuous
# (tcpdump on it, say): the bridge then passes every frame up and counts it.
# Read over netlink (`ip -s link`), which honours the namespace.
function relay_rx_bytes() {
  local BYTES
  BYTES=$(in_ns zpr-relay ip -s link show dev br0 | awk 'f { print $1; exit } /RX:/ { f = 1 }')
  if [[ ! "$BYTES" =~ ^[0-9]+$ ]]; then
    echo "cannot read br0's RX bytes in zpr-relay (got '$BYTES')" >&2
    return 1
  fi
  echo "$BYTES"
}

# Send the bulk transfer from Zode $1 to ZPR address $2: BULK_COUNT echo
# requests of BULK_SIZE bytes, BULK_INTERVAL seconds apart, with a 60 s
# deadline. Fails unless at least 95% are answered, or if any reply's
# payload differs from what was sent ($3 is the assertion message). ping
# compares the payload only without -q, and reports a difference as "wrong
# data byte", so it runs without -q and only its summary is printed. Ping
# first with zode_ping, so the flow's visa is in place and the transfer
# does not wait on it.
function bulk_ping() {
  local OUT RECEIVED
  OUT=$(in_ns "zpr-$1" ping -n -c "$BULK_COUNT" -s "$BULK_SIZE" -i "$BULK_INTERVAL" -w 60 "$2" 2>&1 || true)
  RECEIVED=$(sed -nE 's/.*, ([0-9]+) received.*/\1/p' <<< "$OUT")
  if grep -q 'wrong data byte' <<< "$OUT"; then
    echo "ASSERTION FAILED: $3 ($1 pinging $2: a reply's payload differs from the request's)"
    return 1
  fi
  if [[ -n "$RECEIVED" ]] && (( RECEIVED * 100 >= BULK_COUNT * 95 )); then
    echo "assertion OK: $3 ($RECEIVED of $BULK_COUNT answered)"
  else
    echo "ASSERTION FAILED: $3 ($1 pinging $2: $(tail -n 2 <<< "$OUT" | head -n 1))"
    return 1
  fi
}

# Assert that the relay received less than a tenth of BULK_PAYLOAD since
# its br0 RX byte count was $1 (from relay_rx_bytes before a bulk_ping):
# the transfer did not cross the relay ($2 is the assertion message). Keep-
# alives, VS-API traffic and neighbour discovery stay far below the bound.
function assert_relay_rx_flat() {
  local NOW DELTA
  NOW=$(relay_rx_bytes) || return 1
  DELTA=$((NOW - $1))
  if (( DELTA < BULK_PAYLOAD / 10 )); then
    echo "assertion OK: $2 (relay received $DELTA bytes, bound $((BULK_PAYLOAD / 10)))"
  else
    echo "ASSERTION FAILED: $2 (relay received $DELTA bytes, bound $((BULK_PAYLOAD / 10)))"
    return 1
  fi
}

# Assert that the relay received at least BULK_PAYLOAD since its br0 RX
# byte count was $1: the transfer crossed the relay, whose substrate
# receives every echo request from one end and every reply from the other
# ($2 is the assertion message).
function assert_relay_rx_rose() {
  local NOW DELTA
  NOW=$(relay_rx_bytes) || return 1
  DELTA=$((NOW - $1))
  if (( DELTA >= BULK_PAYLOAD )); then
    echo "assertion OK: $2 (relay received $DELTA bytes, at least $BULK_PAYLOAD)"
  else
    echo "ASSERTION FAILED: $2 (relay received $DELTA bytes, fewer than $BULK_PAYLOAD)"
    return 1
  fi
}

# Drop all substrate traffic of Zode NAME ($1), both ways, or restore it.
function block_substrate() {
  in_ns "zpr-$1" tc qdisc add dev veth0 root netem loss 100%
  in_ns zpr-relay tc qdisc add dev "veth-$1" root netem loss 100%
}
function unblock_substrate() {
  in_ns "zpr-$1" tc qdisc del dev veth0 root
  in_ns zpr-relay tc qdisc del dev "veth-$1" root
}

#
# NAT helpers (ZBOLT): Zodes behind NAT routers on the br0 segment
# (zode-nat-test.sh, zode-samenat-test.sh; docs/ZBOLT.md). A NAT router
# is a namespace that create_zode_network put on br0 in place of a Zode.
#

# What a Zode logs, once at INFO, for each topology update it applies that
# names its link to its peer, under pregen/zodes-nat.zplc: its links are
# relay-to-it and zb-zc, so two (vss_worker.rs process_topology; under
# all=DEBUG a second, DEBUG line precedes it, which this does not match).
# Each such update can start a ZBOLT punch or probe run toward the peer.
TOPOLOGY_WITH_PEER='INFO.*received topology update with 2 links'
# nat_up's `symmetric` public port ranges: one for traffic to the relay,
# one for everything else, so a random pick can never give a Zode's other
# traffic the port the relay observed.
SYMMETRIC_RELAY_PORTS=10000-19999
SYMMETRIC_OTHER_PORTS=20000-29999
# How long nat_up's NATs keep an established UDP mapping that sees no
# traffic (conntrack's default is 120 s). Short, so a link that outlives
# it is held open by keep-alives (every 3 s, docs/ZDP.md).
NAT_UDP_STREAM_TIMEOUT=20
# The ZBOLT counter of LAN-candidate probes a Zode sent (counters.rs): no
# probe leaves without a LAN candidate from the visa service's
# same-public-IP gate (docs/ZBOLT.md).
PROBES_SENT='ZBOLT Probes Sent'

# Put Zode NAME ($1) in a new namespace zpr-NAME behind the NAT namespace
# zpr-NAT ($2), on the private network $3.0/24, as host $3.$4 (default
# $3.2) on its veth0, with a default route through the NAT. The NAT side
# of each private network is a bridge lan<last octet of $3> (lan2 for
# 192.168.2) holding $3.1, made on the network's first use; the Zode's
# veth peer veth-NAME is a port of it, so several Zodes can share one
# network.
function put_behind_nat() {
  local NAME=$1 NAT=$2 LAN=$3 HOST=${4:-2}
  local BRIDGE=lan${LAN##*.}
  if ! in_ns "zpr-$NAT" ip link show "$BRIDGE" > /dev/null 2>&1; then
    in_ns "zpr-$NAT" ip link add "$BRIDGE" type bridge
    in_ns "zpr-$NAT" ip addr add "$LAN.1/24" dev "$BRIDGE"
    in_ns "zpr-$NAT" ip link set "$BRIDGE" up
  fi
  new_netns "zpr-$NAME"
  connect_ns "zpr-$NAME" veth0 "zpr-$NAT" "veth-$NAME"
  in_ns "zpr-$NAT" ip link set "veth-$NAME" master "$BRIDGE"
  in_ns "zpr-$NAT" ip link set "veth-$NAME" up
  in_ns "zpr-$NAME" ip addr add "$LAN.$HOST/24" dev veth0
  in_ns "zpr-$NAME" ip link set veth0 up
  in_ns "zpr-$NAME" ip route add default via "$LAN.1"
  init_zode_ns "zpr-$NAME"
}

# Make namespace zpr-NAT ($1) a NAT router between its LAN bridges and its
# veth0 on br0. $2 is empty for a NAT that keeps the source port for every
# destination when it can (masquerade's default), or `symmetric` for one
# that picks a random port for each new destination (`fully-random`):
# from SYMMETRIC_RELAY_PORTS for traffic to the relay, and from
# SYMMETRIC_OTHER_PORTS for the rest.
#
# Unsolicited packets on veth0 are dropped in the input hook, before
# conntrack confirms them; replies to masqueraded flows are forwarded, not
# input, so they pass. The NAT's own address on br0 answers nothing else.
# There is no prerouting (DNAT) chain, so the NAT does not hairpin: a
# packet from a LAN to the NAT's own public address reaches its input and
# nothing answers. Traffic between two of its LANs is forwarded without
# masquerade (it does not leave by veth0).
#
# It also shortens how long an idle established UDP mapping lives
# (NAT_UDP_STREAM_TIMEOUT).
#
# Exits the test at once if nft cannot load the rules, or the timeout
# cannot be set: without the rules the Zodes would not be behind NATs at
# all, and with conntrack's default timeout an idle check would pass
# without keep-alives; either way the checks after this would test
# something else. (Callers run on the left of `||`, so errexit is off in
# here: each such step is checked by hand. A failed `ip` step needs no
# check: nothing would join, and the test fails.) zpr-dev's netns tier
# probes for the nft support (zpr-dev/src/build/tiers.rs, MISSING_NFT_NAT).
function nat_up() {
  local NAT=$1 MASQUERADE='oifname "veth0" masquerade'
  if [[ "${2:-}" == symmetric ]]; then
    # nft applies the first rule that matches: the relay's first. A port
    # range needs a transport-protocol match; the Zodes' substrate is UDP,
    # and anything else gets a plain random mapping.
    MASQUERADE="oifname \"veth0\" ip daddr $RELAY_SUBSTRATE_ADDR meta l4proto udp masquerade to :$SYMMETRIC_RELAY_PORTS fully-random
    oifname \"veth0\" meta l4proto udp masquerade to :$SYMMETRIC_OTHER_PORTS fully-random
    oifname \"veth0\" masquerade fully-random"
  fi
  in_ns "zpr-$NAT" sysctl -qw net.ipv4.ip_forward=1
  if ! in_ns "zpr-$NAT" nft -f - << EOF
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    $MASQUERADE
  }
}
table ip filter {
  chain input {
    type filter hook input priority filter;
    iifname "veth0" ct state established,related accept
    iifname "veth0" drop
  }
}
EOF
  then
    echo "ERROR: nft could not load the NAT rules in zpr-$NAT." >&2
    echo "Install nftables, and load the nf_nat, nf_conntrack, nft_chain_nat, nft_masq" >&2
    echo "and nft_ct modules if the kernel does not load them on demand." >&2
    exit 1
  fi
  if ! in_ns "zpr-$NAT" sysctl -qw "net.netfilter.nf_conntrack_udp_timeout_stream=$NAT_UDP_STREAM_TIMEOUT"
  then
    echo "ERROR: cannot set the UDP conntrack timeout in zpr-$NAT." >&2
    exit 1
  fi
}

# The ADDRESS column of Zode NAME's ($1) `ph-cli link show` row for peer
# CN $2: the live connection's peer address if there is one, else the
# address it dials (link_show.rs).
function zode_link_address() {
  "$PH_DEBUG_BIN" -p "$1.sock" link show 2> /dev/null |
    awk -v cn="$2" '$1 == cn { print $6; exit }'
}

# Assert that Zode $1's address for peer CN $2 is $3 ($4 is the message).
function assert_link_address() {
  local ADDRESS
  ADDRESS=$(zode_link_address "$1" "$2")
  if [[ "$ADDRESS" == "$3" ]]; then
    echo "assertion OK: $4"
  else
    echo "ASSERTION FAILED: $4 ($1's address for $2 is '$ADDRESS', not '$3')"
    return 1
  fi
}

# Print the port at which the relay last observed Zode CN $1 at public
# address $2 when it joined, from relay.log (bootstrap_handoff.rs:
# `requesting bootstrap visas for "CN" observed at ADDR:PORT`). Prints
# nothing if there is no such line.
function relay_observed_port() {
  grep -oE "requesting bootstrap visas for \"$(ere_escape "$1")\" observed at $(ere_escape "$2"):[0-9]+" relay.log |
    tail -n 1 | sed -E 's/.*://'
}

# Cut the relay off from its visa service: stop the visa service's process
# (SIGSTOP), so its sockets stay open but nothing answers. With the visa
# service in the relay's namespace there is no substrate link to block.
function stop_vs() {
  kill -STOP "$(vs_pid)"
}

# Let the visa service that stop_vs stopped run again (SIGCONT).
function cont_vs() {
  kill -CONT "$(vs_pid)"
}

# Zode login helpers (core-tests-reauth and core-tests-oidc,
# zl-zipline#234): log a Zode's user in with ph-cli and --no-browser while
# curl in the Zode's namespace follows the authorization URL ph-cli prints,
# for zode-login-test.sh, zode-oidc-test.sh, oidc-file-interplay-test.sh,
# zode-policy-reauth-test.sh and attr-query-test.sh.

# What ph logs (vs_worker.rs, vss_worker.rs, zode_login.rs, visa_table.rs),
# what the visa service and the fake IdP log, and what ph-cli prints, about
# a Zode login. (REGISTERED is above.)
IDP_LIST='received services update with [1-9]'
LOGGED_IN="Zode login: logged in with $(ere_escape "$IDP_ISSUER")"
LOGGED_OUT='Zode login: logged out'
RENEWED='Zode login: renewed; expires in'
RENEWAL_FAILED='Zode login: silent renewal failed'
EXPIRED='Zode login: expired without a renewal'
POLICY_RENEWAL='Zode login: policy re-authentication answered with a renewal'
REVOKED='Revoked visa [0-9]+'
# The visa service's re-check of an actor's visas after an attribute change
# (vs/src/journal/refresh.rs, zl-zipline#360): the commit of a refresh
# result, of a node's refresh its approval rejects, or of attributes left
# unknown past their deadline. Each names the visas it revoked; the second
# pattern matches one that revoked a visa.
VS_SWEEP_HEAD='(refreshed [^ ]+ from [^ ]+ fetched at|refresh of [^ ]+ from [^ ]+: the node is no longer approved|attributes of [^ ]+ from [^ ]+ unknown past their deadline)'
VS_SWEEP="$VS_SWEEP_HEAD.* [0-9]+ visas revoked \\(journal position"
VS_SWEEP_REVOKED="$VS_SWEEP_HEAD.* [1-9][0-9]* visas revoked \\(journal position"
# A login, renewal or logout the visa service committed that revoked visas
# of the actor in the same commit (journal/reauthorize.rs; zl-zipline#357).
VS_REAUTH_REVOKED='reauthorized .*, [1-9][0-9]* visas revoked'
# A request to the fake IdP's authorization endpoint (an interactive login).
AUTH_REQUEST='"GET /auth'
URL_LINE='Open this URL to continue: '

# Run ph-cli against Zode NAME ($1) in its namespace, trusting the fake
# IdP (whose certificate the test CA signs); the other arguments go to
# ph-cli.
function zode_cli() {
  local NAME=$1
  shift
  in_ns "zpr-$NAME" env -u BROWSER SSL_CERT_FILE="$PWD/ca.crt" \
    "$PH_DEBUG_BIN" -p "$NAME.sock" "$@"
}

# Succeed when ph-cli output file $1 holds more than $2 authorization URLs.
function url_count_above() {
  (( $(grep -cF -- "$URL_LINE" "$1" || true) > $2 ))
}

# Wait up to 60 s for ph-cli output file $2 to print an authorization URL
# beyond the first $3, and GET the newest one with curl in Zode $1's
# namespace, so the fake IdP redirects to ph-cli's loopback callback.
# Returns non-zero if no new URL appears.
function drive_login_url() {
  local NAME=$1 OUT=$2 SEEN=$3 URL
  if ! wait_for 60 url_count_above "$OUT" "$SEEN"; then
    echo "ASSERTION FAILED: ph-cli on $NAME printed no new authorization URL:"
    cat "$OUT"
    return 1
  fi
  URL=$(sed -n "s/.*$URL_LINE//p" "$OUT" | tail -n 1)
  in_ns "zpr-$NAME" curl --silent --show-error --location --cacert ca.crt \
    --output /dev/null "$URL" || true
}

# Start `ph-cli $2 --no-browser` on Zode $1 in the background, writing its
# output to file $3, and drive the login it starts ([drive_login_url]). $2
# is `connect` (exits once logged in) or `auth-agent` (stays resident, to
# answer silent renewals; kill_zode_helpers stops it). Sets LOGIN_PID to
# ph-cli's PID. Returns non-zero if no authorization URL appears.
function start_zode_login() {
  local NAME=$1 COMMAND=$2 OUT=$3
  zode_cli "$NAME" "$COMMAND" --no-browser > "$OUT" 2>&1 &
  LOGIN_PID=$!
  drive_login_url "$NAME" "$OUT" 0
}

# Print the verdict for $1 (0 = pass) and exit with it.
function zode_report() {
  echo
  if [[ "$1" == 0 ]]
  then echo "SUCCESS"
  else echo "FAILURE"
  fi
  exit "$1"
}

# core-tests-oidc helpers
#
# For the tests where a user logs in on zb (zode-login-test.sh,
# zode-oidc-test.sh, oidc-file-interplay-test.sh): the relay with the visa
# service and zb, and a fake IdP in each of their namespaces.

# zode_ping's warm-up for the user flow right after a login: the first
# echoes wait for the visa request that the login now lets through.
USER_FLOW_WARMUP=20

# Start the Zodes of a login test and wait until zb can log in: the
# network, a fake IdP in the relay's namespace (for the visa service's
# JWKS) and one in zb's minting subject $1, the relay, the visa service
# with ZODE_POLICY_BIN, and zb. Returns non-zero, after the first failed
# step, unless zb has registered its VSS and received the policy's
# identity providers.
function launch_login_zodes() {
  create_zode_network "zb:$ZB_SUBSTRATE_ADDR"
  create_idp_cert
  launch_zode_idp relay user-vs-unused || return 1
  launch_zode_idp zb "$1" || return 1
  launch_relay || return 1
  launch_zode_vs || return 1
  launch_zode zb "$ZB_SUBSTRATE_ADDR" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
  wait_log_after 60 zb.log "$REGISTERED" 0 "zb joins and registers its VSS" || return 1
  wait_log_after 30 zb.log "$IDP_LIST" 0 "zb has the identity-provider list"
}

# Succeed when `ph-cli login-status` on zb has the line $1.
function zb_status_is() {
  zode_cli zb login-status 2> /dev/null | grep -qxF -- "$1"
}

# Wait up to $1 seconds for `ph-cli login-status` on zb to have the line
# $2; $3 is the assertion message.
function assert_status() {
  if wait_for "$1" zb_status_is "$2"; then
    echo "assertion OK: $3"
  else
    echo "ASSERTION FAILED: $3 (no line '$2' in login-status):"
    zode_cli zb login-status || true
    return 1
  fi
}

# Log a user in on zb with `ph-cli connect` (no resident agent): drive the
# authorization URL, and assert that connect exits 0 and that zb logs the
# login. ph-cli's output goes to connect.out.
function zb_connect() {
  local LOGINS
  LOGINS=$(log_count zb.log "$LOGGED_IN")
  start_zode_login zb connect connect.out || return 1
  if wait "$LOGIN_PID"; then
    echo "assertion OK: connect exits 0"
  else
    echo "ASSERTION FAILED: connect exited non-zero:"
    cat connect.out
    return 1
  fi
  wait_log_after 5 zb.log "$LOGGED_IN" "$LOGINS" "zb logs the login"
}

# Run vs-admin against the admin API, from inside the relay's netns.
function vs_admin() {
  in_ns zpr-relay \
    "$VS_ADMIN_BIN" --svc-url "$ADMIN_URL" --ca-cert ca.crt \
    --api-key-file vs-admin.key --format compact "$@"
}

# Succeed when the visa service has no actor at ZPR address $1: its admin
# API answers 404. A failed lookup of any other kind does not count.
function actor_gone() {
  local OUT
  OUT=$(vs_admin actors --addr "$1" 2>&1) && return 1
  grep -q 'status code: 404' <<< "$OUT"
}

# Assert ($3) that within $1 seconds the visa service has no actor at ZPR
# address $2.
function assert_actor_gone() {
  if wait_for "$1" actor_gone "$2"; then
    echo "assertion OK: $3"
  else
    echo "ASSERTION FAILED: $3 (the visa service still has an actor at $2)"
    return 1
  fi
}

# Print the visa service's descriptor of zb's own actor (JSON with an
# `attrs` list of {key, value}).
function zb_actor() {
  vs_admin actors --addr "$ZB_ZPR_ADDR"
}

# Run the jq condition $1 (with the --arg/--argjson options after it) on
# the visa service's descriptor of zb's actor. Returns 0 when it is true,
# 1 when it is false, and 2 for anything else: no descriptor (vs-admin
# failed, or its answer has no `attrs` list) or a jq error. So a failed
# lookup never reads as a missing attribute.
function zb_actor_query() {
  local DESC RESULT
  DESC=$(zb_actor) || return 2
  RESULT=$(jq "${@:2}" "if (.attrs | type) == \"array\" then ($1) else null end" <<< "$DESC" 2> /dev/null) || return 2
  case "$RESULT" in
    true) return 0 ;;
    false) return 1 ;;
    *) return 2 ;;
  esac
}

# Succeed when the visa service's actor of zb has attribute $1, with value
# list $2 (JSON, e.g. '["user-a"]') if given; [zb_actor_query]'s statuses.
function zb_actor_has() {
  zb_actor_query 'any(.attrs[]; .key == $key and ($value == null or .value == $value))' \
    --arg key "$1" --argjson value "${2:-null}"
}

# Assert that the visa service's actor of zb has attribute $2, with value
# list $3 if given ([zb_actor_has]); $1 is the assertion message.
function assert_zb_actor() {
  if zb_actor_has "${@:2}"; then
    echo "assertion OK: $1"
  else
    echo "ASSERTION FAILED: $1 (no attribute $2 ${3:-})"
    zb_actor || true
    return 1
  fi
}

# Assert that the visa service's actor of zb has no attribute whose key
# starts with $2 (e.g. `user.`, the whole user namespace), and that the
# visa service answered for it; $1 is the assertion message.
function assert_zb_actor_lacks() {
  local RESULT=0
  zb_actor_query 'any(.attrs[]; .key | startswith($prefix))' --arg prefix "$2" || RESULT=$?
  case "$RESULT" in
    1) echo "assertion OK: $1" ;;
    0) echo "ASSERTION FAILED: $1 (the actor still has an attribute $2*)" ;;
    *) echo "ASSERTION FAILED: $1 (no actor descriptor from the visa service)" ;;
  esac
  (( RESULT == 1 )) || { zb_actor || true; return 1; }
}
