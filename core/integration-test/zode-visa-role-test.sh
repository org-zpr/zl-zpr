#!/usr/bin/env bash
#
# A visa names a client and a server, and only the client's end may open a
# flow (zl-zipline#384).
#
# zb - relay - zc (pregen/zodes-visa-role.zplc). zb may use a TCP and a UDP
# service on zc. zc may use only the services of zb listed under "Ports"
# below. Everything runs with real packets, sent from chosen source ports
# (lib/flow_probe.py):
#
# Not delivered, because no rule allows it:
#   1. a TCP connection that zc opens from its TCP service's port to a
#      listening port on zb that no rule names;
#   2. UDP from zc's UDP service's port to a port on zb that sent nothing;
#      1 and 2 run once before zb has used those services, so there is no
#      visa for them, and once while zb's visas for them are live;
#   3. a TCP connection that zc opens from its VSS port to the visa
#      service's admin port.
# Delivered:
#   4. zb uses both services, and each reply reaches the port that asked;
#   5. a TCP connection of zb's that was idle for IDLE_SECONDS carries what
#      the server sends first;
#   6. zc uses a TCP service on zb from its own service's port, while it
#      holds a visa for its replies to zb from that port;
#   7. zb and zc both serve NTP: zb queries zc from a random port, then zc
#      queries zb from port 123;
#   8. a connection between a service port of zc's and one of zb's, first
#      opened by zb and then, with the same two ports, by zc.
#
# Delivery is judged where the packets should arrive: a watcher on each
# receiver's tun0 lists what the Zode passes up to its host. A "not
# delivered" check also needs the sender's watcher to have seen the packet
# leave, and has a control: the same probe to an allowed port arrives. Each
# case also checks that no rule allows its destination: it is out of reach
# from a source port of no service.
#
# Takes about two minutes, most of it waiting for packets that must not
# arrive.
#
set -euo pipefail

source "$(dirname "$0")/lib/common_funcs.sh"
source "$(dirname "$0")/lib/zode_funcs.sh"

enter_test_namespace "$@"

ZODE_POLICY_BIN=zodes-visa-role.bin2
zode_begin

FLOW_PROBE=$(realpath "$(dirname "$0")/lib/flow_probe.py")
RESULT=0

# Ports. The services are in pregen/zodes-visa-role.zplc.
ZC_TCP=7000          # zc's TCP service, for zb
ZC_UDP=7001          # zc's UDP service, for zb
ZB_TCP=7100          # zb's TCP service, for zc (case 6)
ZB_TCP_CONTROL=7101  # zb's services for zc that only the control probes use
ZB_UDP_CONTROL=7102
ZB_TCP_REUSED=7103   # zb's TCP service, for zc, that only case 8 uses
NTP=123              # on zb and zc, each for the other
# Served on zb, and named by no rule: one for each run of cases 1 and 2,
# since a flow that was tried before is not a new flow.
ZB_TCP_UNNAMED=(7200 7201)
ZB_UDP_UNNAMED=(7202 7203)
UNRELATED=40000      # a source port of no service
VSS_PORT=8183        # each Zode's visa support service (ph listens on it)
VS_API_PORT=5002     # the visa service's API, for every Zode
VS_ADMIN_PORT=8182   # its admin API, which no rule names

# How long case 5's connection carries nothing.
IDLE_SECONDS=45

# Run lib/flow_probe.py in Zode $1's namespace with the other arguments.
function probe() {
  in_ns "zpr-$1" python3 "$FLOW_PROBE" "${@:2}"
}

# The pattern for a packet in a watcher's log, in direction $1 (`in` or
# `out`), of protocol $2, from [$3]:$4 to [$5]:$6. For TCP it is one that
# opens a connection.
function packet() {
  local LAST=-
  [[ "$2" == tcp ]] && LAST=syn
  echo "^$1 $2 \\[$(ere_escape "$3")\\]:$4 > \\[$(ere_escape "$5")\\]:$6 $LAST\$"
}

# Send one flow from zc with probe $1 (`tcp`, `udp` or `syn`), from port $2
# to port $5 at ZPR address $4 of host $3 (`zb` or `relay`), and set LEFT
# and ARRIVED to the number of its packets that zc's host sent and that the
# receiver's host got. The probe's own result is only printed: `answered`
# means that the receiver's service replied.
function send_flow() {
  local PROBE=$1 SRC_PORT=$2 HOST=$3 DST=$4 DST_PORT=$5
  local PROTO=tcp OUT IN LEFT_BEFORE ARRIVED_BEFORE ANSWER="not answered"
  [[ "$PROBE" == udp ]] && PROTO=udp
  OUT=$(packet out "$PROTO" "$ZC_ZPR_ADDR" "$SRC_PORT" "$DST" "$DST_PORT")
  IN=$(packet in "$PROTO" "$ZC_ZPR_ADDR" "$SRC_PORT" "$DST" "$DST_PORT")
  LEFT_BEFORE=$(log_count zc-tun.log "$OUT")
  ARRIVED_BEFORE=$(log_count "$HOST-tun.log" "$IN")
  if probe zc "$PROBE" "$DST" "$DST_PORT" "$SRC_PORT"; then
    ANSWER=answered
  fi
  [[ "$PROBE" == syn ]] && ANSWER="raw SYNs"
  # Let the last packet cross the network and reach the watcher's log.
  sleep 1
  LEFT=$(($(log_count zc-tun.log "$OUT") - LEFT_BEFORE))
  ARRIVED=$(($(log_count "$HOST-tun.log" "$IN") - ARRIVED_BEFORE))
  echo "zc:$SRC_PORT -> $HOST:$DST_PORT ($PROBE): $LEFT sent, $ARRIVED arrived, $ANSWER"
}

# Assert ($1) that the flow of send_flow's arguments $2... reaches the
# receiver's host.
function assert_delivered() {
  send_flow "${@:2}"
  if ((ARRIVED > 0)); then
    echo "assertion OK: $1"
  else
    echo "ASSERTION FAILED: $1 ($LEFT sent, none arrived)"
    return 1
  fi
}

# Assert ($1) that the flow of send_flow's arguments $2... leaves zc's host
# and that none of it reaches the receiver's.
function assert_not_delivered() {
  send_flow "${@:2}"
  if ((LEFT > 0 && ARRIVED == 0)); then
    echo "assertion OK: $1"
  else
    echo "ASSERTION FAILED: $1 ($LEFT sent, $ARRIVED arrived)"
    return 1
  fi
}

# Assert ($1) that probe $3... succeeds from Zode $2: its server answers.
function assert_answered() {
  if probe "${@:2}"; then
    echo "assertion OK: $1"
  else
    echo "ASSERTION FAILED: $1 (no answer)"
    return 1
  fi
}

# Succeed when zc holds a visa for its replies to zb from its own $1 (`tcp`
# or `udp`) port $2, as `ph-cli visa show` prints it.
function zc_holds_reply_visa() {
  "$PH_DEBUG_BIN" -p zc.sock visa show |
    grep -qE " $1 \\[$(ere_escape "$ZC_ZPR_ADDR")\\]:$2 \\(server\\) -> \\[$(ere_escape "$ZB_ZPR_ADDR")\\]:"
}

# Assert that zc holds a visa for its replies to zb from its $1 port $2
# ($3 is what the next step needs it for).
function assert_reply_visa() {
  if zc_holds_reply_visa "$1" "$2"; then
    echo "assertion OK: $3: zc holds a visa for its replies from $1 port $2"
  else
    echo "ASSERTION FAILED: $3: zc holds no visa for its replies from $1 port $2"
    return 1
  fi
}

# Cases 1 and 2, with zb's unnamed ports number $1 ($2 names the run).
function check_unnamed_ports() {
  assert_delivered "1, $2, control: zc's TCP from its service's port arrives at a port a rule names" \
    tcp "$ZC_TCP" zb "$ZB_ZPR_ADDR" "$ZB_TCP_CONTROL" || RESULT=1
  assert_not_delivered "1, $2: zc's TCP from its service's port does not reach a port no rule names" \
    tcp "$ZC_TCP" zb "$ZB_ZPR_ADDR" "${ZB_TCP_UNNAMED[$1]}" || RESULT=1
  assert_delivered "2, $2, control: zc's UDP from its service's port arrives at a port a rule names" \
    udp "$ZC_UDP" zb "$ZB_ZPR_ADDR" "$ZB_UDP_CONTROL" || RESULT=1
  assert_not_delivered "2, $2: zc's UDP from its service's port does not reach a port that sent nothing" \
    udp "$ZC_UDP" zb "$ZB_ZPR_ADDR" "${ZB_UDP_UNNAMED[$1]}" || RESULT=1
}

create_zode_network "zb:$ZB_SUBSTRATE_ADDR" "zc:$ZC_SUBSTRATE_ADDR"
launch_relay true
launch_zode_vs
launch_zode zb "$ZB_SUBSTRATE_ADDR" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
launch_zode zc "$ZC_SUBSTRATE_ADDR" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
wait_log_after 45 zb.log "$TOPOLOGY" 0 "zb joins" || RESULT=1
wait_log_after 45 zc.log "$TOPOLOGY" 0 "zc joins" || RESULT=1

for HOST in relay zb zc; do
  probe "$HOST" watch > "$HOST-tun.log" &
done
probe zb serve "tcp:$ZB_TCP" "tcp:$ZB_TCP_REUSED" "tcp:$ZB_TCP_CONTROL" \
  "udp:$ZB_UDP_CONTROL" "udp:$NTP" \
  "${ZB_TCP_UNNAMED[@]/#/tcp:}" "${ZB_UDP_UNNAMED[@]/#/udp:}" > zb-serve.log &
probe zc serve "tcp:$ZC_TCP" "udp:$ZC_UDP" "udp:$NTP" > zc-serve.log &
for HOST in relay zb zc; do
  wait_log_after 15 "$HOST-tun.log" '^watching$' 0 "the watcher on $HOST runs" || RESULT=1
done
for HOST in zb zc; do
  wait_log_after 15 "$HOST-serve.log" '^serving$' 0 "the services on $HOST run" || RESULT=1
done

echo "== 1, 2. zc opens flows to zb before zb has used zc's services"
if zc_holds_reply_visa tcp "$ZC_TCP" || zc_holds_reply_visa udp "$ZC_UDP"; then
  echo "ASSERTION FAILED: 1, 2: zc already holds a visa for its replies to zb"
  RESULT=1
fi
check_unnamed_ports 0 "no visa"
assert_not_delivered "1: zc's TCP from an unrelated port does not reach a port no rule names" \
  tcp "$UNRELATED" zb "$ZB_ZPR_ADDR" "${ZB_TCP_UNNAMED[0]}" || RESULT=1
assert_not_delivered "2: zc's UDP from an unrelated port does not reach a port no rule names" \
  udp "$UNRELATED" zb "$ZB_ZPR_ADDR" "${ZB_UDP_UNNAMED[0]}" || RESULT=1

echo "== 4, 5. zb uses zc's services"
assert_answered "4: zb uses zc's TCP service" zb tcp "$ZC_ZPR_ADDR" "$ZC_TCP" || RESULT=1
for ROUND in 1 2 3; do
  assert_answered "4: zc's UDP service answers the port that asked, round $ROUND" \
    zb udp "$ZC_ZPR_ADDR" "$ZC_UDP" || RESULT=1
done
# Case 5's connection is idle while cases 1, 2, 3, 6, 7 and 8 run.
probe zb idle "$ZC_ZPR_ADDR" "$ZC_TCP" "$IDLE_SECONDS" &
IDLE_PID=$!

echo "== 1, 2. zc opens flows to zb while zb's visas for zc's services are live"
assert_reply_visa tcp "$ZC_TCP" "1" || RESULT=1
assert_reply_visa udp "$ZC_UDP" "2" || RESULT=1
check_unnamed_ports 1 "visa live"

echo "== 3. zc opens flows to the visa service from its VSS port"
assert_delivered "3, control: a SYN from zc's VSS port arrives at the visa service's API port" \
  syn "$VSS_PORT" relay "$VS_ZPR_ADDR" "$VS_API_PORT" || RESULT=1
assert_not_delivered "3: a SYN from zc's VSS port does not reach the visa service's admin port" \
  syn "$VSS_PORT" relay "$VS_ZPR_ADDR" "$VS_ADMIN_PORT" || RESULT=1
assert_not_delivered "3: a SYN from an unrelated port does not reach the visa service's admin port" \
  syn "$UNRELATED" relay "$VS_ZPR_ADDR" "$VS_ADMIN_PORT" || RESULT=1

echo "== 6. zc uses zb's TCP service from its own service's port"
assert_reply_visa tcp "$ZC_TCP" "6" || RESULT=1
assert_answered "6: zb's TCP service answers zc's service port" \
  zc tcp "$ZB_ZPR_ADDR" "$ZB_TCP" "$ZC_TCP" || RESULT=1

echo "== 7. zb and zc query each other's NTP service"
assert_answered "7: zc answers zb's query from a random port" \
  zb udp "$ZC_ZPR_ADDR" "$NTP" || RESULT=1
assert_reply_visa udp "$NTP" "7" || RESULT=1
assert_answered "7: zb answers zc's query from port $NTP" \
  zc udp "$ZB_ZPR_ADDR" "$NTP" "$NTP" || RESULT=1

# zc never asked for a visa for this port of zb's, so it answers zb under the
# visa for its replies, and that is the stream its own SYN then finds.
echo "== 8. zb and zc open connections to each other with the same two ports"
assert_reply_visa tcp "$ZC_TCP" "8" || RESULT=1
assert_answered "8: zc's TCP service answers zb's service port" \
  zb tcp "$ZC_ZPR_ADDR" "$ZC_TCP" "$ZB_TCP_REUSED" || RESULT=1
assert_answered "8: zb's TCP service answers zc's service port, on the ports of the last connection" \
  zc tcp "$ZB_ZPR_ADDR" "$ZB_TCP_REUSED" "$ZC_TCP" || RESULT=1

echo "== 5. The server sends first on the idle connection"
if wait "$IDLE_PID"; then
  echo "assertion OK: 5: data from zc arrives after $IDLE_SECONDS s idle"
else
  echo "ASSERTION FAILED: 5: no data from zc after $IDLE_SECONDS s idle"
  RESULT=1
fi

zode_stop_all
zode_report "$RESULT"
