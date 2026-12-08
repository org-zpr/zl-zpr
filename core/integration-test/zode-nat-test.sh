#!/usr/bin/env bash
#
# Two Zodes, each behind its own NAT, bring up their direct link with ZBOLT
# punching (zl-zipline#332): docs/ZBOLT.md, docs/ZODE_LINKS.md rules 2, 6,
# 13a and 13b, and docs/ZBOLT.md ("Punching", "Walkthrough").
#
#   zpr-relay ---- br0 ---- zpr-natb ---- zpr-zb
#   (relay Zode       \     (NAT)
#    + visa service)   \--- zpr-natc ---- zpr-zc
#                           (NAT)
#
# br0 is the public segment. natb and natc are routers: each masquerades
# its Zode's private network behind its own address on br0, and drops
# every packet that arrives unsolicited on its br0 side, as a home router
# does. That drop matters for the test (docs/ZBOLT.md, "The Linux-NAT
# pitfall" under "Design decisions"):
# without it the NAT would accept zb's early dial into its own input path,
# conntrack would remember it, and zc's later punch would be re-mapped to
# another port.
#
# pregen/zodes-nat.zplc gives zb and zc no substrate address, so the visa
# service proposes the zb-zc link with the addresses the relay observed on
# their initial links: the NATs' public addresses (J2, rule 13b). zb, the
# lower ZPR address, owns the link and dials. zc only punches: it sends
# ZBOLT Punch datagrams to zb's observed address, which opens natc for
# zb's dial.
#
# Whether traffic crosses the relay is read from the bytes the relay
# receives on br0 (relay_rx_bytes, as in zode-reroute-test.sh): frames
# bridged from natb to natc are not counted, frames to the relay are.
#
# Each leg runs from a clean start, in its own subdirectory:
#   1. direct: both NATs keep a Zode's source port for every destination
#      (endpoint-independent mapping, ZBOLT's v1 target).
#      a. zb and zc join through the relay, and each one's address for the
#         other is the other's NAT address: the relay observed the NATs.
#         The zb-zc link comes up and both report it up. A ping and a bulk
#         transfer zb -> zc leave the relay's received bytes flat. zc sent
#         ZBOLT punches; zb, the owner, sent none.
#      b. The link survives 60 s with no test traffic: the NATs forget an
#         idle mapping after NAT_UDP_STREAM_TIMEOUT (20 s), so only
#         keep-alives hold both open. Both still list it up, neither
#         reported it down or failed, and a second bulk transfer is still
#         direct.
#   2. symmetric, the negative control: natc maps every new destination to
#      a random port (`fully-random`, address-dependent mapping, out of
#      scope for v1). zc still punches, but from a port zb never learns,
#      so zb's dial never gets through. zb reports the link failed, the
#      pair's traffic crosses the relay, and zc's punching stops within
#      LINK_UP_WINDOW. A fresh leg rather than switching natc in leg 1:
#      the live conntrack entries would keep leg 1's mappings, and
#      conntrack-tools, which could flush them, is not a prerequisite.
#      natc draws relay-bound ports and all other ports from two disjoint
#      ranges, so a random pick can never give zc's punch the port the
#      relay observed (which would let the link come up and fail the leg).
# In both legs zc sends no more punches than its punch runs allow, and it
# stops: once the link is up (leg 1), and once its last run's window has
# passed (leg 2).
#
# Joins wait 20-30 s: see zode-link-test.sh.
#
set -euo pipefail

source "$(dirname "$0")/lib/common_funcs.sh"
source "$(dirname "$0")/lib/zode_funcs.sh"

enter_test_namespace "$@"

ZODE_POLICY_BIN=zodes-nat.bin2
zode_begin

# The NATs' addresses on br0, and each Zode's private network behind its
# NAT (the NAT is .1, the Zode .2).
NATB_WAN_ADDR=10.2.0.12
NATC_WAN_ADDR=10.2.0.13
ZB_LAN=192.168.2
ZC_LAN=192.168.3

# What zc logs, once at INFO, for each topology update it applies that
# names its link to zb: its links are relay-zc and zb-zc, so two
# (vss_worker.rs process_topology; under all=DEBUG a second, DEBUG line
# precedes it, which this does not match). Each such update starts or
# restarts zc's punch run toward zb (P2).
ZC_TOPOLOGY_WITH_ZB='INFO.*received topology update with 2 links'
# The ZBOLT counter of punches a Zode sent (counters.rs).
PUNCHES_SENT='ZBOLT Punches Sent'
# zode_link_record.rs: how long an owner tries to bring a link up, and
# with it how long a non-owner's punch run lasts (docs/ZBOLT.md).
LINK_UP_WINDOW=10
# The most punches one run sends: one at once, then one every
# PUNCH_INTERVAL (1 s, zbolt/puncher.rs) until LINK_UP_WINDOW has passed.
PUNCHES_PER_RUN=10
# natc's public port ranges in the symmetric leg: one for traffic to the
# relay, one for everything else (zc's punches toward zb), so a random
# pick can never give the punch the port the relay observed.
SYMMETRIC_RELAY_PORTS=10000-19999
SYMMETRIC_OTHER_PORTS=20000-29999
# How long the NATs keep an established UDP mapping that sees no traffic
# (conntrack's default is 120 s). Below the 60 s idle of step 1b, so the
# link survives it only if keep-alives (every 3 s, docs/ZDP.md) refresh
# both NATs' mappings.
NAT_UDP_STREAM_TIMEOUT=20

# What the logs say (zode_links.rs, the visa service's topology_mgr.rs).
REPORT_ZC_UP=$(link_report zc Up)
REPORT_ZB_UP=$(link_report zb Up)
REPORT_ZC_DOWN=$(link_report zc Down)
REPORT_ZB_DOWN=$(link_report zb Down)
REPORT_ZC_FAILED=$(link_report zc Failed)
REPORT_ZB_FAILED=$(link_report zb Failed)
VS_LINK_UP='link zb-zc between .* is now up'
VS_FAILED_PAIR='reported failed; left out of topology'
FORWARD_ONLY='Visa inserted into VisaTable ID: [0-9]+, Type: ForwardOnly'

# Put Zode NAME ($1) in a new namespace zpr-NAME behind the NAT namespace
# zpr-NAT ($2), on the private network $3.0/24: the NAT gets $3.1 on its
# lan0, the Zode $3.2 on its veth0 with a default route through the NAT.
function put_behind_nat() {
  local NAME=$1 NAT=$2 LAN=$3
  new_netns "zpr-$NAME"
  connect_ns "zpr-$NAME" veth0 "zpr-$NAT" lan0
  in_ns "zpr-$NAT" ip addr add "$LAN.1/24" dev lan0
  in_ns "zpr-$NAT" ip link set lan0 up
  in_ns "zpr-$NAME" ip addr add "$LAN.2/24" dev veth0
  in_ns "zpr-$NAME" ip link set veth0 up
  in_ns "zpr-$NAME" ip route add default via "$LAN.1"
  init_zode_ns "zpr-$NAME"
}

# Make namespace zpr-NAT ($1) a NAT router between its lan0 and its veth0
# on br0. $2 is empty for a NAT that keeps the source port for every
# destination when it can (masquerade's default), or `symmetric` for one
# that picks a random port for each new destination (`fully-random`):
# from SYMMETRIC_RELAY_PORTS for traffic to the relay, and from
# SYMMETRIC_OTHER_PORTS for the rest.
#
# Unsolicited packets on veth0 are dropped in the input hook, before
# conntrack confirms them; replies to masqueraded flows are forwarded, not
# input, so they pass. The NAT's own address on br0 answers nothing else
# in this test.
#
# It also shortens how long an idle established UDP mapping lives
# (NAT_UDP_STREAM_TIMEOUT).
#
# Exits the test at once if nft cannot load the rules, or the timeout
# cannot be set: without the rules the Zodes would not be behind NATs at
# all, and with conntrack's default timeout the idle check would pass
# without keep-alives; either way the checks after this would test
# something else. (run_leg runs on the left of `||`, so errexit is off in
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

# Build this test's network (the diagram above), natc in mode $1 (see
# nat_up).
function create_nat_network() {
  # The NATs take the place of Zodes on br0. create_zode_network gives
  # them a TUN too, which they never use.
  create_zode_network "natb:$NATB_WAN_ADDR" "natc:$NATC_WAN_ADDR"
  put_behind_nat zb natb "$ZB_LAN"
  put_behind_nat zc natc "$ZC_LAN"
  nat_up natb
  nat_up natc "$1"
}

# The ADDRESS column of Zode NAME's ($1) `ph-cli link show` row for peer
# CN $2: the address it dials or is linked to the peer at.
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

# Assert that Zode $1's ZBOLT Punches Sent counter is above zero ($2 is
# the message).
function assert_punched() {
  local SENT
  SENT=$(zode_counter "$1" "$PUNCHES_SENT")
  if [[ "$SENT" =~ ^[0-9]+$ ]] && ((SENT > 0)); then
    echo "assertion OK: $2 ($1 sent $SENT punches)"
  else
    echo "ASSERTION FAILED: $2 ($1's '$PUNCHES_SENT' counter is '$SENT')"
    return 1
  fi
}

# Assert that zc sent no more punches than its punch runs allow: each
# topology update naming zb starts or restarts one run (P2), and a run
# sends at most PUNCHES_PER_RUN (P3). A run that outlasts its window fails
# this even if it has stopped by the time the counter is read.
function assert_punch_bound() {
  local SENT UPDATES
  SENT=$(zode_counter zc "$PUNCHES_SENT")
  UPDATES=$(log_count zc.log "$ZC_TOPOLOGY_WITH_ZB")
  if [[ "$SENT" =~ ^[0-9]+$ ]] && ((SENT <= UPDATES * PUNCHES_PER_RUN)); then
    echo "assertion OK: zc's punches stay within its runs ($SENT for $UPDATES topology updates naming zb)"
  else
    echo "ASSERTION FAILED: zc sent '$SENT' punches, more than $PUNCHES_PER_RUN for each of $UPDATES topology updates naming zb"
    return 1
  fi
}

# Assert that zc is not punching: its punch counter does not move over
# three punch intervals ($1 is the assertion message).
function assert_punching_stopped() {
  local BEFORE AFTER
  BEFORE=$(zode_counter zc "$PUNCHES_SENT")
  sleep 3
  AFTER=$(zode_counter zc "$PUNCHES_SENT")
  if [[ -n "$AFTER" && "$AFTER" == "$BEFORE" ]]; then
    echo "assertion OK: $1 ($AFTER punches in all)"
  else
    echo "ASSERTION FAILED: $1 (zc's punches went from '$BEFORE' to '$AFTER' in 3 s)"
    return 1
  fi
}

# Wait until LINK_UP_WINDOW (and one second's margin) has passed since zc
# applied its last topology update naming zb, the start of its last punch
# run (P3), read from that log line's timestamp. Fails if there is none.
function wait_past_last_punch_window() {
  local STAMP END NOW
  STAMP=$(grep -E "$ZC_TOPOLOGY_WITH_ZB" zc.log | tail -n 1 |
    grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z' | head -n 1)
  if [[ -z "$STAMP" ]]; then
    echo "ASSERTION FAILED: zc logged no topology update naming zb"
    return 1
  fi
  END=$(($(date -d "$STAMP" +%s) + LINK_UP_WINDOW + 1))
  NOW=$(date +%s)
  if ((END > NOW)); then
    sleep $((END - NOW))
  fi
}

# Run one leg in subdirectory $1, `direct` or `symmetric` (see the header):
# start everything, join zb and zc, run the leg's checks, then stop
# everything. Returns non-zero if any assertion fails.
function run_leg() {
  local LEG=$1 RESULT=0 MODE=""
  [[ "$LEG" == symmetric ]] && MODE=symmetric

  echo "== leg: $LEG"
  mkdir "$LEG"
  cp ca.key ca.crt "$LEG"/
  pushd "$LEG" > /dev/null

  create_nat_network "$MODE"
  launch_relay || RESULT=1
  launch_zode_vs || RESULT=1

  if [[ "$RESULT" == 0 ]]; then
    launch_zode zb "$ZB_LAN.2" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
    launch_zode zc "$ZC_LAN.2" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
    wait_log_after 45 zb.log "$TOPOLOGY" 0 "zb joins through natb and receives its topology" || RESULT=1
    wait_log_after 45 zc.log "$TOPOLOGY" 0 "zc joins through natc and receives its topology" || RESULT=1
  fi

  if [[ "$RESULT" == 0 && "$LEG" == direct ]]; then
    run_direct_checks || RESULT=1
  elif [[ "$RESULT" == 0 ]]; then
    run_symmetric_checks || RESULT=1
  fi
  # The owner never punches, in either leg.
  assert_counter_zero zb "$PUNCHES_SENT" || RESULT=1

  zode_stop_all
  popd > /dev/null
  return "$RESULT"
}

# Leg 1's checks (see the header), from the leg's directory.
function run_direct_checks() {
  local RESULT=0 RX_BEFORE ZB_DOWN ZC_DOWN ZB_FAILED ZC_FAILED

  echo "== 1a. the zb-zc link comes up through both NATs"
  # Each end's topology entry for the other carries what the relay
  # observed: the other's NAT address, with the port kept.
  assert_zode_link 30 zb zc "topology us up" "zb owns the zb-zc link and it is up" || RESULT=1
  assert_zode_link 10 zc zb "topology peer up" "zc lists the zb-zc link up" || RESULT=1
  assert_link_address zb zc "$NATC_WAN_ADDR:$ZODE_PORT" "zb reaches zc at natc's address" || RESULT=1
  assert_link_address zc zb "$NATB_WAN_ADDR:$ZODE_PORT" "zc is linked to zb at natb's address" || RESULT=1
  wait_log_after 10 zb.log "$REPORT_ZC_UP" 0 "zb reports the zb-zc link up" || RESULT=1
  wait_log_after 10 zc.log "$REPORT_ZB_UP" 0 "zc reports the zb-zc link up" || RESULT=1
  wait_log_after 10 vs.log "$VS_LINK_UP" 0 "the visa service routes over the zb-zc link (rule 14)" || RESULT=1
  assert_punched zc "zc, the non-owner, punched" || RESULT=1
  # The link is up, so link_up cancelled zc's run (P4).
  assert_punching_stopped "zc stopped punching once the link came up" || RESULT=1
  assert_punch_bound || RESULT=1
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc" || RESULT=1
  assert_no_log relay.log "$FORWARD_ONLY" "the relay carries no zb-zc flow (no forward-only visa)" || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes" || RESULT=1
  assert_relay_rx_flat "${RX_BEFORE:-0}" "the bulk transfer does not cross the relay" || RESULT=1

  echo "== 1b. the link survives 60 s idle"
  ZB_DOWN=$(log_count zb.log "$REPORT_ZC_DOWN")
  ZC_DOWN=$(log_count zc.log "$REPORT_ZB_DOWN")
  ZB_FAILED=$(log_count zb.log "$REPORT_ZC_FAILED")
  ZC_FAILED=$(log_count zc.log "$REPORT_ZB_FAILED")
  sleep 60
  assert_zode_link 0 zb zc "topology us up" "zb still lists the zb-zc link up" || RESULT=1
  assert_zode_link 0 zc zb "topology peer up" "zc still lists the zb-zc link up" || RESULT=1
  assert_log_count zb.log "$REPORT_ZC_DOWN" "$ZB_DOWN" "zb reported the link down no more" || RESULT=1
  assert_log_count zc.log "$REPORT_ZB_DOWN" "$ZC_DOWN" "zc reported the link down no more" || RESULT=1
  assert_log_count zb.log "$REPORT_ZC_FAILED" "$ZB_FAILED" "zb reported the link failed no more" || RESULT=1
  assert_log_count zc.log "$REPORT_ZB_FAILED" "$ZC_FAILED" "zc reported the link failed no more" || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes after the idle minute" || RESULT=1
  assert_relay_rx_flat "${RX_BEFORE:-0}" "the bulk transfer still does not cross the relay" || RESULT=1
  return "$RESULT"
}

# Assert that the relay observed zc at a port in natc's relay-bound range
# (SYMMETRIC_RELAY_PORTS), from its log line for zc's join
# (bootstrap_handoff.rs). zc's punches leave from the other range, so the
# address the visa service gives zb can never be the punch's.
function assert_relay_port_range() {
  local PORT
  PORT=$(grep -oE "requesting bootstrap visas for \"zc\" observed at $(ere_escape "$NATC_WAN_ADDR"):[0-9]+" relay.log |
    tail -n 1 | sed -E 's/.*://')
  if [[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= ${SYMMETRIC_RELAY_PORTS%-*} && PORT <= ${SYMMETRIC_RELAY_PORTS#*-})); then
    echo "assertion OK: the relay observed zc at natc's relay-bound port $PORT"
  else
    echo "ASSERTION FAILED: the relay observed zc at port '$PORT', not in $SYMMETRIC_RELAY_PORTS"
    return 1
  fi
}

# Leg 2's checks (see the header), from the leg's directory.
function run_symmetric_checks() {
  local RESULT=0 RX_BEFORE

  echo "== 2. the zb-zc link fails behind an address-dependent NAT"
  assert_relay_port_range || RESULT=1
  # zb gives up after its LINK_UP_WINDOW and reports the link failed;
  # rule 13a then leaves the pair out of topology.
  wait_log_after 45 zb.log "$REPORT_ZC_FAILED" 0 "zb's attempt fails and it reports the link failed" || RESULT=1
  wait_log_after 10 vs.log "$VS_FAILED_PAIR" 0 "the visa service leaves the zb-zc pair out of topology (rule 13a)" || RESULT=1
  assert_punched zc "zc punched for the link" || RESULT=1
  # A punch run lasts LINK_UP_WINDOW from its start: the last topology
  # update naming zb. The topology without the link may cancel it sooner
  # (P4). Either way, once that window has passed zc no longer punches,
  # and it never sent more than its runs allow.
  wait_past_last_punch_window || RESULT=1
  assert_punching_stopped "zc stopped punching within LINK_UP_WINDOW of its last run's start" || RESULT=1
  assert_punch_bound || RESULT=1
  # The pair's traffic takes the relay. The link never came up, so the
  # first visa is already routed through it.
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc through the relay" || RESULT=1
  wait_log_after 10 relay.log "$FORWARD_ONLY" 0 "the relay carries the flow on forward-only visas" || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes through the relay" || RESULT=1
  assert_relay_rx_rose "${RX_BEFORE:-0}" "the bulk transfer crosses the relay" || RESULT=1
  return "$RESULT"
}

PASS=0
echo "TEST STARTING"
run_leg direct || PASS=1
run_leg symmetric || PASS=1

zode_report "$PASS"
