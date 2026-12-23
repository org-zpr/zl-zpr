#!/usr/bin/env bash
#
# Two Zodes behind the same NAT bring up their direct link over their LAN
# addresses (ZBOLT v1.1, zl-zipline#343): docs/ZBOLT.md, "LAN candidates"
# ("Who probes, when").
#
#   zpr-relay ---- br0 ---- zpr-site (router, veth0 = SITE_WAN_ADDR)
#   (relay Zode             |-- lan2 (192.168.2.1/24) ---- zpr-zb
#    + visa service)        '-- lan3 (192.168.3.1/24) ---- zpr-zc
#
# br0 is the public segment. site is one NAT router (nat_up, default
# mode): it masquerades whatever leaves by its veth0 behind SITE_WAN_ADDR,
# drops what arrives there unsolicited, and does not hairpin (no DNAT
# chain), so neither Zode can reach the other at the public address the
# relay observed. Traffic between its two LANs is routed without NAT.
#
# pregen/zodes-nat.zplc gives zb and zc no substrate address, so the visa
# service proposes the zb-zc link from the relay's observations. Both are
# observed at SITE_WAN_ADDR, so its same-public-IP gate gives each end
# the other's LAN candidate (the --self-addr it reported) and a pair key.
# Both probe the other's LAN candidate; zb, the lower ZPR address, dials
# first, to the LAN address it verified. If its attempt fails, the visa
# service has zc dial once (ZODE_LINKS.md rule 13a, zl-zipline#382).
#
# Whether traffic crosses the relay is read from the bytes the relay
# receives on br0 (relay_rx_bytes): LAN traffic behind site never reaches
# br0 at all.
#
# Each leg runs from a clean start, in its own subdirectory (two failed
# attempts leave the pair out of topology under rule 13a until an end
# reconnects, so the legs cannot share one run):
#   1. routed: zb on 192.168.2.0/24, zc on 192.168.3.0/24.
#      a. The zb-zc link comes up, and each end's address for the other is
#         the other's LAN address. Both probed, zc answered, zb verified a
#         LAN candidate. A ping and a bulk transfer zb -> zc leave the
#         relay's received bytes flat.
#      b. zc restarts with the same LAN address (an ordinary rejoin): the
#         link comes up over the LAN addresses again, and zb verifies again
#         under the new pair key, so neither end kept a stale key.
#   2. blocked, the negative control: as routed, but site drops all
#      forwarding between its LANs (block_lan_forwarding). No probe
#      crosses, and zb's dial fails (v1 behaviour: no hairpin either), then
#      zc's: each reports the link failed, and the pair's traffic takes the
#      relay.
#   3. flat: zb and zc on the same subnet, 192.168.2.0/24; their traffic is
#      bridged by lan2 and never forwarded. As 1a.
# In every leg: both Zodes were observed at SITE_WAN_ADDR (the gate's
# precondition), each Zode's probes stay within PROBES_PER_RUN per topology
# update naming its peer, and no probe was dropped by the budget.
#
# Joins wait 20-30 s: see zode-link-test.sh.
#
set -euo pipefail

source "$(dirname "$0")/lib/common_funcs.sh"
source "$(dirname "$0")/lib/zode_funcs.sh"

enter_test_namespace "$@"

# zb and zc have no substrate address in this policy (see the header).
ZODE_POLICY_BIN=zodes-nat.bin2
zode_begin

# site's address on br0: the public address both Zodes are observed at.
SITE_WAN_ADDR=10.2.0.12
# The Zodes' LAN addresses: zb on lan2, and zc on lan3 (routed, blocked)
# or on lan2 beside zb (flat). put_behind_nat gives the router .1.
ZB_LAN=192.168.2
ZB_LAN_ADDR=$ZB_LAN.2
ZC_ROUTED_LAN=192.168.3
ZC_FLAT_HOST=3

# zbolt/probe.rs: the most probes one probe run sends.
PROBES_PER_RUN=3
# The ZBOLT probe counters (counters.rs; docs/ZBOLT.md, "Counters").
# PROBES_SENT is in lib/zode_funcs.sh.
PROBES_RECEIVED='ZBOLT Probes Received'
PROBE_REPLIES_SENT='ZBOLT Probe Replies Sent'
PROBES_DROPPED_BUDGET='ZBOLT Probes Dropped (Budget)'
LAN_VERIFIED='ZBOLT LAN Candidates Verified'

# What the logs say (zode_links.rs, the visa service's topology_mgr.rs).
REPORT_ZC_UP=$(link_report zc Up)
REPORT_ZB_UP=$(link_report zb Up)
REPORT_ZC_FAILED=$(link_report zc Failed)
REPORT_ZB_FAILED=$(link_report zb Failed)
VS_LINK_UP='link zb-zc between .* is now up'
# The first failed attempt, zb's, gives the dial to zc; the second, zc's,
# leaves the pair out (rule 13a).
VS_REVERSED="link $ZB_ZPR_ADDR <-> $ZC_ZPR_ADDR reported failed; proposing it once more with $ZC_ZPR_ADDR dialing"
VS_FAILED_PAIR="link $ZC_ZPR_ADDR <-> $ZB_ZPR_ADDR reported failed; left out of topology"
FORWARD_ONLY='Visa inserted into VisaTable ID: [0-9]+, Type: ForwardOnly'

# Make site drop everything it would forward from one LAN bridge to
# another (the blocked leg). Its NAT rules stay as they are. Exits the
# test at once if nft refuses the rule, as nat_up does: the leg would then
# test the routed case under the wrong name.
function block_lan_forwarding() {
  if ! in_ns zpr-site nft -f - << EOF
table ip filter {
  chain forward {
    type filter hook forward priority filter;
    iifname "lan*" oifname "lan*" drop
  }
}
EOF
  then
    echo "ERROR: nft could not load the LAN forward drop in zpr-site." >&2
    exit 1
  fi
}

# Assert that the relay observed Zode CN $1 at SITE_WAN_ADDR when it
# joined: the visa service's same-public-IP gate needs both ends there.
function assert_observed_at_site() {
  local PORT
  PORT=$(relay_observed_port "$1" "$SITE_WAN_ADDR")
  if [[ "$PORT" =~ ^[0-9]+$ ]]; then
    echo "assertion OK: the relay observed $1 at $SITE_WAN_ADDR:$PORT"
  else
    echo "ASSERTION FAILED: the relay did not observe $1 at $SITE_WAN_ADDR"
    return 1
  fi
}

# Assert the probe bound on Zode $1 (see the header): its probes stay
# within PROBES_PER_RUN per topology update naming zb-zc, and the budget
# dropped none.
function assert_probe_bound() {
  assert_counter_within_runs "$1" "$PROBES_SENT" "$PROBES_PER_RUN" \
    "$1's probes stay within its runs" || return 1
  assert_counter_zero "$1" "$PROBES_DROPPED_BUDGET"
}

# Check that the zb-zc link is up over the LAN addresses, with zc at
# $1:ZODE_PORT, from the up-report and visa-service counts $2 (zb), $3
# (zc) and $4 (vs) before the step: both report it up, both list it up,
# and each end's address for the other is the other's LAN address.
function assert_up_over_lan() {
  local ZC_LAN_ADDR=$1 RESULT=0
  wait_log_after 45 zb.log "$REPORT_ZC_UP" "$2" "zb reports the zb-zc link up" || RESULT=1
  wait_log_after 10 zc.log "$REPORT_ZB_UP" "$3" "zc reports the zb-zc link up" || RESULT=1
  wait_log_after 10 vs.log "$VS_LINK_UP" "$4" "the visa service routes over the zb-zc link (rule 14)" || RESULT=1
  assert_zode_link 10 zb zc "topology us up" "zb owns the zb-zc link and it is up" || RESULT=1
  assert_zode_link 10 zc zb "topology peer up" "zc lists the zb-zc link up" || RESULT=1
  # The live connection's peer address (link_show.rs): zb keyed to zc's
  # LAN address, and zb's packets reached zc un-NATed.
  assert_link_address zb zc "$ZC_LAN_ADDR:$ZODE_PORT" "zb is linked to zc at zc's LAN address" || RESULT=1
  assert_link_address zc zb "$ZB_LAN_ADDR:$ZODE_PORT" "zc is linked to zb at zb's LAN address" || RESULT=1
  return "$RESULT"
}

# Ping and bulk-transfer zb -> zc, and assert that neither crosses the
# relay ($1 names the moment in the messages).
function assert_direct_traffic() {
  local RESULT=0 RX_BEFORE FORWARD_VISAS
  # Counted before the step: relay.log spans the whole leg.
  FORWARD_VISAS=$(log_count relay.log "$FORWARD_ONLY")
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc $1" || RESULT=1
  assert_log_count relay.log "$FORWARD_ONLY" "$FORWARD_VISAS" \
    "the relay carries no new zb-zc flow (no forward-only visa)" || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes $1" || RESULT=1
  assert_relay_rx_flat "${RX_BEFORE:-0}" "the ping and the bulk transfer do not cross the relay" || RESULT=1
  return "$RESULT"
}

# Run one leg in subdirectory $1, `routed`, `blocked` or `flat` (see the
# header): start everything, join zb and zc, run the leg's checks, then
# stop everything. Returns non-zero if any assertion fails.
function run_leg() {
  local LEG=$1 RESULT=0 ZC_LAN_ADDR

  echo "== leg: $LEG"
  mkdir "$LEG"
  cp ca.key ca.crt "$LEG"/
  pushd "$LEG" > /dev/null

  # site takes the place of a Zode on br0; create_zode_network gives it a
  # TUN too, which it never uses.
  create_zode_network "site:$SITE_WAN_ADDR"
  put_behind_nat zb site "$ZB_LAN"
  if [[ "$LEG" == flat ]]; then
    put_behind_nat zc site "$ZB_LAN" "$ZC_FLAT_HOST"
    ZC_LAN_ADDR=$ZB_LAN.$ZC_FLAT_HOST
  else
    put_behind_nat zc site "$ZC_ROUTED_LAN"
    ZC_LAN_ADDR=$ZC_ROUTED_LAN.2
  fi
  nat_up site
  if [[ "$LEG" == blocked ]]; then
    block_lan_forwarding
  fi

  launch_relay || RESULT=1
  launch_zode_vs || RESULT=1

  if [[ "$RESULT" == 0 ]]; then
    launch_zode zb "$ZB_LAN_ADDR" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
    launch_zode zc "$ZC_LAN_ADDR" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
    wait_log_after 45 zb.log "$TOPOLOGY" 0 "zb joins through site and receives its topology" || RESULT=1
    wait_log_after 45 zc.log "$TOPOLOGY" 0 "zc joins through site and receives its topology" || RESULT=1
    assert_observed_at_site zb || RESULT=1
    assert_observed_at_site zc || RESULT=1
  fi

  if [[ "$RESULT" == 0 && "$LEG" == blocked ]]; then
    run_blocked_checks || RESULT=1
  elif [[ "$RESULT" == 0 ]]; then
    run_direct_checks "$ZC_LAN_ADDR" || RESULT=1
    if [[ "$LEG" == routed ]]; then
      run_rejoin_checks "$ZC_LAN_ADDR" || RESULT=1
    fi
  fi
  assert_probe_bound zb || RESULT=1
  assert_probe_bound zc || RESULT=1

  zode_stop_all
  popd > /dev/null
  return "$RESULT"
}

# Leg 1a's and leg 3's checks (see the header), with zc at $1.
function run_direct_checks() {
  local RESULT=0

  echo "== the zb-zc link comes up over the LAN addresses"
  assert_up_over_lan "$1" 0 0 0 || RESULT=1
  assert_counter_at_least zb "$PROBES_SENT" 1 "zb probed zc's LAN candidate" || RESULT=1
  assert_counter_at_least zc "$PROBES_SENT" 1 "zc probed zb's LAN candidate" || RESULT=1
  assert_counter_at_least zc "$PROBE_REPLIES_SENT" 1 "zc answered zb's probe" || RESULT=1
  assert_counter_at_least zb "$LAN_VERIFIED" 1 "zb, the owner, verified zc's LAN candidate" || RESULT=1
  assert_direct_traffic directly || RESULT=1
  return "$RESULT"
}

# Leg 1b's checks (see the header), with zc at $1: zc rejoins with the
# same LAN address and a new session, so a new pair key.
function run_rejoin_checks() {
  local RESULT=0 ZB_VERIFIED ZC_TOPOLOGY ZB_UP ZC_UP VS_UP

  echo "== zc rejoins and the link comes up again under the new pair key"
  # Counted before the restart, so only the link's return matches below.
  ZB_VERIFIED=$(zode_counter zb "$LAN_VERIFIED")
  ZC_TOPOLOGY=$(log_count zc.log "$TOPOLOGY")
  ZB_UP=$(log_count zb.log "$REPORT_ZC_UP")
  ZC_UP=$(log_count zc.log "$REPORT_ZB_UP")
  VS_UP=$(log_count vs.log "$VS_LINK_UP")
  kill_zode zc || RESULT=1
  launch_zode zc "$1" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
  wait_log_after 45 zc.log "$TOPOLOGY" "$ZC_TOPOLOGY" "the restarted zc joins and receives its topology" || RESULT=1
  assert_up_over_lan "$1" "$ZB_UP" "$ZC_UP" "$VS_UP" || RESULT=1
  # A verification under the new key: had either end kept the old key,
  # zb could not verify zc's reply.
  assert_counter_at_least zb "$LAN_VERIFIED" $((${ZB_VERIFIED:-0} + 1)) \
    "zb verified zc's LAN candidate again" || RESULT=1
  assert_counter_at_least zc "$PROBE_REPLIES_SENT" 1 "the restarted zc answered zb's probe" || RESULT=1
  assert_direct_traffic "after the rejoin" || RESULT=1
  return "$RESULT"
}

# Leg 2's checks (see the header), from the leg's directory.
function run_blocked_checks() {
  local RESULT=0 RX_BEFORE ZODE

  echo "== the zb-zc link fails when site drops LAN-to-LAN forwarding"
  # zb dials the public address after LAN_PROBE_GRACE with nothing
  # verified; site does not hairpin, so that fails too, and after its
  # LINK_UP_WINDOW zb reports the link failed. Then zc dials, probes as zb
  # did, and fails the same way (rule 13a).
  wait_log_after 45 zb.log "$REPORT_ZC_FAILED" 0 "zb's attempt fails and it reports the link failed" || RESULT=1
  wait_log_after 10 vs.log "$VS_REVERSED" 0 "the visa service proposes the link once more with zc dialing (rule 13a)" || RESULT=1
  wait_log_after 30 zc.log "$REPORT_ZB_FAILED" 0 "zc's attempt fails too and it reports the link failed" || RESULT=1
  wait_log_after 10 vs.log "$VS_FAILED_PAIR" 0 "the visa service leaves the zb-zc pair out of topology (rule 13a)" || RESULT=1
  for ZODE in zb zc
  do
    # No probe crossed site.
    assert_counter_zero "$ZODE" "$PROBES_RECEIVED" || RESULT=1
    assert_counter_zero "$ZODE" "$PROBE_REPLIES_SENT" || RESULT=1
    # No run was cut short (nothing verified), so each Zode sent at least
    # one full run.
    assert_counter_at_least "$ZODE" "$PROBES_SENT" "$PROBES_PER_RUN" "$ZODE sent a full probe run" || RESULT=1
    # Four PROBE_INTERVALs (500 ms, zode_links.rs) with no probe: the pair
    # has left the topology and nothing starts a new run.
    assert_counter_steady "$ZODE" "$PROBES_SENT" 2 "$ZODE stopped probing" || RESULT=1
  done
  assert_counter_zero zb "$LAN_VERIFIED" || RESULT=1
  assert_counter_zero zc "$LAN_VERIFIED" || RESULT=1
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
run_leg routed || PASS=1
run_leg blocked || PASS=1
run_leg flat || PASS=1

zode_report "$PASS"
