#!/usr/bin/env bash
#
# Two Zodes, each behind its own NAT, bring up their direct link with ZBOLT
# punching (zl-zipline#332), and a Zode behind a hard NAT gets its link by
# being the one that dials (zl-zipline#382): docs/ZODE_LINKS.md rules 2, 6,
# 13a and 13b, and docs/ZBOLT.md ("Punching", "Walkthrough", "When zc's NAT
# is hard").
#
#   zpr-relay ---- br0 ---- zpr-natb ---- zpr-zb
#   (relay Zode       \     (NAT)
#    + visa service)   \--- zpr-natc ---- zpr-zc
#                           (NAT)
#
# In leg 3 there is no natb: zb sits on br0 itself.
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
# lower ZPR address, dials first. The end that does not dial punches: it
# sends ZBOLT Punch datagrams to the other's observed address, which opens
# its own NAT for the dial. If zb's attempt fails, the visa service proposes
# the link once more with zc dialing and zb punching (rule 13a).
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
#         ZBOLT punches; zb, which dialed, sent none.
#      b. The link survives 60 s with no test traffic: the NATs forget an
#         idle mapping after NAT_UDP_STREAM_TIMEOUT (20 s), so only
#         keep-alives hold both open. Both still list it up, neither
#         reported it down or failed, and a second bulk transfer is still
#         direct.
#   2. symmetric, the negative control: natc maps every new destination to
#      a random port (`fully-random`, address-dependent mapping, a hard
#      NAT). zc punches, but from a port zb never learns, so zb's dial never
#      gets through, and zb reports the link failed. Then zc dials and zb
#      punches, but zc's dial comes from a port that natb, which filters by
#      address and port, was not opened for: zc reports it failed too. The
#      pair is left out of topology, its traffic crosses the relay, and both
#      ends' punching stops within LINK_UP_WINDOW. A fresh leg rather than switching natc in leg 1:
#      the live conntrack entries would keep leg 1's mappings, and
#      conntrack-tools, which could flush them, is not a prerequisite.
#      natc draws relay-bound ports and all other ports from two disjoint
#      ranges, so a random pick can never give zc's punch the port the
#      relay observed (which would let the link come up and fail the leg).
#   3. hardnat: natc as in leg 2, but zb is public.
#      a. zb's attempt fails as in leg 2. zc's dial gets through, and the
#         link comes up with zc as the end that dials. A ping and a bulk
#         transfer zb -> zc leave the relay's received bytes flat.
#      b. The visa service restarts. It has forgotten that zc dials, and
#         counts the link as down until both ends report it, but the link
#         stays up: both report it up again, neither reports it down or
#         failed, it is the same connection, and new traffic is direct.
# In every leg a Zode that punches sends no more punches than its punch runs
# allow, and it stops: once the link is up (legs 1 and 3), and once its last
# run's window has passed (leg 2).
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

# The ZBOLT counter of punches a Zode sent (counters.rs).
PUNCHES_SENT='ZBOLT Punches Sent'
# zode_link_record.rs: how long the end that dials tries to bring a link
# up, and with it how long the other's punch run lasts (docs/ZBOLT.md).
LINK_UP_WINDOW=10
# The most punches one run sends: one at once, then one every
# PUNCH_INTERVAL (1 s, zbolt/puncher.rs) until LINK_UP_WINDOW has passed.
PUNCHES_PER_RUN=10

# What the logs say (zode_links.rs, the visa service's topology_mgr.rs).
REPORT_ZC_UP=$(link_report zc Up)
REPORT_ZB_UP=$(link_report zb Up)
REPORT_ZC_DOWN=$(link_report zc Down)
REPORT_ZB_DOWN=$(link_report zb Down)
REPORT_ZC_FAILED=$(link_report zc Failed)
REPORT_ZB_FAILED=$(link_report zb Failed)
VS_LINK_UP='link zb-zc between .* is now up'
# The first failed attempt, zb's, gives the dial to zc; the second, zc's,
# leaves the pair out (rule 13a). Each is logged once per attempt.
VS_REVERSED="link $ZB_ZPR_ADDR <-> $ZC_ZPR_ADDR reported failed; proposing it once more with $ZC_ZPR_ADDR dialing"
VS_FAILED_PAIR="link $ZC_ZPR_ADDR <-> $ZB_ZPR_ADDR reported failed; left out of topology"
FORWARD_ONLY='Visa inserted into VisaTable ID: [0-9]+, Type: ForwardOnly'

# Build the network of legs 1 and 2 (the diagram above), natc in mode $1
# (see nat_up).
function create_nat_network() {
  # The NATs take the place of Zodes on br0. create_zode_network gives
  # them a TUN too, which they never use.
  create_zode_network "natb:$NATB_WAN_ADDR" "natc:$NATC_WAN_ADDR"
  put_behind_nat zb natb "$ZB_LAN"
  put_behind_nat zc natc "$ZC_LAN"
  nat_up natb
  nat_up natc "$1"
}

# Build the network of leg 3: zb on br0, and zc behind the hard NAT natc.
function create_hardnat_network() {
  create_zode_network "zb:$ZB_SUBSTRATE_ADDR" "natc:$NATC_WAN_ADDR"
  put_behind_nat zc natc "$ZC_LAN"
  nat_up natc symmetric
}

# Assert that Zode $1's punching has stopped: once LINK_UP_WINDOW (and one
# second's margin) has passed since it applied its last topology update
# naming its peer, it punches no more, and it never sent more than its runs
# allow. That update started its last punch run (P3); its time is read from
# its log line. A topology without the link may cancel the run sooner (P4).
# Fails if there is no such update.
function assert_punching_stopped() {
  local STAMP END NOW RESULT=0
  STAMP=$(grep -E "$TOPOLOGY_WITH_PEER" "$1.log" | tail -n 1 |
    grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z' | head -n 1)
  if [[ -z "$STAMP" ]]; then
    echo "ASSERTION FAILED: $1 logged no topology update naming its peer"
    return 1
  fi
  END=$(($(date -d "$STAMP" +%s) + LINK_UP_WINDOW + 1))
  NOW=$(date +%s)
  if ((END > NOW)); then
    sleep $((END - NOW))
  fi
  assert_counter_steady "$1" "$PUNCHES_SENT" 3 "$1 stopped punching within LINK_UP_WINDOW of its last run's start" || RESULT=1
  assert_counter_within_runs "$1" "$PUNCHES_SENT" "$PUNCHES_PER_RUN" "$1's punches stay within its runs (P2, P3)" || RESULT=1
  return "$RESULT"
}

# Run one leg in subdirectory $1, `direct`, `symmetric` or `hardnat` (see
# the header): start everything, join zb and zc, run the leg's checks, then
# stop everything. Returns non-zero if any assertion fails.
function run_leg() {
  local LEG=$1 RESULT=0 ZB_SUBSTRATE="$ZB_LAN.2"

  echo "== leg: $LEG"
  mkdir "$LEG"
  cp ca.key ca.crt "$LEG"/
  pushd "$LEG" > /dev/null

  case "$LEG" in
    direct) create_nat_network "" ;;
    symmetric) create_nat_network symmetric ;;
    hardnat)
      create_hardnat_network
      ZB_SUBSTRATE=$ZB_SUBSTRATE_ADDR
      ;;
  esac
  launch_relay || RESULT=1
  launch_zode_vs || RESULT=1

  if [[ "$RESULT" == 0 ]]; then
    launch_zode zb "$ZB_SUBSTRATE" "$ZB_ZPR_ADDR" "$PREGEN/zb-rsa-key.pem"
    launch_zode zc "$ZC_LAN.2" "$ZC_ZPR_ADDR" "$PREGEN/zc-rsa-key.pem"
    wait_log_after 45 zb.log "$TOPOLOGY" 0 "zb joins and receives its topology" || RESULT=1
    wait_log_after 45 zc.log "$TOPOLOGY" 0 "zc joins through natc and receives its topology" || RESULT=1
  fi

  if [[ "$RESULT" == 0 ]]; then
    "run_${LEG}_checks" || RESULT=1
  fi
  # Neither Zode probes, in any leg: zb and zc have different public
  # addresses, so the visa service's same-public-IP gate gives the pair
  # no LAN candidate (docs/ZBOLT.md), and with none there is no probe run.
  assert_counter_zero zb "$PROBES_SENT" || RESULT=1
  assert_counter_zero zc "$PROBES_SENT" || RESULT=1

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
  assert_counter_at_least zc "$PUNCHES_SENT" 1 "zc, the non-owner, punched" || RESULT=1
  # zb's attempt brings the link up, so zc is never asked to dial, and the
  # end that dials does not punch.
  assert_counter_zero zb "$PUNCHES_SENT" || RESULT=1
  # The link is up, so link_up cancelled zc's run (P4).
  assert_counter_steady zc "$PUNCHES_SENT" 3 "zc stopped punching once the link came up" || RESULT=1
  assert_counter_within_runs zc "$PUNCHES_SENT" "$PUNCHES_PER_RUN" "zc's punches stay within its runs (P2, P3)" || RESULT=1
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
# (relay_observed_port). zc's punches leave from the other range, so the
# address the visa service gives zb can never be the punch's.
function assert_relay_port_range() {
  local PORT
  PORT=$(relay_observed_port zc "$NATC_WAN_ADDR")
  if [[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= ${SYMMETRIC_RELAY_PORTS%-*} && PORT <= ${SYMMETRIC_RELAY_PORTS#*-})); then
    echo "assertion OK: the relay observed zc at natc's relay-bound port $PORT"
  else
    echo "ASSERTION FAILED: the relay observed zc at port '$PORT', not in $SYMMETRIC_RELAY_PORTS"
    return 1
  fi
}

# Leg 2's checks (see the header), from the leg's directory.
function run_symmetric_checks() {
  local RESULT=0 RX_BEFORE ZODE

  echo "== 2. the zb-zc link fails behind an address-dependent NAT"
  assert_first_attempt_fails || RESULT=1
  # zc's window opens once zb has acknowledged the new topology.
  wait_log_after 30 zc.log "$REPORT_ZB_FAILED" 0 "zc's attempt fails too and it reports the link failed" || RESULT=1
  wait_log_after 10 vs.log "$VS_FAILED_PAIR" 0 "the visa service leaves the zb-zc pair out of topology (rule 13a)" || RESULT=1
  for ZODE in zb zc
  do
    assert_counter_at_least "$ZODE" "$PUNCHES_SENT" 1 "$ZODE punched while the other end dialed" || RESULT=1
    assert_punching_stopped "$ZODE" || RESULT=1
  done
  # The pair's traffic takes the relay. The link never came up, so the
  # first visa is already routed through it.
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc through the relay" || RESULT=1
  wait_log_after 10 relay.log "$FORWARD_ONLY" 0 "the relay carries the flow on forward-only visas" || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes through the relay" || RESULT=1
  assert_relay_rx_rose "${RX_BEFORE:-0}" "the bulk transfer crosses the relay" || RESULT=1
  # One attempt with each end dialing, and no more since.
  assert_log_count vs.log "$VS_REVERSED" 1 "zb's failure gave the dial to zc once" || RESULT=1
  assert_log_count vs.log "$VS_FAILED_PAIR" 1 "zc's failure left the pair out once" || RESULT=1
  return "$RESULT"
}

# The first attempt of legs 2 and 3: zb gives up after its LINK_UP_WINDOW
# and reports the link failed, and the visa service proposes it once more
# with zc dialing (rule 13a).
function assert_first_attempt_fails() {
  local RESULT=0
  assert_relay_port_range || RESULT=1
  wait_log_after 45 zb.log "$REPORT_ZC_FAILED" 0 "zb's attempt fails and it reports the link failed" || RESULT=1
  wait_log_after 10 vs.log "$VS_REVERSED" 0 "the visa service proposes the link once more with zc dialing (rule 13a)" || RESULT=1
  return "$RESULT"
}

# Print the link ID of Zode $1's Active connection to substrate IP $2, from
# `ph-cli link show --connections`. ph reuses no link ID, so an unchanged
# one is the same connection. Prints nothing if there is none.
function active_link_id() {
  "$PH_DEBUG_BIN" -p "$1.sock" link show --connections 2> /dev/null |
    sed -nE "s/^ *([0-9]+): $(ere_escape "$2"):[0-9]+ \\(Active\\).*/\\1/p"
}

# Assert that Zode $1's Active connection to substrate IP $2 still has link
# ID $3 (from active_link_id before the step).
function assert_same_connection() {
  local ID
  ID=$(active_link_id "$1" "$2")
  if [[ "$3" =~ ^[0-9]+$ && "$ID" == "$3" ]]; then
    echo "assertion OK: $1's link to $2 is the same connection ($ID)"
  else
    echo "ASSERTION FAILED: $1's link to $2 was connection '$3' and is '$ID'"
    return 1
  fi
}

# Leg 3's checks (see the header), from the leg's directory.
function run_hardnat_checks() {
  local RESULT=0 RX_BEFORE

  echo "== 3a. the zb-zc link comes up once zc, behind the hard NAT, dials"
  assert_first_attempt_fails || RESULT=1
  assert_zode_link 30 zc zb "topology us up" "zc owns the zb-zc link and it is up" || RESULT=1
  assert_zode_link 10 zb zc "topology peer up" "zb lists the zb-zc link up, dialed by zc" || RESULT=1
  assert_link_address zc zb "$ZB_SUBSTRATE_ADDR:$ZODE_PORT" "zc reaches zb at its public address" || RESULT=1
  wait_log_after 10 zb.log "$REPORT_ZC_UP" 0 "zb reports the zb-zc link up" || RESULT=1
  wait_log_after 10 zc.log "$REPORT_ZB_UP" 0 "zc reports the zb-zc link up" || RESULT=1
  wait_log_after 10 vs.log "$VS_LINK_UP" 0 "the visa service routes over the zb-zc link (rule 14)" || RESULT=1
  assert_no_log zc.log "$REPORT_ZB_FAILED" "zc's attempt did not fail" || RESULT=1
  assert_no_log vs.log "$VS_FAILED_PAIR" "the pair was never left out of topology" || RESULT=1
  assert_counter_at_least zc "$PUNCHES_SENT" 1 "zc punched while zb dialed" || RESULT=1
  assert_counter_at_least zb "$PUNCHES_SENT" 1 "zb punched while zc dialed" || RESULT=1
  assert_punching_stopped zb || RESULT=1
  assert_punching_stopped zc || RESULT=1
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc" || RESULT=1
  assert_no_log relay.log "$FORWARD_ONLY" "the relay carries no zb-zc flow (no forward-only visa)" || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes" || RESULT=1
  assert_relay_rx_flat "${RX_BEFORE:-0}" "the bulk transfer does not cross the relay" || RESULT=1

  run_vs_restart_checks || RESULT=1
  return "$RESULT"
}

# Leg 3b's checks (see the header), with the link up and zc its owner.
function run_vs_restart_checks() {
  local RESULT=0 RX_BEFORE ZB_ID ZC_ID
  local ZB_TOPOLOGY ZC_TOPOLOGY ZB_UP ZC_UP VS_UP ZB_DOWN ZC_DOWN ZB_FAILED ZC_FAILED

  echo "== 3b. the link outlives a visa-service restart"
  # Counted before the restart, so only what it causes matches below.
  ZB_ID=$(active_link_id zb "$NATC_WAN_ADDR")
  ZC_ID=$(active_link_id zc "$ZB_SUBSTRATE_ADDR")
  ZB_TOPOLOGY=$(log_count zb.log "$TOPOLOGY_WITH_PEER")
  ZC_TOPOLOGY=$(log_count zc.log "$TOPOLOGY_WITH_PEER")
  ZB_UP=$(log_count zb.log "$REPORT_ZC_UP")
  ZC_UP=$(log_count zc.log "$REPORT_ZB_UP")
  VS_UP=$(log_count vs.log "$VS_LINK_UP")
  ZB_DOWN=$(log_count zb.log "$REPORT_ZC_DOWN")
  ZC_DOWN=$(log_count zc.log "$REPORT_ZB_DOWN")
  ZB_FAILED=$(log_count zb.log "$REPORT_ZC_FAILED")
  ZC_FAILED=$(log_count zc.log "$REPORT_ZB_FAILED")
  restart_zode_vs || RESULT=1
  wait_log_after 60 zb.log "$REPORT_ZC_UP" "$ZB_UP" "zb reports the zb-zc link up to the restarted visa service" || RESULT=1
  wait_log_after 60 zc.log "$REPORT_ZB_UP" "$ZC_UP" "zc reports the zb-zc link up to the restarted visa service" || RESULT=1
  # Only a topology could close the link, so each end must have had one.
  wait_log_after 60 zb.log "$TOPOLOGY_WITH_PEER" "$ZB_TOPOLOGY" "zb gets its topology again" || RESULT=1
  wait_log_after 60 zc.log "$TOPOLOGY_WITH_PEER" "$ZC_TOPOLOGY" "zc gets its topology again" || RESULT=1
  wait_log_after 10 vs.log "$VS_LINK_UP" "$VS_UP" "the restarted visa service routes over the zb-zc link" || RESULT=1
  zode_ping zb "$ZC_ZPR_ADDR" "zb reaches zc after the restart" 20 || RESULT=1
  RX_BEFORE=$(relay_rx_bytes) || RESULT=1
  bulk_ping zb "$ZC_ZPR_ADDR" "zb's bulk transfer to zc completes after the restart" || RESULT=1
  assert_relay_rx_flat "${RX_BEFORE:-0}" "the bulk transfer still does not cross the relay" || RESULT=1
  # Read last, so anything the topologies above set off shows here.
  assert_same_connection zb "$NATC_WAN_ADDR" "$ZB_ID" || RESULT=1
  assert_same_connection zc "$ZB_SUBSTRATE_ADDR" "$ZC_ID" || RESULT=1
  assert_zode_link 0 zc zb "topology us up" "zc still owns the zb-zc link and it is up" || RESULT=1
  assert_zode_link 0 zb zc "topology peer up" "zb still lists the zb-zc link up, dialed by zc" || RESULT=1
  assert_log_count zb.log "$REPORT_ZC_DOWN" "$ZB_DOWN" "zb did not report the link down" || RESULT=1
  assert_log_count zc.log "$REPORT_ZB_DOWN" "$ZC_DOWN" "zc did not report the link down" || RESULT=1
  assert_log_count zb.log "$REPORT_ZC_FAILED" "$ZB_FAILED" "zb did not report the link failed" || RESULT=1
  assert_log_count zc.log "$REPORT_ZB_FAILED" "$ZC_FAILED" "zc did not report the link failed" || RESULT=1
  return "$RESULT"
}

PASS=0
echo "TEST STARTING"
run_leg direct || PASS=1
run_leg symmetric || PASS=1
run_leg hardnat || PASS=1

zode_report "$PASS"
