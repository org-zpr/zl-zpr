# Windows Zode test

Hand-run, end-to-end verification that `ph zode` on Windows joins a ZPRnet
and carries real traffic. The **Windows VM is a Zode** (CN `zb`) that dials
a relay Zode on the Linux host; the relay hosts the visa service. There is
no automated Windows CI that carries real traffic, so run this whenever a
change touches the Windows datapath (Wintun, the named-pipe control channel,
the `windows_unbatched` engine, shutdown).

It exercises:

* Wintun interface creation and the Zode's self-addressing;
* a wildcard bind: the Zode reports no substrate address; the relay tells
  the visa service the address it sees the Zode's initial link come from
  (zl-zipline#230, #264);
* joining through the relay, and the visa service reaching the Zode's VSS
  over the Wintun interface;
* logging a person in on the Zode with `ph-cli` over the named pipe
  (section 3, zl-zipline#233);
* who may open the control pipe (section 4, zipline#154);
* graceful Ctrl-C shutdown that leaves no Wintun adapter behind;
* a direct Zode link to a Linux Zode, both behind NATs, opened by the
  Windows Zode's ZBOLT punches (section 6, zl-zipline#329);
* a direct Zode link to a Linux Zode on the same site network, behind one
  site firewall, over their LAN addresses (section 7, zl-zipline#338).

Two machines:

* **Linux host** — runs the relay Zode, valkey and the visa service, all in
  the host's network namespace, inside the integration-test Docker image
  with `--network host`. It uses `lib/zode_funcs.sh` and the Zode netns test
  fixtures.
* **Windows 11 VM** (or physical box) — runs `ph.exe zode` from an elevated
  PowerShell. It must reach the Linux host directly (bridged networking, or
  libvirt NAT, where the host is `192.168.122.1`).

The keys and certificates come from `integration-test/pregen` and are
**test-only fixtures** — do not reuse them outside a private test network.

```
   Linux host (docker, host network)            Windows VM
  ┌──────────────────────────────────┐        ┌────────────────────────┐
  │ ph zode (relay), TUN zrelay      │  UDP   │ ph.exe zode (zb)       │
  │   fd5a:5052::2, vs.zpr           │◀─:5000─┤  self_addr 0.0.0.0:5000│
  │   self_addr 0.0.0.0:5000         │        │  initial link: relay   │
  │ valkey, vs (bind vs.zpr)         │        │  zpr-addr fd5a:5052::3 │
  └──────────────────────────────────┘        │  VSS :8183             │
                                              └────────────────────────┘
```

## Prerequisites

Linux host:

* Binaries built on the host: `make build` at the repository root gives
  `ph`, `ph-cli`, `vs` and `zplc` in `target/debug/`, where the scripts'
  helpers look for them. The container below mounts the repository root at
  the same path.
* Docker running, caller in the `docker` group. Build the test image once:
  `make -C integration-test docker-image`.

Windows VM:

* `ph.exe` and `ph-cli.exe` built on the VM per the Windows build
  prerequisites in `docs/SETUP.md` ("Windows"):

  ```powershell
  cargo build -p ph
  cargo build -p ph-cli --no-default-features
  ```

* `wintun.dll` (x64) from <https://www.wintun.net> placed **in the same
  directory as `ph.exe`**. The DLL is loaded at runtime; without it `ph`
  exits at startup with a load error. `wintun.dll` is signed by WireGuard
  LLC; `ph.exe` itself is unsigned and runs fine from an elevated console.
* The VM must expose **more than one logical CPU** to Windows — check with
  `(Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors`.
  libvirt presents vCPUs as sockets by default and Windows 11 *Home* uses
  only one socket, leaving 1 usable CPU. `ph` refuses to start below
  2 CPUs on Windows, because it livelocks there: the management side goes
  silent for 13–25 s right after the VSAPI TLS handshake (the suspected
  cause, a tokio/mio re-register loop, is unverified). See
  `docs/SYSTEM_OVERVIEW.md`, "Fewer than two CPUs". libvirt fix:
  `<topology sockets='1' cores='4'/>` in the domain XML.

## 1. Linux side: the relay and the visa service

The relay runs in the host's network namespace, so the VM reaches it at the
host's address on the VM network (`192.168.122.1` for libvirt NAT). The
relay hosts the visa service (zl-zipline#229): the relay's TUN carries its
own address and `vs.zpr`, and valkey and `vs` run in the same namespace,
started after the relay.

The fixture policy `pregen/zodes-login.zplc` gives the relay the substrate
address `10.2.0.1:5000`, gives zb none, and names a fake identity provider
on `127.0.0.1:9000` for section 3. Copy `pregen` to a scratch directory,
point both at the host's address, and compile it. From the `core/`
directory:

```sh
export WORK=$(mktemp -d /tmp/zpr-zode.XXXX)
cp -r integration-test/pregen "$WORK/pregen" && cd "$WORK/pregen"
sed -i -e 's/i0 = "10.2.0.1:5000"/i0 = "192.168.122.1:5000"/' \
  -e 's|https://127.0.0.1:9000|https://192.168.122.1:9443|' zodes-login.zplc
zplc -c zodes-login.zplc -k zpr-rsa-key.pem -f v2 -o zodes-remote.bin2 zodes-login.zpl
cd -
```

Enter the integration-test container (host network; the capabilities and
the apparmor opt-out are what TUN creation needs):

```sh
docker run --rm -it --network host \
  --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
  --security-opt apparmor=unconfined --device /dev/net/tun \
  -v "$(realpath ..)":"$(realpath ..)" -v "$WORK":"$WORK" -e WORK \
  -w "$PWD/integration-test" zpr-integration-test bash
```

Inside the container, from `integration-test/`:

```sh
source lib/common_funcs.sh; source lib/zode_funcs.sh
PREGEN=$WORK/pregen ZODE_POLICY_BIN=zodes-remote.bin2
mkdir -p "$WORK/run" && cd "$WORK/run"
create_ca_key_and_cert ca
# A fresh, one-day CA for the fake IdP's certificate (section 3). The test
# CA's key is a checked-in fixture, so it is never put in a trust store.
openssl req -x509 -newkey rsa:2048 -nodes -keyout idp-ca.key -out idp-ca.crt \
  -subj /CN=zpr-test-idp-ca -days 1 2> /dev/null
ip tuntap add name zrelay mode tun multi_queue && ip link set zrelay up
create_actor_key_and_cert ca relay
# The relay lists vs.zpr after its own address and applies both to zrelay.
"$PH_BIN" zode -l all=INFO --control-path relay.sock \
  --ca-file ca.crt --certificate-file relay.crt --private-key-file relay.key \
  --auth-private-key "$PREGEN/node-rsa-key.pem" --km-impl noise \
  --relay true --forwarding true --tun-if zrelay \
  --zpr-addr "$RELAY_ZPR_ADDR" --zpr-addr "$VS_ZPR_ADDR" > relay.log 2>&1 &
# The visa service binds vs.zpr, so it starts only now, in the same namespace.
# The test Valkey gets a port of its own and keeps no state (`--save ""`,
# no AOF), so it starts empty and the visa service needs no `--clear-state`,
# which would flush whatever else answered on that port.
create_actor_key_and_cert ca vs.zpr
VK_PORT=6390
emit_vs_config ca vs.zpr | sed "s|127.0.0.1:6379|127.0.0.1:$VK_PORT|" > vs-config.toml
write_vs_admin_key
# Bounded: if ph exits early (say, UDP 5000 is taken), nothing more starts.
if ! wait_for 30 bash -c "ip -6 addr show dev zrelay | grep -q 'inet6 $VS_ZPR_ADDR/'"; then
  echo "relay did not apply $VS_ZPR_ADDR: see relay.log"; tail -n 20 relay.log
elif (exec 3<>/dev/tcp/127.0.0.1/$VK_PORT) 2> /dev/null; then
  echo "127.0.0.1:$VK_PORT is in use: set another VK_PORT and run these lines again"
else
  "$VALKEY_SERVER_BIN" --port "$VK_PORT" --save "" --appendonly no > valkey.log 2>&1 &
  VK_PID=$!
  wait_for 15 bash -c "exec 3<>/dev/tcp/127.0.0.1/$VK_PORT" && kill -0 "$VK_PID" &&
    env XDG_DATA_HOME=/tmp SSL_CERT_FILE="$PWD/idp-ca.crt" "$VS_BIN" -c vs-config.toml \
      "$PREGEN/$ZODE_POLICY_BIN" > vs.log 2>&1 &
fi
wait_for 30 check_registered relay.log   # the relay registered with the VS
create_actor_key_and_cert ca zb      # the Windows Zode's identity
```

Leave this shell open: section 3 starts the fake identity provider in it,
and section 5 tears it down.

## 2. Windows side: a Zode with a wildcard address

Copy `ph.exe`, `ph-cli.exe` and `wintun.dll` to a directory such as
`C:\zpr-zode`, with `ca.crt`, `zb.crt` and `zb.key` from `$WORK/run` and
`pregen/zb-rsa-key.pem`.

zb runs on the default config: no `--self-addr`, so it binds the wildcard
`0.0.0.0:5000`. It never reports its own substrate address: the relay
passes the source address it sees zb's initial link come from to the visa
service on each join (zl-zipline#264). The address follows the network that
way, so a laptop Zode needs no address in its config. Network-change runs (switching
the VM's network) are tracked in
[zl-zipline#263](https://github.com/org-zpr/zl-zipline/issues/263).

From an **elevated** PowerShell (Wintun device creation requires it):

```powershell
cd C:\zpr-zode
.\ph.exe zode -l all=INFO --initial-link relay@192.168.122.1:5000 `
  --tun-if zpr-zode --zpr-addr fd5a:5052::3 `
  --ca-file ca.crt --certificate-file zb.crt -k zb.key `
  --auth-private-key zb-rsa-key.pem
```

No inbound rule is needed for the link: zb dials out, and the replies are
allowed. The visa service reaches zb's VSS (TCP 8183) over the Wintun
interface, which Windows places on the Public profile, where unsolicited
inbound is dropped. The rule **cannot be added up front**:
`-InterfaceAlias zpr-zode` fails with "The specified interface was not
found" until `ph.exe` has created the adapter. Add it from a **second
elevated PowerShell** once the Zode is up, and keep it until section 5:

```powershell
New-NetFirewallRule -DisplayName zpr-zode-vss -Direction Inbound `
  -Protocol TCP -LocalPort 8183 -InterfaceAlias zpr-zode -Action Allow
```

**Expected:**

* zb: `WinTun: Creating adapter` (plus `Removed orphaned adapter` after a
  previous hard kill); `Using packet I/O engine windows_unbatched`;
  `dock listening on 0.0.0.0:5000`; `reporting substrate address the
  initial link's local address at each connect/open, port 5000 (wildcard
  self_addr) to the visa service`; `Started Zode link with
  192.168.122.1:5000 as the dialer`; `installed bootstrap visas [...] bound
  to the link`; `node access granted to visa service`; `registered VSS`;
  `received topology update`. No startup error.
* `netstat -ano -p UDP` shows `0.0.0.0:5000`. `.\ph-cli.exe link show
  --connections` shows one link, `192.168.122.1:5000 (Active)`; `.\ph-cli.exe counters`
  answers over the named pipe.
* relay.log: `Started Zode link with <VM IP>:5000 as the answerer`, then
  `handed bootstrap visas [...] to "zb"`. The relay's topology goes from
  `peer unset, ... peer cn "zb"` to `peer <VM IP>:5000, ... peer cn "zb"`.
  That is the address the visa service holds for zb: zb's real address on
  the VM network.
* `ping -6 -n 5 fd5a:5052::1` (the visa service, through the relay): 5/5.
* The adapter routes the ZPR prefix and does no DAD or router discovery
  (zl-zipline#297). `Get-NetIPAddress -InterfaceAlias zpr-zode -AddressFamily
  IPv6` shows `fd5a:5052::3` with `PrefixLength 128`, `Preferred`.
  `Get-NetRoute -InterfaceAlias zpr-zode -AddressFamily IPv6` shows
  `fd5a:5052::/32` with `NextHop fe80::1`, and no on-link `fd5a:5052::/32`.
  `Get-NetIPInterface -InterfaceAlias zpr-zode -AddressFamily IPv6 | fl *`
  shows `RouterDiscovery Disabled`, `DadTransmits 0`, `ManagedAddressConfiguration
  Disabled`, `OtherStatefulConfiguration Disabled`.
* Started with `-l flow_mgmt=DEBUG`, zb logs no `issuing visa request` for
  ICMPv6 types 133-137 (`58, 133` to `58, 137`). The visa service records
  no new `NoMatch` deny from zb to `fd5a:5052::1` with protocol 58: in the
  container shell, in `$WORK/run`, `"$VS_ADMIN_BIN" -s "$ADMIN_URL" -c
  ca.crt --api-key-file vs-admin.key visas --denies --last 15m`. (vs.log
  logs a `NoMatch` deny without the ICMPv6 type, so search the deny list,
  not the log.) `netsh interface ipv6 show neighbors zpr-zode` lists
  `fe80::1` (Probe or Unreachable), not `fd5a:5052::1`: nothing answers the
  next hop, and `ph` drops link-local traffic before it asks for a visa.

## 3. Log in on the Zode (zl-zipline#233)

A person logs in on the Zode with `ph-cli`, and the Zode's own actor gains
the user's OIDC attributes until `ph-cli logout`. This section checks that
on Windows: the admin RPC `login` over the named pipe, the visa-service
nonce, and the agent callback to `ph-cli`. The policy from section 1 lets
zb reach the relay (`fd5a:5052::2`) only while the user `user-zb` is logged
in.

Setup, beyond sections 1 and 2:

* **The fake IdP on the Linux host's address**, with a server certificate
  for that IP signed by section 1's IdP CA. In the container shell, in
  `$WORK/run`:

  ```sh
  HOST_IP=192.168.122.1
  openssl req -new -newkey rsa:2048 -nodes -keyout idp.key -subj "/CN=$HOST_IP" -out idp.csr
  openssl x509 -req -in idp.csr -CA idp-ca.crt -CAkey idp-ca.key -CAcreateserial -days 1 \
    -out idp.crt -extfile <(printf "subjectAltName=IP:$HOST_IP")
  mkdir -p idp-state
  python3 "$FAKE_IDP" --host "$HOST_IP" --port 9443 \
    --state-dir idp-state --tls-cert idp.crt --tls-key idp.key \
    --signing-key "$PREGEN/fake-idp-rsa.key" \
    --client-id zpr-test-client --sub user-zb --email user-zb@example.com \
    --hd example.com > idp.log 2>&1 &
  ```

* **Windows must trust the IdP CA** for `ph-cli` to reach the IdP: `ph-cli`
  uses the system trust store. Copy `idp-ca.crt` from `$WORK/run` to
  `C:\zpr-zode` (never `idp-ca.key`). This is a change to the test host;
  section 5 undoes it. From the elevated PowerShell:

  ```powershell
  Import-Certificate -FilePath C:\zpr-zode\idp-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
  ```

  Without it, the login stops at the IdP with `IdpUnreachable` (exit 4),
  after the nonce and the agent callback have run.
* **The VSS firewall rule** (`zpr-zode-vss`, section 2) is needed: the
  identity-provider list reaches the Zode over its VSS connection. Without
  it, `connect` fails with `AuthUnavailable` (exit 1) before asking for a
  nonce.

On the Zode, **as yourself, not elevated** (so `ph-cli` can open the
browser), in `C:\zpr-zode`:

```powershell
.\ph-cli.exe login-status            # State: logged out
.\ph-cli.exe auth-agent --no-browser # prints a URL: open it in the VM's browser; stays resident
```

Then, from another PowerShell:

```powershell
.\ph-cli.exe login-status            # State: logged in, Issuer, Expires in, Auth agent: registered
ping -6 -n 5 fd5a:5052::2            # the relay, as the logged-in user: replies (the first may be lost)
.\ph-cli.exe logout                  # Logged out; the Zode stays connected
# Wait ~10 s: the visa service revokes the user flow's visa (vs.log, zb's log).
ping -6 -n 3 fd5a:5052::2            # no replies
ping -6 -n 3 fd5a:5052::1            # the visa service: still replies (the device flow)
.\ph-cli.exe logout                  # logout failed: not logged in (exit 1)
```

`ph-cli connect --no-browser` logs in the same way and exits once the
login completes, instead of staying resident as the agent.

Pass criteria: `auth-agent` prints `Logged in`; `login-status` shows the
issuer and the time left; the ping to the relay is answered while logged in
and not after `logout`, while the ping to the visa service is answered
throughout; zb's log shows `Zode login: logged in with
<issuer>` and `Zode login: logged out`, and never a token or a nonce.

When `ph` runs as a Windows service (LocalSystem), your account must be in
the configured `control_group` to reach the pipe (section 4).

## 4. Control pipe access for non-elevated `ph-cli` (zipline#154) — operator-run

**Operator-run.** This section needs a Windows VM; nothing on the Linux
build host runs it, and the unit gate only *compiles* the Windows-only
tests (`cargo xwin check --tests`). It checks the control pipe's DACL from
`docs/SETUP.md` ("Control pipe access and non-elevated `ph-cli`") in the
two launch modes that matter: `ph` under a service identity (SYSTEM, via
`psexec -s`), and `ph` from an elevated console. Run it before merging a
change to `sys/windows/control.rs`, `sys/control_access.rs`, or
`admin_api::local_group_sid`.

The checks use `ph-cli link show` as the round-trip. A denied open
surfaces as `ph-cli`'s "no live packet handler socket (tried … and …)"
error, because both candidate pipes refuse it; `-p \\.\pipe\zpr-control`
shows the raw `Access is denied` instead.

### 4a. One-time setup (elevated PowerShell)

Keep the Linux side from section 1 up, so `ph.exe` joins as in section 2.
Then create the group and two local test users (the passwords are
throwaway; this VM is a test box):

```powershell
net localgroup zipline /add
net user zpr-member  'Smoke-154-a!' /add
net user zpr-outside 'Smoke-154-b!' /add
net localgroup zipline zpr-member /add
# Windows unit tests that only compile on the build host — run them here:
cargo test -p admin-api local_group
```

Expected: the three `local_group` tests pass (`Users` resolves to
`S-1-5-32-545`, a random name is `None`, `SYSTEM` is `None`).

Membership is read at logon. `runas` starts a fresh logon, so it always
sees the current membership; an interactive session of a user added to the
group must log off and on first (the re-logon caveat in `docs/SETUP.md`).

### 4b. `ph` under a service identity (operator-run)

Stop the `ph.exe` from section 2 first (Ctrl-C). From an elevated
PowerShell, with [PsExec](https://learn.microsoft.com/sysinternals/downloads/psexec):

```powershell
cd C:\zpr-zode
psexec -s -w C:\zpr-zode C:\zpr-zode\ph.exe zode -l all=INFO `
  --initial-link relay@192.168.122.1:5000 --tun-if zpr-zode --zpr-addr fd5a:5052::3 `
  --ca-file ca.crt --certificate-file zb.crt -k zb.key `
  --auth-private-key zb-rsa-key.pem --control-group zipline
```

Expected startup line, in addition to section 2's:
`control pipe: granting local group 'zipline' (S-1-5-21-…) access`.

Then, from the **non-elevated** desktop session (or `runas`):

```powershell
# Member: succeeds.
runas /user:zpr-member  "cmd /k C:\zpr-zode\ph-cli.exe link show"
# Non-member: denied.
runas /user:zpr-outside "cmd /k C:\zpr-zode\ph-cli.exe link show"
# Your own admin account, NOT elevated, not in the group: denied
# (an unelevated admin token holds Administrators deny-only).
C:\zpr-zode\ph-cli.exe link show
```

Pass criteria (each one operator-run):

* [ ] **4b-1** `zpr-member`, not elevated: `link show` reports the link to
  the relay.
* [ ] **4b-2** `zpr-outside`: denied (the "no live packet handler socket"
  error, or `Access is denied` with `-p \\.\pipe\zpr-control`).
* [ ] **4b-3** Your admin account, not elevated, not a member: denied.
* [ ] **4b-4** `net localgroup zipline <your account> /add`, log off and on,
  repeat 4b-3: now succeeds.

Ctrl-C does not reach a `psexec -s` process; stop it with
`taskkill /im ph.exe /f` (the next start reaps the stale Wintun adapter,
see section 5).

### 4c. `ph` from an elevated console (operator-run)

Section 2's command line, plus `--control-group zipline`:

```powershell
cd C:\zpr-zode
.\ph.exe zode -l all=INFO --initial-link relay@192.168.122.1:5000 `
  --tun-if zpr-zode --zpr-addr fd5a:5052::3 `
  --ca-file ca.crt --certificate-file zb.crt -k zb.key `
  --auth-private-key zb-rsa-key.pem --control-group zipline
```

* [ ] **4c-1** Same user, **not elevated** (a normal PowerShell as the
  account that started `ph`): `.\ph-cli.exe link show` succeeds through the
  owner-SID ACE, without group membership. (Remove yourself from the group
  first if 4b-4 added you, and log off and on.)
* [ ] **4c-2** `runas /user:zpr-member "cmd /k C:\zpr-zode\ph-cli.exe link show"`:
  succeeds through the group ACE (the over-the-shoulder case).
* [ ] **4c-3** `runas /user:zpr-outside "cmd /k C:\zpr-zode\ph-cli.exe link show"`:
  denied.

### 4d. Group configured but missing (operator-run)

Section 2's command line, plus `--control-group zpr-no-such-group`.

* [ ] **4d-1** One warning at startup:
  `control group 'zpr-no-such-group' not found on this host; the control channel keeps its default access`.
  `ph` keeps running, and an elevated `ph-cli link show` still works.

### 4e. Cleanup

```powershell
net user zpr-member /delete
net user zpr-outside /delete
net localgroup zipline /delete
```

## 5. Shutdown and teardown

In the PowerShell running `ph.exe`, press **Ctrl-C** once. Expect
`attempting graceful shutdown` in the log and the process exiting on its
own. Then check that the Wintun adapter is gone:

```powershell
Get-NetAdapter -Name zpr-zode   # expect: no matching adapter / error
```

A leftover `zpr-zode` adapter is a failure (the delete-on-exit path in
`sys/windows/zprtun.rs` did not run). After a hard kill (not Ctrl-C) a stale
adapter is expected (Windows names it `zpr-zode 1`, so check `Get-NetAdapter`
without `-Name`); the next `ph.exe` startup reaps it (`Removed orphaned
adapter "zpr-zode 1"`).

Then undo the changes to the VM:

```powershell
Remove-NetFirewallRule -DisplayName zpr-zode-vss
# Only if section 3 imported the IdP CA: the thumbprint Import-Certificate printed.
Remove-Item Cert:\LocalMachine\Root\<thumbprint>
```

Linux: leave the container (`exit` stops the relay, valkey, the visa
service and the IdP with it). `zrelay` is in the host's namespace and
outlives the container, so delete it, and the scratch directory, on the
host:

```sh
sudo ip link del zrelay
sudo rm -rf "$WORK"
```

## 6. Direct link through two NATs (ZBOLT, zl-zipline#329)

The real-router check of ZBOLT (`docs/ZBOLT.md`): the Windows Zode and a
Linux Zode, each behind a NAT, join through a relay on the internet, and
the visa service proposes the link between them from the addresses the
relay observes. The Linux Zode `zb` (`fd5a:5052::3`, the lower ZPR address)
owns the link and dials first; the Windows Zode `zc` (`fd5a:5052::4`) is the
non-owner, so its punch egress is what this tests. If zb's attempt fails, the
visa service has zc dial once and zb punch (`docs/ZODE_LINKS.md` rule 13a); a
link that comes up that way does not pass this section. `zode-nat-test.sh` runs
the same topology with Linux NATs in network namespaces; this section is
its counterpart through NATs the test does not control.

Three machines, none on another's LAN:

* **The relay host**: a public IPv4 address with UDP 5000 open inbound,
  to the two NATs' public addresses only. It runs the relay Zode, valkey
  and the visa service as in section 1. It must not share a LAN with
  either Zode: a relay on a Zode's LAN observes that Zode's LAN address
  and hands its peer an address it cannot reach. The test CA and keys are
  checked-in fixtures, so anyone could join a relay that trusts them: use
  a relay host dedicated to the run, restrict its ingress as above, and
  tear it down afterwards.
* **The Linux Zode** (`zb`), behind NAT B: any Linux machine that can run
  `ph` with sudo, whose public address differs from NAT A's. Nothing may
  let unsolicited UDP 5000 in: no port forward, no DMZ, no open inbound
  rule.
* **The Windows VM** (`zc`), behind NAT A, with no port forward either.
  On libvirt NAT the VM sits behind two NATs, libvirt's and the home
  router's; the Findings record which.

**Both NATs must map endpoint-independently** (this section tests zb's dial
through NAT A): a datagram from one local port must leave with the
same external address and port whatever its destination, because the peer
is told the address and port the relay saw. Check each NAT before the
run, from the Zode's machine: send a STUN binding request from one local
port to two STUN servers at different IP addresses, over IPv4 from UDP
5000, the port the Zode will use, before `ph` starts (for example
`stunclient --localport 5000 <server>` once per server).
The mapped address and port must be the same in both answers; that is
evidence of endpoint-independent mapping, not proof. A NAT that maps a different port per
destination (address-dependent, "symmetric") is expected to fail this
check. If NAT A is one, zb's dial goes to a port that is not mapped for it.
The link can still come up with zc dialing, if NAT B maps
endpoint-independently and does not filter by port (`docs/ZBOLT.md`, "When
zc's NAT is hard"); record that as a finding, not as a pass. If NAT B is one
too, or filters by port, both attempts end `failed` and traffic stays on the
relay.

```
  Windows VM (zc, non-owner)                   Linux Zode (zb, owner)
  fd5a:5052::4, 0.0.0.0:5000                    fd5a:5052::3, 0.0.0.0:5000
         │                                              │
       NAT A ── punches ──▶ <natB-public>  <natA-public> ◀── dials ── NAT B
         │                                              │
         └──────────▶  relay host, <relay-ip>:5000  ◀────┘
                       relay Zode, valkey, vs
```

### 6a. Relay host

Binaries: one `zpr-dev build` set (`dist/`) at the commit under test, on
the relay host and the Linux Zode; `ph.exe` and `ph-cli.exe` built on the
VM at the same commit (Prerequisites). Point section 1's helpers at the
build set: `export PH_BIN=<dist>/ph PH_DEBUG_BIN=<dist>/ph-cli
VS_BIN=<dist>/vs VS_ADMIN_BIN=<dist>/vs-admin` in the container before
sourcing them, and add `-v <dist>:<dist>` to its `docker run`.

The policy is `pregen/zodes-nat.zplc`: neither Zode has a substrate
address, so the visa service proposes zb-zc with the addresses the relay
observes (the NATs' public addresses). Only the relay's address changes.
From the `core/` directory:

```sh
export WORK=$(mktemp -d /tmp/zpr-zode.XXXX)
cp -r integration-test/pregen "$WORK/pregen" && cd "$WORK/pregen"
sed -i 's/i0 = "10.2.0.1:5000"/i0 = "<relay-ip>:5000"/' zodes-nat.zplc
<dist>/zplc -c zodes-nat.zplc -k zpr-rsa-key.pem -f v2 -o zodes-nat-remote.bin2 zodes-pair.zpl
cd -
```

Then run section 1 from `docker run` on, with
`ZODE_POLICY_BIN=zodes-nat-remote.bin2` (the IdP CA lines may be skipped),
and in place of its last line create both Zodes' identities:

```sh
create_actor_key_and_cert ca zb; create_actor_key_and_cert ca zc
```

Copy `ca.crt`, `zb.crt`, `zb.key` and `pregen/zb-rsa-key.pem` to the Linux
Zode, and `ca.crt`, `zc.crt`, `zc.key` and `pregen/zc-rsa-key.pem` to the
VM. The relay's substrate counter, which counts every datagram the relay
receives, shows whether traffic crossed the relay:

```sh
# Prints the count, or fails when ph-cli or the counter is missing: a blank
# sample must never read as zero.
relay_in() { "$PH_DEBUG_BIN" -p relay.sock counters |
  awk -F': ' '$1 == "Inbound Packets Received" { s += $2; f = 1 }
    END { if (!f) exit 1; print s }'; }
```

Both samples around a transfer must be numbers, and the second no smaller
than the first (a smaller one means the relay restarted: redo the check).

### 6b. Linux Zode (zb, the owner)

Start zb only after zc is up with its firewall rules (6c): the link is
proposed as soon as both have joined, and zc must be able to take the
topology then. If zb's window runs out, the link is proposed once more with
zc dialing, and after a second failure not again until a Zode rejoins:
restart both and start over.

On the default wildcard bind, so it reports no substrate address:

```sh
sudo ip tuntap add name zpr-zb mode tun multi_queue && sudo ip link set zpr-zb up
sudo <dist>/ph zode -l all=INFO --control-path zb.sock \
  --initial-link relay@<relay-ip>:5000 --tun-if zpr-zb --zpr-addr fd5a:5052::3 \
  --ca-file ca.crt --certificate-file zb.crt --private-key-file zb.key \
  --auth-private-key zb-rsa-key.pem --km-impl noise > zb.log 2>&1 &
```

Expect `registered VSS` in `zb.log`, and in `relay.log` `Started Zode link
with <natB-public>:<port> as the answerer`. A host firewall that drops
inbound by default must allow TCP 8183 on `zpr-zb` (the visa service's
connection to zb's VSS, which carries the topology); leave substrate UDP
5000 closed.

### 6c. Windows VM (zc, the non-owner)

Start the capture first: the punches stop when the link comes up or the
window ends, so a capture started after zc joins can miss them all.
Capture where zc's packets are not yet translated: on the libvirt host's
bridge, `sudo tcpdump -ni <bridge> -w zc-punch.pcap udp src port 5000`
(a capture behind a NAT would see whatever port that NAT mapped to).

Then, as section 2, with zc's identity and address:

```powershell
.\ph.exe zode -l all=INFO --initial-link relay@<relay-ip>:5000 `
  --tun-if zpr-zode --zpr-addr fd5a:5052::4 `
  --ca-file ca.crt --certificate-file zc.crt -k zc.key `
  --auth-private-key zc-rsa-key.pem
```

Once the adapter exists, add section 2's VSS rule, and one for zb's echo
requests (the Public profile drops them otherwise):

```powershell
New-NetFirewallRule -DisplayName zpr-zode-ping -Direction Inbound `
  -Protocol ICMPv6 -IcmpType 128 -InterfaceAlias zpr-zode -Action Allow
```

No inbound rule for UDP 5000: zc's punches to zb's observed address make
zb's dial a reply, for NAT A and for Windows' stateful filter alike. If
zc sends punches and the handshake still never arrives, add the rule
below, restart zc (the visa service does not propose a failed pair again
until a Zode of it rejoins, `docs/ZODE_LINKS.md` rule 13a), check that both
Zodes' `ph-cli link show` list zb-zc again, and record both attempts:

```powershell
New-NetFirewallRule -DisplayName zpr-zode-udp -Direction Inbound `
  -Protocol UDP -LocalPort 5000 -Program "$PWD\ph.exe" -Action Allow
```

### 6d. Evidence

Within about 15 s of zc joining, `vs.log` shows `link zb-zc between ... is
now up`. On zb, run `ph-cli` as `sudo <dist>/ph-cli -p zb.sock` from the
directory zb was started in.

| Check | How | Pass |
|---|---|---|
| link up at both ends | `ph-cli link show` on zb and zc | zb's row for zc: `topology us up`, address `<natA-public>:<port>`; zc's row for zb: `topology peer up`, address `<natB-public>:<port>` |
| the non-owner punched | `ph-cli counters` on zc; the capture started in 6c | `ZBOLT Punches Sent` > 0, and unchanged when read again 30 s later. The counter counts punches queued, so the capture shows 2-byte datagrams from zc's port 5000 to `<natB-public>` leaving |
| the owner did not | `ph-cli counters` on zb | `ZBOLT Punches Sent` 0. Record `ZBOLT Punches Received`: > 0 if a punch got through NAT B, 0 if NAT B dropped them all; either passes |
| ping, direct | on zb: `ping -6 -c 3 fd5a:5052::4` first (it sets up the visas; replies not counted), then `ping -6 -c 5 fd5a:5052::4` | 5/5 |
| bulk transfer, direct | `relay_in` on the relay; on zb `sudo ping -6 -n -c 2000 -s 1000 -i 0.005 -w 60 fd5a:5052::4`; `relay_in` again | at least 1900 answered; the relay's count rose by less than 200 |
| idle | 60 s with no traffic, then the first row and the bulk transfer again | still up at both ends, same results, and no new `reported Zode link states` entry `zc=Down` or `zc=Failed` in zb's log, nor `zb=Down` or `zb=Failed` in zc's, during the minute |

A pass shows that zc sent punches and that the link came up; it does not
by itself show that the punches opened NAT A (a NAT that filters
endpoint-independently admits zb's dial anyway). A failure is recorded as
faithfully as a pass, with where it stopped: no
proposal (`vs.log`), no punch sent (zc's counters and log), punches sent
but no handshake (zb's attempt ends `failed` in `zb.log`, and then zc's in
`zc.log`, unless zc's brings the link up), or a failed handshake. Keep both Zodes' logs and `vs.log`.

### 6e. Teardown

Section 5 on the VM and the relay host, plus `Remove-NetFirewallRule
-DisplayName zpr-zode-ping` on the VM (and `zpr-zode-udp`, if it was
added). On the Linux Zode: stop `ph` with
SIGINT (`sudo kill -INT <pid>`), `sudo ip link del zpr-zb`, and delete the
copied keys.

## 7. Direct link between two Zodes behind one site firewall (ZBOLT v1.1, zl-zipline#338)

The real-firewall check of ZBOLT v1.1's LAN candidates (`docs/ZBOLT.md`,
"LAN candidates"): the Windows Zode and a Linux Zode on one site network,
behind a site firewall that does not hairpin, join a relay off site. The
relay observes both at the site's public address, so the visa service's
same-public-IP gate hands each the other's LAN candidate and a pair key;
both probe, both answer, and the owner dials the LAN address it verified.
`zode-samenat-test.sh` runs the same topology with a Linux NAT router in
network namespaces; this section is its counterpart through a firewall the
test does not control.

Roles as section 6: the Linux Zode `zb` (`fd5a:5052::3`) owns the link and
dials first; the Windows Zode `zc` (`fd5a:5052::4`) is the non-owner. Both report
a candidate, both probe and both answer, so the Windows side exercises
candidate discovery and the probe and reply egress.

Three machines:

* **The relay host**: as section 6, off site, with a public IPv4 address
  and UDP 5000 open inbound to the site's public address only. Dedicated
  to the run and torn down after it.
* **The Linux Zode** (`zb`), on the site network behind the site firewall.
* **The Windows VM** (`zc`), **bridged** onto the site network, not on
  libvirt NAT: behind libvirt's NAT, zc's candidate would be an address zb
  cannot reach, a different case.

Both Zodes leave the site through the same site firewall and the same
public address (a firewall that spreads outbound traffic over a pool of
public addresses does not meet the visa service's gate). Put them on two
routed subnets or VLANs of the site if it has them, else on one flat
subnet; the Findings say which. No port forward, DMZ or inbound rule on
the site firewall for either Zode. Each Zode's host firewall allows `ph`
on UDP 5000 from the site network: a probe from the other Zode arrives
unsolicited.

```
  Windows VM (zc, non-owner)                 Linux Zode (zb, owner)
  fd5a:5052::4, <zc-lan>:5000                 fd5a:5052::3, <zb-lan>:5000
         │      ◀── probes, replies, dial ──▶          │
         └────────────── site firewall ────────────────┘
                     <site-public> (no hairpin)
                              │
               relay host, <relay-ip>:5000
               relay Zode, valkey, vs
```

### 7a. Relay host

Binaries and relay as section 6a: one `zpr-dev build` set at the commit
under test on the relay host and the Linux Zode, `ph.exe` and `ph-cli.exe`
built on the VM at the same commit, the policy `zodes-nat.zplc` rewritten
for `<relay-ip>`, both Zodes' identities, and `relay_in`. The visa service
must be v1.1 from the same set: it goes first (`docs/ZBOLT.md`, "Design
decisions"), and a Zode keeps no fallback for one that refuses its
`lan_addr`. Restrict the relay's UDP 5000 to `<site-public>`.

### 7b. Hairpin check, before the run

Check that the site firewall does not hairpin before relying on it. If
zb's host firewall drops unsolicited input, add 7c's UDP rule for zb now and
keep it through the run. Start zb with section 6b's commands (6b's rule
that zc starts first does not apply to this check), and leave zc's `ph`
stopped. In `relay.log`, take zb's mapped port from the line `requesting
bootstrap visas for "zb" observed at <site-public>:<port>`. On zb's
machine, capture what arrives on its LAN interface for UDP 5000 from
anywhere but the relay (inbound only: zb's own datagrams to the relay
match the port too):

```sh
sudo tcpdump -Q in -ni <zb-lan-if> 'udp dst port 5000 and not src host <relay-ip>'
```

From zc's machine, send one datagram to that public address and port:

```powershell
$u = New-Object System.Net.Sockets.UdpClient
$u.Send([byte[]](0x5a, 0x50, 0x52), 3, "<site-public>", <port>); $u.Close()
```

Nothing arriving at zb is evidence that the firewall does not hairpin, not
proof: a firewall that hairpins but filters each mapping by the peer it was
opened for would drop this datagram too, since zb's mapping was opened
toward the relay. So record the firewall's NAT loopback (hairpin) setting as
well, and name the check that settled it. A hairpinning firewall does not void the run (the owner dials the verified
LAN candidate first), but the Findings must say so. Stop zb with SIGINT
before 7c (zc starts first there); keep `zpr-zb`, and skip 6b's `ip tuntap`
line when zb starts again.

### 7c. Zodes

Start zc first, as section 6c (zc's identity, its VSS and ping rules), and
add its UDP rule up front rather than as a fallback: zb's probes and dial
arrive at zc unsolicited.

```powershell
New-NetFirewallRule -DisplayName zpr-zode-udp -Direction Inbound `
  -Protocol UDP -LocalPort 5000 -Program "$PWD\ph.exe" `
  -RemoteAddress <zb-lan> -Action Allow
```

(`<zb-lan>` without the port; zb's subnet works too.) If zb's host firewall drops inbound by default, allow UDP 5000 from the
site network, for zc's probes, **before** zb starts (7b may already have):
`sudo nft insert rule inet filter input udp dport 5000 ip saddr
<zc-lan> accept` (zc's address without the port, or zc's subnet) (or the equivalent for the firewall in use; record
which). A rule added after zb joins can miss zc's whole probe run. Then
start zb as section 6b.

Expect in `vs.log`, for each Zode, `node fd5a:5052::3 LAN candidate
<zb-lan>:5000 accepted for this session` (and the same for zc at
`fd5a:5052::4`), and no `no LAN candidate` line. In zb's log, `LAN candidate <zc-lan>:5000 of Zode "zc" verified`.

### 7d. Evidence

On zb, run `ph-cli` as `sudo <dist>/ph-cli -p zb.sock` from the directory
zb was started in.

| Check | How | Pass |
|---|---|---|
| both observed at one public IP | `relay.log` `observed at` lines | the same `<site-public>` for zb and zc |
| candidates accepted | `vs.log` | each Zode's `lan_addr` accepted (`LAN candidate ... accepted for this session`), none refused |
| link up over the LAN | `ph-cli link show` on zb and zc | zb's row for zc: `topology us up`, address `<zc-lan>:5000`; zc's row for zb: `topology peer up`, address `<zb-lan>:5000` |
| probing | `ph-cli counters` on both | `ZBOLT Probes Sent` > 0 on both; `ZBOLT Probe Replies Sent` > 0 on zc; `ZBOLT LAN Candidates Verified` > 0 on zb; `ZBOLT Probes Dropped (Budget)` 0 on both; `ZBOLT Probes Sent` unchanged when read again 30 s later |
| ping, direct | section 6d's warm-up, then on zb `ping -6 -c 5 fd5a:5052::4` | 5/5 |
| bulk transfer, direct | `relay_in` around section 6d's 2000 x 1000 B ping | at least 1900 answered; the relay's count rose by less than 200 |

A failure is recorded as faithfully as a pass, with where it stopped: no
candidate (`vs.log`, the Zode's log), no `lanPeer` in the topology (the
gate was not met: check both Zodes' accepted candidates in `vs.log`, that
neither has a policy address, and the relay's `observed at` lines for
different public addresses),
probes sent but none received (the site firewall drops between the
subnets, or a host firewall drops them), replies received but not
verified, or the LAN dial failed. Keep both Zodes' logs and `vs.log`
private; publish only sanitized excerpts ("Recording the result").

### 7e. Teardown

Section 6e (which removes `zpr-zode-udp` on the VM), plus removing zb's
UDP 5000 host firewall rule, whether 7b or 7c added it. Tear down the relay
host.

## Recording the result

Paste the transcript (Zode startup lines, `ph-cli` output, ping output,
shutdown and the post-exit `Get-NetAdapter`) on the PR or issue the run
verifies, and fill in **Findings** below in the same PR. The output of
sections 6 and 7 carries the test sites' addresses, and a failed run's logs
may also carry host names and local paths: sanitize the whole excerpt
before publishing, with role placeholders (`<natA-public>`, `<relay-ip>`,
`<site-public>`, `<zb-lan>`, `<zc-lan>`, "the relay host", "the site
firewall"), and keep the raw logs private. For section 4,
paste the ticked checklist with each check's `ph-cli` output and the `ph`
startup line for the group.

Packet captures: `pktmon` on the VM does **not** capture Wintun traffic —
capture on the Linux side instead (`tcpdump -ni zrelay`, where the visa
service runs beside the relay).

## Findings

*(keep one dated subsection per run)*

### 2026-12-09 — Direct link between two Zodes behind one emulated site NAT (section 7, zl-zipline#344)

* Build: `78d6271a` (`feature/zbolt-v1.1` tip, the commit whose netns tier
  passed 17/17, `zode-samenat-test.sh` included). The relay VM and the
  Linux Zode ran task 1's `zpr-dev build` set (`ph 0.8.0
  (v0.3.0-10-g78d6271a)`); `ph.exe` and `ph-cli.exe` were built on the
  Windows VM from a source archive of the same commit, so they report
  `0.8.0 (unknown)`. The relay, valkey and the visa service ran as
  section 7a, natively on the relay VM rather than in the container.
* OS: the Linux Zode and the relay VM Ubuntu 26.04.1 LTS; the Windows VM
  Windows 11, build 10.0.26300.
* **Shape: an emulated site, not a real site firewall or Internet path.**
  All three were VMs on one libvirt host. The site was libvirt's NAT
  network: the Linux Zode (zb) and the Windows VM (zc) on **one flat
  subnet**, masqueraded by the host's Linux NAT (`MASQUERADE`) to the
  host's address on a second, routed libvirt network, where the relay VM
  sat (`<site-public>`, from the relay's side). No port forward or inbound
  rule. zb's host firewall was empty, so it needed no rule; zc got
  section 7c's three rules. The real site-firewall run over the Internet is
  the operator's, after `feature/zbolt-v1.1` merges to `main`.
* Hairpin check (7b): two datagrams from zc to zb's mapping at
  `<site-public>:5000`; the capture on zb's LAN interface saw nothing. The
  host's NAT has no DNAT for the mapping, so it does not hairpin.

| Check | Result | Evidence |
|---|---|---|
| both observed at one public IP | PASS | relay log: zb `observed at <site-public>:5000`, zc `observed at <site-public>:<port>` (the NAT kept zb's port 5000 and gave zc another) |
| candidates accepted | PASS | `vs.log`: `node fd5a:5052::3 LAN candidate <zb-lan>:5000 accepted for this session` and the same for `fd5a:5052::4` at `<zc-lan>:5000`; no refusal |
| link up over the LAN | PASS | zb: `zc topology us up`, address `<zc-lan>:5000`; zc: `zb topology peer up`, address `<zb-lan>:5000`; `vs.log` `link zb-zc ... is now up` 5 s after zb joined |
| probing | PASS | zb: `Probes Sent` 1, `Probe Replies Received` 1, `LAN Candidates Verified` 1, `Probes Received` 3, `Probes Dropped (Bad Tag)` 3. zc: `Probes Sent` 3, `Probes Received` 1, `Probe Replies Sent` 1. `Probes Dropped (Budget)` 0 on both; `Probes Sent` unchanged 30 s later on both |
| ping, direct | PASS | 5/5 after the warm-up |
| bulk transfer, direct | PASS | 2000/2000 answered; the relay's count rose by 25 |

zc took the topology about 4 s before zb did, so its three probes reached
zb before zb held the pair key and were dropped as `Bad Tag`; zb's own
first run, started when its topology arrived, verified zc's reply at once,
and zb dialed `<zc-lan>:5000`. That is the ordinary probe path with the
non-owner first, the opposite order to the one A2's triggered run covers;
A2 did not fire. The host's NAT carries no DNAT rule for the mapping, which
settles the hairpin check by configuration as well as by capture.
zc also sent 7 punches to zb's relay-observed address, as v1's non-owner
does; the NAT does not hairpin, so none arrived (`Punches Received` 0 on
zb). On shutdown, `ph.exe` started over SSH did not take a console Ctrl-C
or Ctrl-Break sent from another session, so it was stopped hard and its
Wintun adapter removed with `pnputil /remove-device`; section 5's Ctrl-C
from an interactive console is unaffected.

### 2026-12-08 — Direct link through two real NATs, both address-dependent (section 6, zl-zipline#333)

* Build: `0672e02b` (`feature/zbolt` tip, the commit whose netns tier
  passed 16/16, `zode-nat-test.sh` included), `ph 0.8.0 (0672e02)` on both
  Zodes. The relay, valkey and the visa service ran from a test deployment
  pinned to `0672e02b`, not the section 6a procedure, with a policy of the
  `zodes-nat.zplc` shape: neither Zode has a substrate address, pings are
  allowed both ways.
* Deviations from section 6: **no Windows Zode**. Both Zodes were Linux
  (Ubuntu) VMs. Zode A (the owner, the lower ZPR address, dials) sat
  behind libvirt NAT and a home router. Zode B (the non-owner, punches) sat
  in a private network behind a site NAT. The relay host had a public
  address on neither Zode's LAN.
* NATs: a STUN binding test from one local port to two STUN servers at
  different addresses gave **different mapped ports on both NATs**: both
  are address-dependent ("symmetric"), which ZBOLT v1 does not cover
  (`docs/ZBOLT.md`). Both NATs also rewrote the Zodes' port 5000 to other
  external ports. No endpoint-independent pair was available, so this run
  records ZBOLT's behaviour on a pair it is expected to fail on.

| Check | Result | Evidence |
|---|---|---|
| visa service proposes the direct link from the relay's observations | PASS | the link appeared in both Zodes' topology, at the addresses the relay observed |
| the non-owner punches | PASS | Zode B: `ZBOLT Punches Sent` 17 per link-up attempt (34 after two), `ZBOLT Punches Received` 0. A capture on Zode B: 17 two-byte datagrams from port 5000 to Zode A's relay-observed address, nothing received from that address |
| the owner dials, does not punch | PASS | Zode A: `ZBOLT Punches Sent` 0, `ZBOLT Punches Received` 0. A capture on Zode A: 9 datagrams (3 × 46 B, 6 × 15 B) from port 5000 to Zode B's relay-observed address, nothing received from it |
| direct link up | FAIL, expected for this NAT pair | Zode A: `topology us failed`, last failure `the link-up window ended`, last attempt `closed before keying finished`. Zode B: `topology peer waiting`. Restarting Zode A gave a second proposal and the same result about 20 s later |
| fallback over the relay | PASS | ping from Zode A to Zode B over ZPR: 5/5, through the relay |

Both sides did what ZBOLT v1 specifies: the non-owner punched and the
owner dialed the relay-observed addresses. Each NAT gives a new
destination a different external port from the one the relay saw, so
neither side's datagrams reached a mapping the other side had opened, and
both directions were dropped between the NATs. The direct-link pass rests
on `zode-nat-test.sh` (netns, endpoint-independent NATs). A pass through
real endpoint-independent NATs is
[zl-zipline#337](https://github.com/org-zpr/zl-zipline/issues/337).

### 2026-11-25 — Host ND no longer reaches the visa service (section 2, zl-zipline#297)

* Builds (`zl-zpr-core`), on the VM: before `c5ffb70` (`zipline`), after
  `mkolehmainen/297-win-nd` at `07ea51b`. The Linux relay ran the after
  build. vs, vs-admin and zplc from build set `2026-11-24`. Policy:
  `pregen/zodes-login.zplc`, relay `i0` rewritten. Windows 11, build 26200.
* Each run: `ph.exe zode -l all=INFO -l flow_mgmt=DEBUG --tun-if zpr
  --zpr-addr fd5a:5052::3`, a 60 s `ping -6` to `fd5a:5052::1`, then a
  sample every minute (neighbors, TCP to and from `fd5a:5052::1`, 3 pings,
  visa requests). Visa requests are counted from ph start, so start-up DAD
  and NA are included.

| Check | Before (316 s) | After (748 s) |
|---|---|---|
| visa requests, ICMPv6 types 133-137 | 87 (86 × type 135, 1 × type 136) | **0** |
| visa requests, ICMPv6 echo (128) | 1 | 1 |
| VS NoMatch denies, `fd5a:5052::3` → `fd5a:5052::1` proto 58 | 96 | **0** new |
| neighbor table (`netsh ... show neighbors zpr`) | `fd5a:5052::1` Probe in every sample | `fe80::1` Probe or Unreachable in every sample; no `fd5a` neighbor |
| address, route | `fd5a:5052::3/32`, `fd5a:5052::/32` on-link | `fd5a:5052::3/128`, `fd5a:5052::/32` via `fe80::1` (NetMgmt) |
| interface | RouterDiscovery Enabled, DadTransmits 1 | RouterDiscovery Disabled, DadTransmits 0, M/O Disabled; NUD Enabled |
| registered VSS | after 6 s | after 3 s |
| VS-API (TCP 5002) and VSS (TCP 8183) connections | the same two Established in every sample | the same two Established in all 12 samples, while `fe80::1` sat in Probe/Unreachable |
| pings to `fd5a:5052::1` | 60/60, then 3/3 per sample | 60/60, then 3/3 in all 12 samples |
| DAD or bind errors (10049) | 0 | 0 |
| Ctrl-C | not delivered (the runner's console); killed | `Got Ctrl-C; attempting graceful shutdown`, exited by itself |
| `zpr` adapter after exit | none | none |

### 2026-11-14 — Zode with a wildcard address (section 2, zl-zipline#230)

* Build (`zl-zpr-core`): `feature/zodes-230-2-network-change` at `81c474e`,
  the same build on the VM and the Linux host · vs `v0.22.0-zodes.8` ·
  policy: `pregen/zodes.zplc`, relay `i0` rewritten, zplc 0.21.0
* Windows 11 Home, version 10.0.26200; VM at `<vm-ip>` on libvirt NAT

| Check | Result | Evidence |
|---|---|---|
| start with the wildcard and no advertised address, then join | PASS | `dock listening on 0.0.0.0:5000` (`UDP 0.0.0.0:5000`); no startup error; `Using packet I/O engine windows_unbatched`; bootstrap visas installed, `node access granted`, `registered VSS`, topology received. zb `link show`: one link, `192.168.122.1:5000 (Active)`. The relay accepted one link from `<vm-ip>:5000` and handed it bootstrap visas. The relay's topology went from `peer unset` to `peer <vm-ip>:5000` for zb. `ping -6` to the visa service: 5/5, 1-15 ms. Only the temporary VSS rule was added, and it was removed. |

### 2026-11-13 — Zode login (zl-zipline#233), partial

* Build: `zl-zpr-core` `feature/zodes-233-zode-login` @ `1fa417b`, on the VM
  (Windows 11). Linux side: a relay Zode in the host netns advertising
  `192.168.122.1:5000`, the visa service (`v0.22.0-zodes.6`) docked on it
  from a netns, the zodes fixture policy plus a fake-IdP trusted service, and
  `fake-idp.py --host 192.168.122.1`. The VM ran Zode `zb`
  (`--self-addr <vm-ip>:5000 --initial-link relay@192.168.122.1:5000`).
* No change to the VM: no firewall rule, no CA in the trust store.
* Result: the Zode joined, got its VS-API session and registered its VSS,
  but the visa service could not reach the VSS (no VSS firewall rule), so
  no identity provider was listed. Over the named pipe: `login-status`
  printed `State: logged out` (exit 0); `logout` printed `logout failed: not
  logged in` (exit 1); `connect --no-browser` printed `login failed:
  AuthUnavailable` (exit 1, Zode log `Zode login requested` / `Zode login
  failed: AuthUnavailable`); `login-status` then showed `Last failure:
  AuthUnavailable`. The nonce, the agent callback and a completed login were
  not reached: they need the VSS rule and the CA trusted.
