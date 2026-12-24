@0x910cda10d7c9c52c;

# There are two APIs between the nodes and visa services. The Visa Service Api
# (VSAPI) and the Visa Service Support API (VSSAPI). These are RPC client/server
# type APIs defined in Cap'n Proto IDL. For the VSAPI the client is a node and the
# server is the Visa Service; vice versa for the VSSAPI.
#
# This document describes the initial, minimal functionality of these two APIs. It
# is expected that the APIs will develop over time.
#
# Both APIs:
#
#   * Use TCP with TLS, optionally checking cert signatures. (TODO: OK to not
#     check sigs? We want privacy here, not authentication.)
#
#   * Timestamp values are sent as unix timestamps (seconds since epoch) in UInt64
#     data types.
#
#   * IP Addresses are assumed to be 16-byte IPv6 addresses unless otherwise
#     noted.
#
#   * Support a healthcheck call ("ping") that is intended to be used to catch
#     connectivity errors faster than TCP timeout.
#
# ZPL policy controls access to both APIs:
#
#   * Access to the VS API is controlled using node CN values and RSA keys
#     embedded in the policy.
#
#   * Access to the VSSAPI on each node is controlled by ZPL policy inserted by
#     the ZPL compiler.
#
# State Model
#
# The visa server maintains the set of non-expired visas installed on each node.
# For each node it also keeps track of pending visas which need to be pushed, and
# pending revocations (either for visas or authentications). Finally, the visa
# service keeps track of all actors connected to each node. The visa service is
# the source of truth as it is where decisions are made about what communications
# are allowed. The visa service is designed to maintain state across restarts, the
# node is not -- when a node restarts it has no installed visas and no connected
# adapters.
#
# The visa service does rely on nodes to expire their installed visas so it is
# important that the clocks of the nodes and visa service are fairly closely
# synchronized.
#
#
#
#
# -----------------------------------------------------------------------------
# VSAPI
# -----------------------------------------------------------------------------
#
# Setup:
#
#   * Visa Service has a self-signed certificate with the CN and SAN set to
#     "vs.zpr".
#
#   * The Node's CN value is set in policy as the 'endpoint.zpr.adapter.cn'
#     attribute on the node provider.
#
#   * The first ZPR node has no way to authenticate prior to connecting to the
#     Visa Service, so there is an authentication step as part of connecting to
#     the VS API.
#
#
# General API design:
#
# The Cap'n Proto RPC system we are using lends itself to an OO style of API
# design. So we have three objects that allow a node to go from unauthenticated
# client to holder of a valid Visa Service handle.
#
#   * First the node opens a connection to a VisaService object which offers a
#     single "connect" function.
#
#   * The connect function returns a VSGate object which has a "challenge"
#     function that returns a challenge to the node. The node responds to the
#     challenge using the "authenticate" function, also on the VSGate object.
#
#   * If the challenge response is accepted by the Visa Service then a VSHandle
#     object is returned to the node. The VSHandle object has functions for all
#     the operations available to the node.
#
#
# Authentication:
#
#   * Each node is pre-configured with an RSA keypair and a CS value (a string).
#     The ZPR policy maps node CN values to RSA public keys. During the
#     authentication step the visa service checks that the node indicated by its
#     CN value has the correct private key.
#
#   * The challenge handed to the node is an opaque byte buffer. The visa service
#     does not reuse challenge data or reconnect tokens.
#
#   * To produce the challenge-response result the node performs:
#     - RSA_SHA256_SIGN_PKCS_1.5(CONCAT(TIMESTAMP, CN, CHALLENGE)), where:
#       - TIMESTAMP is unix seconds since the epoch (u64, big endian)
#       - CN is the nodes UTF-8 encoded CN value (not null terminated)
#       - CHALLENGE is the challenge byte buffer from the visa service
#
#   * The Visa Service checks the challenge-response by computing the same SHA256
#     hash that the node did, and then verifying the signature.
#
#
# Actor Connect and Disconnect:
#
# The node is responsible for facilitating the authentication of client adapters
# and other nodes. The Visa Service performs the actual authentication, but it
# does so in response to messages sent by nodes through the VSHandle API object.
#
# The connect request includes:
#
#   * Claims made by the connecting actor. Must include the
#     'endpoint.zpr.adapter.cn' claim. May include other claims like a ZPR
#     address.
#
#   * A list of blobs. These are authentication tokens either self signed or
#     returned from an authentication service.
#
#   * The substrate address (source address) being used by the connecting actor.
#
#   * If the dock has multiple substrate interfaces, the interface number being
#     used as the dock.
#
# The VSHandle provides a notify_disconnect function that the node must call when
# an adapter or node disconnects (including when the node itself is
# disconnecting).
#
#
# Re-Authorization:
#
#   * All authorizations have expirations. Before the authorization for an actor
#     expires the node may use the "reauthorize" function to submit updated
#     credentials for the actor.
#
#   * A reauthorize request carries one blob per identity namespace the actor
#     originally authenticated with (self-signed for 'device', OIDC for 'user'),
#     and that namespace set must exactly equal the actor's live authorities:
#     every authority is re-proved, none silently dropped. A set mismatch or a
#     duplicate namespace is a paramError; credential failures are a generic
#     authError. On success policy is re-run under the current snapshot and
#     authExpires is the new minimum across the renewed authorities.
#
#   * The exact-set rule always holds for an adapter actor (one docked via a
#     node). One exception applies to a node renewing its OWN actor (the node's
#     own ZPR address), which may change its 'user' namespace:
#       - Gain (login): the request adds an OIDC blob. Its id_token's `nonce`
#         must equal an unexpired, unused login nonce that getLoginNonce issued,
#         bound on the visa-service side to this actor and VS-API session.
#       - Drop (logout): the request omits the OIDC blob; every user attribute
#         is removed.
#     The self-signed 'device' blob (the node's RSA proof) is mandatory either
#     way, and the 'device' namespace can never be gained or dropped. Any other
#     set mismatch is still a paramError.
#
#
# Visa Requests:
#
# Requesting a visa involves the node sending a description of the packet to the
# Visa Service which then checks the communicating actors and the communication
# against policy. If a visa is granted it is returned.
#
#
# Visa Management:
#
#   * A visa is immutable once granted: the visa service never changes its
#     expiry, its actor binding, or anything else about it. Renewing or upgrading
#     a visa always means a NEW visa with a new ID; the old one is revoked or left
#     to expire.
#
#   * A newer visa for an identical five-tuple supersedes an older one. A node
#     moves a live stream binding onto the newer visa ID atomically (a Stream ID
#     Request for the new ID, swapped in once it is answered) and then stops
#     using the older visa. If the move fails the old binding stays until its
#     visa expires (docs/ZODE_LINKS.md, J11).
#
#   * A joining Zode reaches the visa service first over two short-lived
#     bootstrap visas that its relay requests for it (requestBootstrapVisas,
#     ZODE_LINKS.md J2-J4). Once the Zode has authenticated, the visa service
#     mints the Zode's own VS-API visas (Zode <-> visa service:VSAPI, both
#     directions; J5a) and, on registerVss, its VSS visa (visa service -> Zode's
#     VSS port; J5b). The bootstrap visas are then left to expire.
#
#   * The visa service renews a node's three core visas (the two VS-API visas
#     and the VSS visa) before they expire, at about two-thirds of their
#     lifetime (J9). Each renewal is a set of new visas pushed over VSS with
#     pushVisaOp while the current VSS visa is still valid; the node moves onto
#     them by supersede-and-rebind (above).
#
#   * If a Zode's VS-API session fails for any reason, including its core visas
#     lapsing, the Zode closes its initial link and joins again through its relay
#     (J10).
#
#
# State:
#
# When a node connects to a visa service the node can indicate if it has state or
# if it is a new connection with no state. The visa service uses this to determine
# how to handle pre-existing node state in the visa service (if any). The visa
# service may decide that a node is irreparably out of sync and in that case if a
# node attempts to connect with the "reconnect" flag the visa service will return
# an "outOfSync" error, causing the node to clear its state (and disconnect any
# adapters) and try a clean connect.
#
# After a reconnect the visa service will tear down any existing connection it may
# have to a node's VSSAPI, and will wait for a call to the registerVss function
# before opening a new VSS connection back to the node.
#
# The node is responsible for telling the visa service about connected adapters
# through the "authorizeConnect" call. While a node is disconnected from a visa
# service no new connections can be made (since they require authentication from
# the visa service), but connections may be terminated. The node must notify the
# visa service of all disconnects, queueing them up if the visa service is
# disconnected.
#
# When a node is performing a clean shutdown, it should call the
# "notifyDisconnect" function for all its adapters, and for itself.
#
# While the visa service is disconnected from a node, new visas may be created
# that need to be pushed to the node (similarly, visas may need to be revoked).
# These push operations are queued up to be performed once the node re-joins the
# visa service.
#
# When the node and visa service come back together, and both the node and visa
# service agree that they have maintained state, they are synchronized in a
# best-effort way as follows:
#
#   * Node first calls "registerVss" to bring up the VSSAPI.
#
#   * Visa service will send configuration parameters to the node.
#
#   * Visa service will push the current services list which overwrites whatever
#     the node had in memory.
#
#   * Visa Service performs any pending pushes for visa grants.
#
#   * Visa Service performs any pending pushes for visa revocations.
#
#   * Visa Service performs any pending pushes for authentication revocations.
#
#   * Node sends any pending disconnects.
#
#
# Impact of synchronization failures:
#
#   1. Node has visas installed that the visa service has forgotten.
#
#      This happens in a benign way all the time: due to visa expiration clock
#      skew. A node holding a visa that has been revoked should be an impossible
#      situation if visa service and node are correctly implemented.
#
#   2. Visa service thinks node has visas that it no longer has.
#
#      The node will simply re-request visas it needs.
#
#   3. Node has connected adapters that visa service does not know about.
#
#      These adapters will never get visas granted since visa service doesn't know
#      they exist. Node can detect this by checking the visa deny reason code and
#      then re-authenticate the adapter.
#
#   4. Visa service thinks node has adapters that it does not have.
#
#      Visa service could end up pushing a visa to the node for an unknown
#      adapter. Node should log the error and not install the visa.
#
#
# If a node crashes it will lose all its adapter connections and stored visas.
# When it reconnects to the visa service it will specify to the visa service that
# it is a connection "reset". The visa service will then know the node has lost
# all its adapters and visas and will clear the node state on its side (ie, by
# removing the actors from the connected table, removing the related visas, etc).
#
# If the node is gone for an extended period (configured in the visa service) the
# visa service may purge all its state related to the node. If after that a node
# attempts to connect as a "reconnect", the visa service will return an
# "invalidOperation" error and the node should purge its state (and connections)
# and reconnect as a "reset" connection.
#
#
#
# -----------------------------------------------------------------------------
# VSSAPI
# -----------------------------------------------------------------------------
#
# Setup:
#
#   * The VSSAPI is hosted by a node on its ZPR address at either the default port
#     or a port of its choosing. The address of the node's VSSAPI is sent to the
#     Visa Service over the VSAPI using the "registerVss" call.
#
#   * The Visa Service response to the register-vss call will usually include one
#     or more visas. These are any visas that may have been created when the node
#     connected plus a visa allowing the VS to communicate with the node on the
#     VSS port.  If the node is unable to process the visas in the response it
#     should disconnect from the Visa Service and try connecting again.
#
#   * Once a node registers its VSSAPI address through the VSAPI, the Visa Service
#     will attempt to open a connection to the VSSAPI.
#
#   * Since policy rules control access to the VSSAPI, and a node connects to only
#     one Visa Service at a time, there is no authentication step required when
#     the Visa Service connects to the VSS.
#
#
# The VSSAPI is used by the visa service to push information to a node.
#
#   * Visa grants or revocations.
#
#   * Authentication Revocations - Sent as a list of actor ZPR addresses.
#
#   * Services list - Pushed to the node when visa service first connects to the
#     VSSAPI, and asynchronously afterwards if the services list changes.
#
# This API will grow as we determine how best to communicate important policy
# information (like topology) to the nodes.
#
#
# State:
#
# The Visa Service keeps track of the VSSAPI address for each connected node. The
# node can update this at any time by calling the "registerVss" function on the
# VSAPI.
#
# If the Visa Service loses connectivity with a node's VSSAPI, but it is still
# connected with the node over the VSAPI, it will retry the VSS connection. If the
# VSS connection cannot be reestablished after some time the node will be
# disconnected.
#
# When a node connects to the Visa Service the visa service will reset any state
# it has concerning the VSSAPI address for that node. It is up to the node to call
# "registerVss" after connecting (or reconnecting). If a newly connected node
# fails to call "registerVss" within some (configurable) amount of time, this is
# considered a protocol error and the node will be disconnected.
#
# When the Visa Service opens a connection to the VSSAPI, it will first call the
# configure function to send configuration parameters to the node. These will
# include the AAA network prefix that the node should use.
#
# Next the Visa Service will call the setServices function to tell the node
# about the authentication services available on the network.
#
# The visa service pushes visas and visa revocations to the node as the need
# arises. These must be acknowledged by the node before the visa service updates
# its state. In the acknowledgement step, the node can indicate how many of the
# passed visa operations (grants and revocations) were processed. The visa service
# will retry pushes until all are acknowledged.
#
# The visa service never purposely sends a visa revocation before sending the visa
# it refers to. However, if a node ever receives a visa revocation for an unknown
# visa, it should acknowledge it, log the irregular event and continue on.
#
# Various network errors could cause visas to be sent multiple times to a node.
# The node should acknowledge and log, but not re-install any duplicate visas
# (detected by their unique visa ID) that arrive.



# ###################################################
#                 VS-API RPC SCHEMA
# ###################################################

interface VisaService {
  # params - on connect, node should pass 'zpr_addr' (IpAddr) and may pass
  # 'a2a_dh_pubkey' (x25519Pubkey). A node may also pass one 'lan_addr' (string,
  # its own LAN candidate, ZBOLT v1.1) on connect or open; see VSHandle below.
  # Any other param is ignored; see ParamT.
  connect   @0 (req :VSConnectRequest) -> (resp :Result(VSGate));    # used in bootstrap
  open      @1 (req :VSConnectRequest) -> (resp :Result(VSHandle));  # used post bootstrap, skip auth
}

interface VSGate {
  challenge    @0 () -> (challenge :Challenge);

  # vsNowMs: the visa service's wall clock, in Unix milliseconds, read while
  # it handled this call; set on success, 0 otherwise. The node measures its
  # offset from the visa service's clock with it, and compares every time the
  # visa service issued (a visa's expiry, an authentication's expiry) with that
  # corrected clock, not its own (zl-zipline#281, ZODE_LINKS.md).
  authenticate @1 (cresp :ChallengeResponse) -> (res :Result(VSHandle), vsNowMs :UInt64);
}

# The operations available to a node once it holds a VS-API session.
#
# A node's substrate address (the address its peers dial, sent to them as
# Link.peer) never comes from the node itself (zl-zipline#264). It has exactly
# two sources:
#   * policy, when policy declares an address for the node. The operator signs
#     it, so it always wins;
#   * otherwise, the relay's observation: the source address of the node's
#     initial link as the relay's substrate socket saw it, sent as `observedAddr`
#     on requestBootstrapVisas when that link comes up (J2).
# With neither, the node has no known address and gets no direct links
# (ZODE_LINKS.md rule 13b). There is no connect param for it: a `substrate_addr`
# param on `connect` or `open` is ignored like any unknown param (see ParamT), and
# the visa service never reads it.
#
# `connect` and `open` accept one optional param `lan_addr` (ParamT.string, a
# SocketAddr such as "10.1.0.5:5001"): the node's own LAN candidate (ZBOLT
# v1.1). It is not a substrate address and never becomes one: the visa service
# passes it only to peers observed at the same public IP, as Link.lanPeer. A
# value that is not a private address is ignored and logged, never refused.
#
# A node whose substrate address changes loses its initial link and joins again;
# the relay's request for that rejoin carries the new observation. There is no
# call to change the address inside a session.
interface VSHandle {
  # opId (registerVss, reauthorize): 16 bytes naming the request, so a retry
  # is recognised and gets the first try's answer, whatever it was. The node
  # sends the same opId again only to retry a try that got no answer (a
  # timeout); after any answer it uses a new one. The visa service scopes it
  # to the node's CN, so one node cannot name another's request. Any other
  # length is a paramError.
  registerVss       @0 (addr :SockAddr, opId :Data) -> (res :Result(List(VisaOp)));

  authorizeConnect  @1 (req :ConnectRequest) -> (resp :Result(Connection));
  reauthorize       @2 (req :ReauthRequest, opId :Data) -> (resp :Result(Connection));

  # req - To disconnect itself a node can omit the zpr_address arg.
  notifyDisconnect  @3 (req :DisconnectNotice) -> (res :OkOrError);

  visaRequest       @4 (req :VisaRequest) -> (resp :VisaResponse);

  # vsNowMs: the visa service's wall clock, in Unix milliseconds, read while
  # it handled this call, whatever `res` says (see `VSGate.authenticate`).
  # The node pings every 5 s, so its estimate of the visa service's clock
  # follows a step of either clock within one ping (zl-zipline#281).
  ping              @5 () -> (res :OkOrError, vsNowMs :UInt64);

  # VS may or may not return all the visas that the node requests, if it does not
  # return a visa, it means that the visa does not exist for that node
  # If the node requests too many visas, the visa will return a quotaExceeded error
  visaRequestById   @6 (req :List(UInt64)) -> (res :Result(List(Visa)));

  visaIdsRequest    @7 () -> (res :Result(List(UInt64)));

  # The node reports the current state of its links (see "Topology / Links").
  # Snapshot semantics: each call lists every link in the node's current topology
  # plus its configured initial links, and replaces everything this node reported
  # before. A link the node does not list is not up. The node sends a snapshot
  # whenever a link state changes, and again after every (re)connect to the visa
  # service. The visa service accepts an entry whose peerCn is a peer of this node
  # in its current topology or in the links policy declares for it (which include
  # its configured initial links), whether or not setTopology has delivered that
  # link yet. It logs and ignores any other entry (a report can race a topology
  # change); that is not an error. A link that has never been up on the
  # non-owner side is not listed (see LinkState and ZODE_LINKS.md "Reporting
  # summary").
  #
  # seq: increases with every snapshot the node sends within one VS-API
  # session, so the visa service applies snapshots in order and only once: a
  # snapshot at or below the last one applied for the session is answered ok
  # and changes nothing. An ok answer means the snapshot is committed; the
  # node sends a snapshot again, or a newer one in its place, until it gets
  # one (docs/ZODE_LINKS.md, "Reporting contract").
  reportLinkStates  @8 (links :List(LinkStateReport), seq :UInt64) -> (res :OkOrError);

  # The node asks for a nonce for its own OIDC login (adding user attributes to
  # its own actor through `reauthorize`). The visa service mints a fresh,
  # unpredictable value and binds it, on its side, to the calling node's actor and
  # VS-API session; the nonce is single-use and expires at `LoginNonce.expiresAt`.
  # The node passes it to ph-cli as the authorization request's `nonce`, and
  # returns it in `OidcBlob.nonce`. A login (namespace gain) is accepted only when
  # the id_token's `nonce` claim equals an unexpired nonce the visa service issued
  # to this node and has not yet used. The schema carries no binding fields: the
  # binding lives on the visa-service side.
  # See "Re-Authorization" above for the namespace-gain exception this serves.
  # Errors: authRequired on a dead handle; quotaExceeded when the node already
  # holds the maximum number of outstanding nonces.
  getLoginNonce     @9 () -> (res :Result(LoginNonce));

  # The relay asks for the bootstrap visas of a Zode that is joining over an
  # initial link to it (docs/ZODE_LINKS.md, J2-J4 and J7).
  #
  # When: as soon as the joiner's initial link is up, the relay calls this over
  # its own VS-API session. The joiner has no session yet, and these visas are
  # what let it open one.
  #
  # peerCn: the CN on the joiner's verified link certificate. The visa service
  # maps it to the joiner's ZPR address through the relay's topology (the same
  # zprAddr it sends in Link for that peerCn). Nothing the joiner claims about
  # itself is used.
  #
  # observedAddr: required. The source IP and port of the joiner's initial link
  # as the relay's substrate socket received it: the joiner's own address, or
  # the NAT-mapped one when the joiner is behind a NAT. The link has completed
  # keying with the verified peerCn, so a spoofed source cannot get here. An
  # IPv4-mapped IPv6 address (::ffff:a.b.c.d, from a dual-stack socket) is
  # recorded as plain IPv4. When the request is granted, the visa service
  # records it as the joiner's substrate address, replacing the one from any
  # previous join, unless policy declares an address for the joiner, which
  # wins (see VSHandle above).
  #
  # The narrow rule (J3). The visa service grants the request only when all of
  # these hold:
  #   * the caller is the relay: the node the visa service docks on;
  #   * peerCn names a peer of the caller in the caller's topology, from the
  #     policy-declared peering;
  # and it mints visas for exactly one flow, the joiner's VS-API session with the
  # visa service, in both directions:
  #   * forward: joiner -> visa service:VSAPI port;
  #   * reverse: visa service:VSAPI port -> joiner.
  # The visas are short-lived (a few minutes): they only have to carry the
  # joiner's authentication (J3, J5c). Each request mints new visas.
  #
  # A rejoin. If the visa service still holds a VS-API session for the joiner,
  # this request is the proof that it is gone: a peer has only one link at a
  # time, so the relay holds no other live link for that CN. The visa service
  # ends the old session and grants the request instead of refusing it (J6). It
  # revokes every visa of the previous join, the joiner's VS-API and VSS visas
  # included; the joiner's new session gets new ones (J5a, J5b), since visas are
  # immutable. Every other visa installed on the joiner is treated as not
  # installed, and is pushed again after the joiner's `reconnect`.
  #
  # What the relay does with the answer:
  #   * installs `BootstrapVisas.relay` (its own copies) before the hand-off, so
  #     the joiner's first packet already matches at the relay;
  #   * hands `BootstrapVisas.peer` to the joiner in the ZDP `Bootstrap Visas`
  #     message (type 146) on that initial link, and never installs them itself
  #     (J4);
  #   * on any error, or if it has no VS-API session or the call does not answer
  #     in time, closes the joiner's link instead of handing off; the joiner
  #     retries with its initial-link backoff (J7).
  #
  # Errors, in the order the visa service checks them:
  #   authRequired:     the caller's handle is dead (its session has ended).
  #   invalidOperation: the caller is not the relay, whatever it sent.
  #   notFound:         peerCn is not a peer in the caller's topology.
  #   paramError:       observedAddr names no place to dial: an unspecified IP
  #                     (0.0.0.0, ::, ::ffff:0.0.0.0) or port 0. Nothing is
  #                     minted and nothing is recorded.
  #   internal:         the visa service could not mint the visas.
  requestBootstrapVisas @10 (peerCn :Text, observedAddr :SockAddr)
      -> (res :Result(BootstrapVisas));
}

struct LoginNonce {
  nonce     @0 :Text;    # the OIDC `nonce` value, used verbatim
  expiresAt @1 :UInt64;  # unix timestamp (seconds); unusable after this time
}

struct OkOrError {
  union {
    ok @0 :Void;
    error @1 :Error;
  }
}

struct Result(T) {
  union {
    ok @0 :T;
    error @1 :Error;
  }
}

# ---------------------------------------------------
# Authentication
# ---------------------------------------------------


enum ChallengeAlg {
  rsaSha256Pkcs1v15 @0;
}

struct Challenge {
  alg     @0 :ChallengeAlg;
  bytes   @1 :Data;
}

struct ChallengeResponse {
  challenge @0 :Data;   # copied from request
  timestamp @1 :UInt64;
  bytes     @2 :Data; # response (ie, signature) based on challenge type.
}

struct ReauthRequest {
  zprAddr  @0 :IpAddr;
  blobs    @1 :List(AuthBlob);
}

struct AuthBlob {
  union {
    ss   @0 :SelfSignedBlob;
    ac   @1 :AuthCodeBlob;     # legacy BAS; removed in OIDC-D4 follow-up
    oidc @2 :OidcBlob;
  }
}

struct OidcBlob {
  issuer  @0 :Text;   # selector: which declared trusted service to validate against. Never a trust input.
  idToken @1 :Text;   # the JWT, verbatim
  nonce   @2 :Text;   # expected `nonce` claim (see nonce contract). The node has verified its freshness.
}

struct SelfSignedBlob {
  alg        @0 :ChallengeAlg;
  challenge  @1 :Data;
  cn         @2 :Text;
  timestamp  @3 :UInt64;
  signature  @4 :Data;
}

struct AuthCodeBlob {
  asaAddr   @0 :IpAddr;
  code      @1 :Text;
  pkce      @2 :Text;
  clientId  @3 :Text;
}


# ---------------------------------------------------
# Connections
# ---------------------------------------------------

enum VSConnT {
  reset @0;     # new connect, no state
  reconnect @1; # reconnect, has state
}

# The visa service ignores a param of `connect` or `open` whose name it does not
# know: it logs that it did, and does not tell the node (zl-zipline#381). So a node
# may send a new param to an older visa service. Two rules for adding one:
#   * use a type below, normally `string`. A type the visa service does not know is
#     still a paramError, whatever the param's name, because every param is decoded
#     before any name is looked at;
#   * it must be safe to ignore. If the node depends on the visa service acting on
#     it, for example because it restricts something, a param is the wrong mechanism:
#     an older visa service drops it silently.
# A visa service from before zl-zipline#381 refuses an unknown param with paramError.
enum ParamT {
  string       @0;   # Text
  u64          @1;   # UInt64
  ipv4         @2;   # Data
  ipv6         @3;   # Data
  x25519Pubkey @4;   # Data
}

struct Param {
  ptype @0 :ParamT;
  name  @1 :Text;
  union {
    valueData @2 :Data;
    valueText @3 :Text;
    valueU64  @4 :UInt64;
  }
}

struct VSConnectRequest {
  cn     @0 :Text;
  ctype  @1 :VSConnT;
  params @2 :List(Param); # none are required (yet)
}

struct ConnectRequest {
  blobs          @0 :List(AuthBlob);
  claims         @1 :List(Claim);
  substrateAddr  @2 :IpAddr;
  dockInterface  @3 :UInt8;  # zero means 'unspecified/default'
  a2aDhPublicKey @4 :PublicKey;
}


struct Claim {
  key   @0 :Text;
  value @1 :Text;
}


struct DisconnectNotice {
  zprAddr     @0 :IpAddr;
  reasonCode  @1 :DisconnectReason;
}


enum DisconnectReason {
  remoteDisconnect @0;
  timeout          @1;
  linkError        @2;
  nodeShutdown     @3;
  admin            @4;
}


struct Connection {
  zprAddr     @0 :IpAddr;
  authExpires @1 :UInt64;
}


# ---------------------------------------------------
# Visas
# ---------------------------------------------------

struct PacketDesc {
  sourceAddr @0 :IpAddr; # zpr address
  destAddr   @1 :IpAddr; # zpr address
  protocol   @2 :UInt8;
  sourcePort @3 :UInt16; # or ICMP type
  destPort   @4 :UInt16; # or ICMP code
  commType   @5 :CommType;
  opening    @6 :Bool;   # the packet opens a TCP connection: SYN set, ACK not set.
                         # False for every other packet, and from a node that does not
                         # set it. Reported by the node, so a hint, not a proof.
}

enum CommType {
  bidirectional  @0;
  unidirectional @1;
  rerequest      @2;
}

struct VisaRequest {
  packet      @0 :PacketDesc;
  previousId  @1 :UInt64;  # zero if none
}

struct VisaResponse {
  union {
    allow   @0 :Visa;
    deny    @1 :VisaDenyCode;
    error   @2 :Error;
  }
}

enum VisaDenyCode {
  noReason        @0;
  noMatch         @1;
  denied          @2; # matched a NEVER ALLOW...
  sourceNotFound  @3;
  destNotFound    @4;
  sourceAuthError @5;
  destAuthError   @6;
  quotaExceeded   @7;
  noRoute         @8;
}

struct Visa {
  issuerId    @0 :UInt64;    # unique in a running ZPRnet
  expiration  @1 :UInt64;
  visaType    @2 :VisaType;
  constraints @3 :List(Constraint);
  dockPep     @4 :DockPep;   # set on ingress/egress visa only
  fwdPep      @5 :FwdPep;    # if set, forward over a link
  prevHop     @6 :IpAddr;    # ZPR address of the node this visa's stream arrives from: the
                             # previous hop on the visa's path. Set by the visa service on
                             # every intermediary and egress visa; UNSET on the ingress visa,
                             # which has no previous hop. A node accepts a StreamIdRequest for
                             # this visa only on the link whose peer's topology ZPR address
                             # (never a Hello claim) equals prevHop; a visa with prevHop unset
                             # never accepts one (zl-zipline#243, gap 7). Visas from a visa
                             # service that predates this field have it unset, so a node
                             # refuses to bind them for forwarding (flag day). Reverse-direction
                             # binding for symmetric visas is not defined yet and is refused
                             # (tracked in zl-zipline#246).
}

# The answer to VSHandle.requestBootstrapVisas: both directions of one joiner's
# VS-API flow (forward joiner -> visa service:VSAPI, and the reverse), in two
# copies (ZODE_LINKS.md J2-J4). Each list holds exactly two visas, one per
# direction; a receiver rejects any other count.
struct BootstrapVisas {
  peer  @0 :List(Visa);  # The joiner's copies. The relay forwards them in ZDP
                         # message 146 and never installs them.
  relay @1 :List(Visa);  # The relay's own copies of the same two flows. The
                         # relay installs them before it hands `peer` off.
}

enum VisaType {
  full          @0;  # used at ingress/egress nodes
  forwardOnly   @1;  # used at intermediate nodes
}

struct FwdPep {
  nextHop   @0 :IpAddr; # link'd node ZPR address (for now)
  symmetric @1 :Bool;   # if true, the visa route applies in both directions
                        # NOTE: reverse-direction stream binding for symmetric visas is not
                        # defined yet; nodes accept a StreamIdRequest only from Visa.prevHop
                        # and refuse reverse binding until it is (zl-zipline#246). The visa
                        # service never sets this today.
}

struct DockPep {
  sourceAddr  @0 :IpAddr;
  destAddr    @1 :IpAddr;
  sessionKey  @2 :KeySet;
  union {
    tcp    @3 :DockPepTcpUdp;
    udp    @4 :DockPepTcpUdp;
    icmp   @5 :DockPepIcmp;
  }
}

# TODO: Not including prototype "icmpAllow" until we need it.
struct DockPepTcpUdp {
  sourcePort @0 :UInt16;
  destPort   @1 :UInt16;
  endpoint   @2 :EndpointT;  # is visa designed for server dock or client dock
}

# TODO: Not including the "stateful" icmp from prototype until we need it.
struct DockPepIcmp {
  icmpTypeCode    @0 :UInt16; # type | code
}

struct KeySet {
  format     @0 :KeyFormat;
  ingressKey @1 :Data;
  egressKey  @2 :Data;
}

struct PublicKey {
  format     @0 :KeyFormat;
  publicKey  @1 :Data;
}

# TODO: Not yet implemented
struct Constraint {}

enum KeyFormat {
  zprKF01 @0; # TBD
}

enum EndpointT {
  any    @0;
  server @1;
  client @2;
}


# ---------------------------------------------------
# Errors
# ---------------------------------------------------


struct Error {
  code    @0 :ErrorCode;
  message @1 :Text;
  retryIn @2 :UInt32; # seconds until retry is acceptable, 0 if unknown
}

# These are mostly guesses.
enum ErrorCode {
  internal               @0;
  authRequired           @1;  # means node should re-auth.
  invalidOperation       @2;
  outOfSync              @3;
  notFound               @4;
  invalidSignature       @5;
  quotaExceeded          @6;
  temporarilyUnavailable @7;
  authError              @8;
  paramError             @9;
  policyDenied           @10; # authentication succeeded; no join policy admits this endpoint
}


# ---------------------------------------------------
# Misc
# ---------------------------------------------------

struct IpAddr {
  union {
    v4 @0 :Data;
    v6 @1 :Data;
  }
}

struct SockAddr {
  addr @0 :IpAddr;
  port @1 :UInt16;
}


# ###################################################
#                VSS-API RPC SCHEMA
# ###################################################

interface VisaSupportService {
  connect @0 (req: VSSConnectRequest) -> (resp: Result(VSSHandle));
}

interface VSSHandle {
  pushVisaOp            @0 (ops :List(VisaOp)) -> (ack :Ack);
  revokeAuthentication  @1 (addrs :List(IpAddr)) -> (ack :Ack);
  setServices           @2 (svcs :List(ServiceDescriptor)) -> (res :OkOrError);
  ping                  @3 () -> (res :OkOrError);
  configure             @4 (params :List(Param)) -> (res: OkOrError);
  # version: the topology version, the visa service's log position of the
  # change it carries. A node applies a topology only if its version is above
  # the last one it applied in its VS-API session; one at or below is answered
  # ok and not applied, so a topology sent again opens no new link-up window.
  # The answer echoes the version it acknowledges.
  setTopology           @5 (links :List(Link), version :UInt64) -> (res :OkOrError, version :UInt64);
  requestAuthentication @6 (addrs :List(IpAddr)) -> (ack: Ack);
}

struct VSSConnectRequest {
  hello @0 :Void; # unused
  # registration: the VSS registration the connecting worker serves, the
  # visa service's log position of the operation that set it. Within one
  # VS-API session the node refuses a connect below the highest
  # registration it has accepted, and refuses every call on a handle whose
  # registration is below it or that was connected in an earlier session:
  # only the newest registration's worker is heard.
  registration @1 :UInt64;
}


# ---------------------------------------------------
# Services
# ---------------------------------------------------

struct ServiceDescriptor {
  stype      @0 :ServiceT;
  serviceId  @1 :Text;
  serviceUri @2 :Text;            # for oidcAuthentication: the issuer URL
  zprAddr    @3 :IpAddr;          # unspecified (::) for off-net services
  oidc       @4 :OidcClientConfig; # set when stype == oidcAuthentication
}

enum ServiceT {
  actorAuthentication @0;
  oidcAuthentication  @1;
}

# What a Relying Party needs. All public data.
struct OidcClientConfig {
  issuer             @0 :Text;
  clientId           @1 :Text;
  clientSecret       @2 :Text;   # "" = none
  scopes             @3 :List(Text);
  allowOfflineAccess @4 :Bool;
}


# ---------------------------------------------------
# Pushes
# ---------------------------------------------------

struct VisaOp {
  union {
    grant        @0 :Visa;
    revokeVisaId @1 :UInt64;
  }
}

struct Ack {
  ok         @0 :Bool;   # if any pushed item is processed successfully, this is TRUE.
  error      @1 :Error;  # if not all items are processed successfully, this holds an error.
  processed  @2 :UInt32; # 0 <= processed < len(pushed-items)
}

# ---------------------------------------------------
# Topology / Links
# ---------------------------------------------------

# The visa service tells a node which links to have with setTopology. The node
# tells the visa service which of them are up with VSHandle.reportLinkStates; the
# visa service routes over a link only when both of its ends report it up.
# The link lifecycle (who dials, what is accepted, what is reported and when) is
# specified in docs/ZODE_LINKS.md.

struct Link {
  linkId   @0 :Text;     # unique, for debugging.
  peer     @1 :SockAddr; # Substrate address of the peer: the end that dials
                         # this link dials it, the other end punches it. May be
                         # unset when the receiving Zode never dials it (the
                         # relay; a peer reached through the receiving Zode's
                         # initial link), and is unset for the owner of a direct
                         # link that must not dial yet, because the other end
                         # has not acknowledged the link. A Zode never dials a link it
                         # owns without one: an up link stays up, any other link
                         # it has a record of waits, and one it has no record of
                         # is logged and skipped. Set, it must be a concrete IP
                         # and a nonzero port. The visa service proposes a
                         # direct link only when it knows both ends' addresses
                         # (ZODE_LINKS.md rule 13b).
  role     @2 :LinkRole;
  zprAddr  @3 :IpAddr;   # Required. ZPR address of the peer; the node compares
                         # it with its own, and reads reverseDial, to decide
                         # who dials (ZODE_LINKS.md).
                         # A link without it is rejected and logged, and the
                         # rest of the topology is applied.
  peerCn   @4 :Text;     # Required, non-empty. CN on the peer's CA-signed link
                         # certificate. The receiving node accepts this link
                         # only from a peer whose verified certificate carries
                         # exactly this CN. A link without it is rejected and
                         # logged, and the rest of the topology is applied.

  # ZBOLT v1.1 LAN fields (org-zpr/zl-zipline#338; hard requirements H1-H5 in
  # docs/ZBOLT.md, "LAN candidates"). Both optional:
  # old Zodes ignore them, and a visa service that sends neither gives ZBOLT v1
  # behaviour.
  lanPeer  @5 :SockAddr; # The peer's LAN candidate, a private address the peer
                         # reported for itself. Set only when both ends are
                         # observed at the same public IP and neither has a
                         # policy address (the same-public-IP gate), never on a
                         # relay link, and only when the peer reported one.
                         # Unverified: the receiving Zode may send it only
                         # metered ZBOLT probes, and dials it only after an
                         # authenticated reply came back from exactly that
                         # address (H1, H3). It is never a claim. A set lanPeer
                         # must be a private address (zpr::addrs::
                         # is_lan_candidate) and needs zboltKey; a link that
                         # breaks either rule fails to decode.
  zboltKey @6 :Data;     # The pair key: exactly 32 random bytes, the same at
                         # both ends. Set whenever either end of the link has a
                         # lanPeer (an end with no candidate still answers
                         # probes). The visa service mints a new one at every
                         # VS-API session start of either end. Never logged,
                         # never shown, never written to disk (H2). Any other
                         # length fails to decode.

  # Which end dials a direct link (org-zpr/zl-zipline#382).
  reverseDial @7 :Bool;  # False, or unset: the end with the lower ZPR address
                         # dials. True: the higher one does. Binding, not a
                         # hint: the other end never dials. The same at both
                         # ends, and never set on a relay link. The rule is
                         # zpr::addrs::dials; docs/ZODE_LINKS.md is the spec.
}

enum LinkRole {
  active  @0;
  backup  @1;
}

struct LinkStateReport {
  peerCn  @0 :Text;      # the peer's link-certificate CN, as in Link.peerCn
  state   @1 :LinkState;
  attempt @2 :UInt64;    # the link attempt the entry reports on: the version
                         # of the topology that opened the owner's link-up
                         # window, or the newest one applied while it was
                         # open. 0 when no topology opened one (an initial
                         # link, a link this node does not own).
  lost    @3 :UInt64;    # the node's loss epoch when it last lost this link
                         # while up: a counter of the node's link losses that
                         # never goes back while the node runs. 0 when it has
                         # not lost it. A value above the last one the visa
                         # service stored for the link means the link went
                         # down since, whatever `state` says now: a node may
                         # replace an unsent snapshot with a newer one, so a
                         # `down` can be followed by an `up` the service sees
                         # first (docs/ZODE_LINKS.md, "Reporting contract").
}

# Reported per ZODE_LINKS.md "Reporting summary". The owner of a topology link
# is the end that dials it (see Link.reverseDial; for an initial link, the end
# that has it configured).
enum LinkState {
  up     @0;  # established and the peer's certificate verified with
              # CN == peerCn. Reported by both ends.
  down   @1;  # was up, and is now lost or closed. Reported by both ends.
  failed @2;  # reported only by the link's owner, after the link-up window
              # passed without the link coming up. The non-owner never reports
              # failed: a link it never saw come up is not listed at all.
}
