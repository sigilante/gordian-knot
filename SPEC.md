# gordian-knot

**Ring-signed anonymous chat over a comet mixnet.**

Two independent protocols meeting at a narrow interface:

- **The ring layer** proves a message came from a member of a group without
  revealing which member. It provides *authorization without identity*.
- **The knot layer** carries a message through disposable relays so the
  recipient never learns which machine sent it. It provides *transport
  without attribution*.

The interface between them is one sentence: **the knot carries an opaque blob
and learns nothing; the ring signature inside it is self-authenticating.**

Everything good about this design follows from that sentence. It is why
couriers need not be trusted, why either layer can be built and shipped
without the other, and why the two compose at all.

They compose because each fixes the other's principal weakness:

| | ring layer alone | knot layer alone |
|---|---|---|
| authorization | proves membership | **none — anyone can emit** |
| transport metadata | **leaks origin to the host** | hides origin |
| failure if used alone | host learns who spoke | spam cannon, no provenance |

A mixnet with no provenance is the classic chan failure mode. A ring signature
whose delivery reveals the sender is theatre. Together they are neither.

---

## 0.1 Status and provenance

This document distinguishes three kinds of claim, and the distinction is
load-bearing — do not promote one to another when quoting it:

- **[verified]** — executed and observed on a 408k ship. Appendix A records
  what was run.
- **[designed]** — worked out but not built. Most of Parts II and III.
- **[open]** — a decision or unknown, listed in §IV.3.

Everything in Part I's `%keys` path is `[verified]` at the library level;
`lib/ring-ext.hoon` in this repo has a passing test suite. Part II is
`[designed]` apart from the comet measurements in Appendix A.

---

## 0.2 Threat model

State this before anything else, because "anonymous chat" promises far more
than this system delivers.

**What it gives you.** A reader of the message log — including a subpoenaed
host, including a member who later leaks state — learns only that each message
was authored by *some* holder of a key in a known ring, plus a per-scope
pseudonym linking that author's messages within that scope. Authorship is
information-theoretically hidden within the ring. There is no master key that
unmasks it later, because no such key exists.

With the knot layer, the host additionally does not learn which *machine*
delivered the message.

**What it does not give you.**

- **Network-layer anonymity.** Ames is UDP over IP. See §II.5 — this is the
  single largest gap and it cannot be closed inside Urbit.
- **Traffic analysis resistance**, without cover traffic. Timing and volume
  correlate a pseudonym to a ship irrespective of signature soundness.
- **Stylometric resistance.** A long-lived pseudonym is deanonymizable from
  text alone. This is why scope rotation (§I.5) is a first-class knob rather
  than an optimization.
- **Anonymity in small rings.** A 2-member ring proves nearly nothing: the
  other member knows precisely who spoke. `1/n` is the ceiling and `n` is
  small.
- **Protection against key compromise.** The linkage tag is derived
  deterministically from the private key. An adversary who obtains a member's
  key can test it against every historical tag and retroactively attribute
  every message that member ever sent. Upstream's own comments say so. Ring
  signatures hide *which* member; they do not protect a member whose key is
  stolen.

The honest one-line summary: *unlinkable authorship among a small, bounded set
of peers, against an adversary who reads the log and the network but does not
hold a member key and does not run the majority of couriers.*

---

# Part I — The ring layer

## I.1 Identity: `%keys` by default

A ring is a set of ed25519 public keys:

```hoon
+$  ring-keys  (set @uxpoint)
```

Not a set of ships. This is the default, and it is a deliberate departure from
`%tally`, which pins `(set [ship=@p =life])`.

**No library changes are needed to do this.** [verified] `lib/ring.hoon`
splits cleanly: its `++ raw` core (lines 15–314) is pure cryptography over
bare `@uxpoint` and `@uxscalar`, and all four `.^` scries in the file sit at
lines 361, 381, 440 and 444 — inside `++ detail` and the top-level
`+sign`/`+verify` wrappers. The Azimuth coupling lives entirely in the
convenience layer. `%keys` mode simply does not call it.

### Why bare keys are the right default here

- **The ring stops disclosing its own membership.** This is the decisive
  reason. An Azimuth ring is a set of `@p`, so an observer of a `%tally` poll
  can enumerate exactly which ships could have voted. A bare-key ring is `n`
  opaque points that disclose nothing. The anonymity ceiling is still `1/n`,
  but the adversary can no longer name the `n` candidates. That is a
  categorical improvement, not a refinement.
- **Life drift disappears.** Nothing resolves lives, so nothing can drift.
  The whole re-pin-on-breach mechanism (§I.4) becomes unnecessary in `%keys`
  mode.
- **Moderation gets more private.** Removing a key from a roster reveals an
  opaque point, not an identifiable ship (§I.6).
- **Knots become self-sovereign.** Anyone can define a ring. No Azimuth
  dependency, no ships required for membership.

### What it costs, all of it landing on the operator

- **Sybil resistance becomes your problem.** Bare keys are free to generate,
  so absent an enrollment cost one party can hold every key in a ring and the
  anonymity set is a fiction. §I.2 is the answer, and it is mandatory rather
  than optional.
- **Discovery and rotation become your problem.** No jael to resolve keys or
  signal a breach.
- **Members must store a private key.** Generation, storage, backup. Azimuth
  was handling this invisibly, and it is the usual place such designs fail in
  practice. Losing the key means losing membership and re-enrolling under a
  new pseudonym.

### `%azimuth` mode remains available

Rooms that want ship-anchored membership keep it:

```hoon
+$  ring-source
  $%  [%keys keys=(set @uxpoint)]                  ::  default
      [%azimuth participants=(set [ship=@p =life])]
  ==
```

Verification is `verify:raw` in both cases; only key resolution differs. In
`%azimuth` mode, sign with `+sign-pinned` (§I.8), never upstream `+sign`.

## I.2 Enrollment — paying the Sybil bill

`%keys` mode is only as good as its admission control. The recommended
mechanism uses the primitive we already have.

**Anonymous vouching, rate-limited by linkage tag.** To enroll public key `K`:

1. An existing member signs a vouch payload `[%gk-vouch-0 room ring-id K]`
   against the current ring, on the dedicated scope
   `` `[room ring-id %vouch epoch] ``.
2. The room admits `K` once it holds **k distinct vouch tags** for it.
3. Because the vouch scope is per-epoch, each member can vouch at most once
   per epoch — the linkage tag collides on the second attempt and is rejected
   by exactly the same guard that prevents double-voting in `%tally`.

This is attractive because it needs no new cryptography, no gatekeeper, and
no identity disclosure: vouching is itself anonymous, so nobody learns who
sponsored whom.

**Its limits, which must be stated to operators.** A malicious member can
still add one key per epoch, so a coalition of `c` members grows at `c` keys
per epoch. Growth is *bounded and rate-limited*, not prevented. Raising `k`
raises the cost linearly. This buys time and makes takeover visible in the
membership graph; it does not make takeover impossible.

**Bootstrapping** is by operator fiat: the room's creator seeds the initial
ring. There is no way around this and no point pretending otherwise.

**Alternative anchors**, if a room wants stronger guarantees: require an
Azimuth-signed enrollment (proving a planet vouched for a key), a stake, or an
out-of-band invite. Note the interesting open question in §IV.3 about whether
a planet can vouch for a key *without recording which planet vouched for
which key* — that would recover Azimuth's scarcity while keeping the roster
opaque. I have not verified it is constructible with the primitives on hand.

## I.3 Data model

```hoon
::  a pinned ring version
+$  ring-id  @ud
+$  ring     $:  =ring-source
                 created=@da
                 active=?              ::  may new messages cite it?
             ==
::
::  a message's author is its linkage tag, never a ship
+$  tag      @uxpoint
+$  msg      $:  =ring-id              ::  which pinned ring signed this
                 seq=@ud               ::  per-room monotonic
                 what=@t
                 sig=raw-ring-signature
             ==
::
+$  room     [=gid name=@tas]
+$  rings    (map [=room =ring-id] ring)
+$  msg-jar  (jar room msg)
+$  banned   (set [=room =tag])
```

There is no `who=@p`. `%hut` today carries `msg = [who=@p what=@t]` and its
`on-poke` enforces `?> =(src.bol who.msg.act)` — "you may post only as
yourself". Deleting that check is the entire point; the host **must not**
consult `src.bol` for authorization anywhere in this design.

The UI renders `(need y.sig)` as a stable handle — a deterministic pet-name
derived from the tag.

**The signed payload must bind more than the text:**

```hoon
=/  message  [%gk-msg-0 room ring-id seq what]
```

Without this, a signature is replayable into another room or another position
in the log. `%tally` gets away with signing a bare `choice` only because its
link-scope is the poll id, which makes signatures non-transferable between
polls. Do not rely on that side effect; bind explicitly. The version tag
prevents cross-protocol reuse against the same ring — notably against the
vouch payloads of §I.2.

## I.4 Ring versions

A poll is short-lived with fixed membership, so `%tally` pins one ring and is
done. A chat room lives for months and its membership churns. Pinning the
whole ring into every message would cost O(n) storage per message on top of an
already O(n) signature.

Instead the room keeps a map of pinned rings and each message cites a
`ring-id`. A new ring is minted when:

1. Membership changes — enrollment, departure, removal.
2. The scope rotation interval elapses, if enabled.
3. *(`%azimuth` mode only)* any member's `life` changes.

Old rings stay in state so old messages remain verifiable, but are marked
`active=|` so new messages cannot cite them.

Note that case 3 vanishes under the `%keys` default. This is a concrete
simplification, not just an aesthetic one: it removes a whole class of
"signature mysteriously fails to verify" bug.

## I.5 Link-scope — the most consequential knob

| `link-scope` | pseudonym lifetime | consequence |
|---|---|---|
| `` `[room ring-id] `` | stable within a ring version | coherent conversation; stylometry risk accumulates |
| `` `[room ring-id epoch] `` | rotates on a timer | coherent within an epoch only |
| `~` | none — every message unlinkable | **no spam control and no moderation whatsoever** |

Recommend `` `[room ring-id epoch] `` with a per-room `epoch-duration`
defaulting to `~d1`, and `epoch-duration=0` meaning "never rotate" for rooms
that want durable handles.

Do **not** offer `~` without solving spam another way. The linkage tag is the
only abuse lever this design has; discarding it means one member can flood a
room with no possible recourse.

## I.6 Message lifecycle

**Post.** The client selects the room's active ring and next `seq`, builds the
payload, and signs with `+sign-keys` (or `+sign-pinned` in `%azimuth` mode).

**Accept.** The host checks, cheapest first, because `verify` is by far the
expensive step:

1. `ring-id` names an `active` ring for this room.
2. `seq` is the expected next value — replay and ordering.
3. `(need y.sig)` is not in `banned`.
4. The rate limit for this tag is not exceeded.
5. `verify-keys` against the pinned ring. [verified] round-trips, and rejects
   both a tampered message and a wrong scope.

Only then append and fan out.

**Receive.** Subscribers hold the same pinned rings and re-verify
independently; the host is trusted for ordering and availability, never for
soundness. Verification is expensive (§I.7), so verify lazily or on demand
rather than on every incoming fact.

## I.7 Scaling limits

[verified] A 3-participant `raw-ring-signature` jams to **170 bytes**, with
one scalar per participant in `s`. Signature size is therefore about
**32n + 74 bytes**:

| ring size | signature | per 1k messages |
|---|---|---|
| 5 | ~234 B | ~230 KB |
| 25 | ~874 B | ~850 KB |
| 50 | ~1.7 KB | ~1.7 MB |
| 100 | ~3.3 KB | ~3.3 MB |

Storage is not the binding constraint. Both signing and verification perform
O(n) ed25519 scalar multiplications, and **verification runs on every
receiving ship for every message**. A 50-member room means every member
performs roughly 50 scalar multiplications per message received.

The practical ceiling is on the order of **50 members**, and the
implementation should refuse to grow a ring past a configured cap rather than
degrading silently. This is inherent to AOS ring signatures — the anonymity
set *is* the cost. If large anonymous rooms are a goal, ring signatures are
the wrong primitive and the answer is a Merkle-membership scheme with
succinct proofs (§IV.3).

**Minimum ring size.** [verified] `sign:raw` requires at least 2 participants;
with one, `random-s-values` is `~` and `?> ?=(^ random-s-values)` at
`lib/ring.hoon:177` fails. This is pre-existing upstream behavior, not a 408k
regression. Enforce a floor well above the technical minimum — refuse posting
below ~5 members — and **surface the ring size in the UI**, because a user's
actual anonymity is `1/n` and they deserve to know `n`.

## I.8 Moderation

**Ban by linkage tag.** Cheap and effective within a scope. It does not
prevent the member from signing, and their tag changes at the next rotation.
Durable removal means minting a ring without their key.

**Removal is much less disclosing under `%keys`.** Removing an opaque
`@uxpoint` from a roster reveals that *a* key was removed, not *whose*. Under
`%azimuth` it reveals an identifiable ship, which is one more reason `%keys`
is the default.

**Scope rotation already covers most of the correlation risk.** Because
`link-scope` includes `ring-id`, any membership change mints a new ring, which
rotates *every* member's tag — [verified], a different scope yields a
different `y`. After a removal the entire old tag set retires at once, so no
observer can tell which old tag belonged to the removed key.

The residual attack is purely **sequential**: ban tag `y_j`, then remove key
`K`, and an observer correlates the two events. The mitigation is procedural,
not cryptographic:

- Never publish a tag ban and a roster removal in a correlatable window.
- Batch removals so no single one is individually attributable.
- Prefer silent tag-blocking within a scope over roster removal.

## I.9 On rate-limiting nullifiers

A recurring suggestion is to add nullifiers. **We already have one: the
linkage tag.** `y = [x]·H(scope)` is Semaphore's nullifier construction in
substance — deterministic in (secret, scope), hiding with respect to the key,
colliding exactly when the same key signs the same scope twice. There is
nothing to add at the primitive level, and §I.2's vouching scheme is a
rate-limiting nullifier in the literal sense.

Full RLN exists because Ethereum has no trusted sequencer, so rate limits must
be self-enforcing via key-slashing. **In a host-relay topology the host
already orders messages and can simply count per tag.** The machinery buys
nothing here. It becomes interesting only in a hostless broadcast variant.

If a rate limit without a trusted counter is ever needed, there is a ring-only
construction requiring no zk: use `k` parallel scopes per epoch,
`[room ring-id epoch i]` for `i` in `0..k-1`. A member gets `k` messages per
epoch and the `k+1`st forces a scope reuse, surfacing as a duplicate tag. The
cost is that those `k` tags are mutually unlinkable, so a member appears as up
to `k` distinct anons per epoch — dissolving conversation coherence and
weakening ban-by-tag. Not worth it while a host counter exists.

---

# Part II — The knot layer

Derived from `%gordien` / briar-patch (Dec 2022): a Tor-style mixnet passing
messages through a random number of hops in a whitelisted circle of comets
before emitting to a forum.

## II.1 Courier admission — the part that must not be open

**An open knot provides zero anonymity, and fails silently.** With `c`
colluding couriers out of `n`, roughly `c/n` of origins are attributed. If
admission is unrestricted, an adversary boots ten thousand comets and
`c/n → 1` while the system continues to look like it is working.

The knot needs *stronger* admission control than the ring, because the attack
surfaces are asymmetric:

| | ring layer | knot layer |
|---|---|---|
| to attack | must first be enrolled (§I.2) | just run comets — free, unlimited |
| exposure | private, per-room | public, shared service |
| failure mode | anonymity set smaller than believed | origin attribution, silent |

**Bound it by star sponsorship.** Comets are self-signed but sponsored, so
requiring couriers to descend from an approved star borrows Azimuth's scarcity
for the courier layer at no protocol cost. A star can still mint unlimited
comets, but a star is a named, scarce, accountable entity that can be dropped
from a policy wholesale. This converts unbounded anonymous Sybil into a small
set of parties who can be blamed.

**The two layers want opposite trust models.** This is the organizing insight
of the whole design:

- **Ring** — small, private, per-room. Opaque bare keys; Sybil resistance
  supplied locally at enrollment.
- **Knot** — large, public, shared. Globally-anchored scarcity; Azimuth
  sponsorship is the cheapest source of it.

Decentralization at the knot layer therefore comes from **choice among knots**
— several named operators, each publishing a signed roster and a sponsorship
policy, users selecting one or several — not from open membership. Running
your own knot stays possible; joining someone else's uninvited does not.

**Knots should be shared across rooms, not per-room.** Mixing quality comes
from total traffic volume, so cross-room traffic is a feature. A per-room knot
mixes worst exactly when the room is smallest, which is when its members need
it most.

## II.2 Roster distribution — publish, do not serve

`%gordien`'s `%gregaire` performed two distinct jobs, and they need different
answers:

- **Distribution** ("who do I send to?") leaks via the *query pattern*: a
  service asked for a courier per message observes who asks and when. A
  **published roster**, pulled once and cached, has no per-message query to
  observe. The leak disappears regardless of who maintains the list.
- **Admission** ("who may be a courier?") is untouched by publishing and is
  handled by §II.1.

Bootstrap from a seed roster baked into the courier pill, then gossip
courier-to-courier for freshness. Zero infrastructure and no trusted party. A
published roster is enumerable by an adversary, but courier compromise is
already the `c/n` term above, and a *secret* roster is strictly worse because
it requires a gatekeeper.

## II.3 Routing

**Relaying does not increase anonymity.** Ring membership bounds it at `1/n`
regardless of routing. What relaying does is *restore* the `1/n` the signature
already promises and that `src.bol` destroys. Worth building, but it is
leak-plugging, not an anonymity gain.

- **Ames signs every packet with the sending ship.** Hop 1 always knows the
  origin ship. This is irreducible at the transport layer — but see §II.4,
  where the origin *is* a disposable comet. What cannot be removed is that
  *some* identity is attached, not that it is a durable one.
- **Random path length does not protect the sender from hop 1.** It buys
  positional ambiguity for *middle* relays: with fixed-length paths a relay
  knows when it is first and therefore knows it is talking to the origin.
  With layered encryption a single honest relay already suffices — R1 learns
  "someone sent something" but not what or to which room; the host learns the
  content but not the origin; only R1 ∧ host colluding breaks a message.
  Random length is a refinement, not the mechanism.
- **Prefer batching over depth.** In a low-traffic room timing correlation is
  the practical attack. A relay that holds messages and forwards several on a
  timer defeats it directly, at a few seconds of latency — acceptable in chat.
  Long chains cost latency too and buy less. **Build mixing before depth.**

## II.4 Comet lifecycle

The origin ship should itself be a disposable comet, booted locally and
destroyed after use. Then hop 1 learns a comet with no link to the author's
planet, converting §II.3's residual leak from a protocol flaw into an
operational problem.

[verified] measurements in Appendix A establish this is practical:

- A minimal solid pill carrying the app is **9.0 MB** and boots a fake ship in
  **33.8 s**, versus 201 MB and 54.8 s for a stock pill.
- Real comets boot in **51–162 s** (n=3), network join included.
- Decomposed: **~34 s fixed (pill) + 17–128 s variable (mining + join)**.

**Mining dominates the variance, not the pill.** Two consequences: further
shrinking the pill has limited returns, and — because mining is pure local
computation with no network dependency — it is embarrassingly parallel and in
principle pre-computable.

**The design equation** worth writing down:

> pill boot time → pool replenishment rate → burn rate → anonymity half-life

Pill work therefore buys anonymity directly, not merely convenience. At a
~97 s mean, one machine mints roughly 35 comets/hour serially and far more in
parallel, which is ample for a small knot.

**A courier does not need the app.** It receives an opaque blob and forwards
it, so the baked-in agent is on the order of a hundred lines with no HTTP
interface. Build the courier pill **solid, not brass** — brass bootstraps by
compiling from source, which is the slow path.

## II.5 Ames exposes IP addresses

Underneath everything above: Ames is UDP over IP, so a comet booted on a home
connection sends packets from that home IP. [verified] a booting comet's very
first act is to resolve `zod.urbit.org` and peers and contact galaxy IPs. This
is the boot sequence, not a corner case.

The knot layer fixes *ship*-level linkage and does nothing whatever about
*network*-level linkage. Closing it requires Tor, a VPN, or rented
infrastructure — outside Urbit, and outside anything the protocol can offer.

**This must be stated in the UI wherever anonymity is claimed.** A design that
addresses ship identity while silently leaking IP is theatre, and users will
reasonably assume the stronger property unless told otherwise.

---

# Part III — Composition

## III.1 The interface

A posting client produces:

```
knot-payload = encrypt-to-host( [%gk-msg-0 room ring-id seq what sig] )
```

and hands it to a courier. Couriers see ciphertext and a next hop. The host
decrypts, verifies the ring signature, and appends.

The knot never inspects the ring layer; the ring layer never knows whether a
knot was used. **This is what allows the deployment tiers in §III.3 to share
one signature scheme**, and it is the property to protect in implementation
above all others.

## III.2 Failure matrix

| compromised | consequence |
|---|---|
| host alone | learns nothing beyond the log; cannot attribute authorship |
| host + first hop | that message's origin comet is attributed |
| host + first hop + comet↔operator link | full deanonymization of that message |
| `c` of `n` couriers | ~`c/n` of origins attributed, silently |
| one ring member's key | *all* of that member's past messages attributed retroactively |
| the knot roster's publisher | can partition users onto hostile couriers |
| network observer at the operator's IP | correlates regardless of every layer above |

The last two rows deserve more attention than they usually get: roster
publication is a real trust position even though distribution is not, and IP
correlation defeats every cryptographic measure in this document.

## III.3 Deployment tiers

The signature scheme is identical across all three, so the choice can be
deferred — **provided the poke path is built to accept a courier from the
start.** That is a small constraint to honor early and an expensive one to
retrofit.

1. **Trusted host.** Anonymous among peers, not to the host. Honest, cheap,
   genuinely useful for "anonymous feedback within a group I'm in" — provided
   the UI says so plainly.
2. **Member relay with batching.** Trust distributed among members; `c/n`
   applies.
3. **Comet knot.** Origin is a burner comet; §II applies in full.

---

# Part IV — Implementation

## IV.1 Testing strategy

[verified] fake ships and live ships cannot interoperate — `-F` disables real
networking, so fake ships find each other over local mDNS while real comets
resolve galaxy DNS. The two planes are disjoint. Testing therefore splits
three ways, and only the last is expensive:

- **Ring correctness** — fake ships, local, deterministic, free. Already
  working; `tests/lib/ring-ext.hoon` runs green.
- **Knot transport** — live, with comets and/or moons. Moons are *worse* than
  comets for real anonymity (a moon's traffic traces to its parent planet) but
  are fine as test couriers.
- **Integration** — needs 2–3 genuinely distinct planets, and only at the end.

**Moons cannot substitute for planets in a ring.** [verified] `clan:title`
returns `%earl` for moons, and a ring must exclude them for the same reason it
excludes comets: a planet can mint unlimited moons, so they sit on the wrong
side of the Sybil boundary. See Appendix C.

## IV.2 Build order

1. **Ring plumbing.** Fork `%hut`, replace `who=@p` with `[ring-id seq sig]`,
   one pinned ring per room, no rotation, trusted host, `%keys` mode. The ring
   lifecycle is where the design risk lives — get it working before any UI.
2. **Enrollment and epochs.** Vouching (§I.2), ring versioning, scope
   rotation.
3. **Moderation.** Tag blocklist, rate limiting, ring-size floor, and the UI
   that makes ring size and its consequences legible.
4. **Knot transport.** Courier pill, pool, roster, batching, relay.

Phases 1–2 hold the novel work. Phase 1 is small: `%hut` is a compact agent
and the ring machinery is proven working at 408k.

**Spike before phase 4:** test whether Vere accepts a pre-mined comet key via
`-G`/`-k`. If it does, comet boot becomes ~34 s and deterministic and pool
replenishment stops being a constraint at all. It is the highest-value unknown
in Part II.

## IV.3 Open decisions

1. **Ring size cap.** [open]
2. **Vouch threshold `k` and epoch length** for §I.2. [open]
3. **Mixed rooms** — may signed and anonymous messages coexist in one room?
   Friendlier, but a member who posts both ways in one scope links their tag
   to their identity. [open]
4. **Anonymous Azimuth-anchored enrollment** — can a planet vouch for a key
   without recording which planet vouched for which key? This would recover
   global scarcity while keeping the roster opaque, and would be the best of
   both worlds. Not verified constructible. [open]
5. **Succinct membership proofs.** A Merkle root plus zk inclusion proof would
   remove the ~50 member ceiling *and* make removals fully non-disclosing.
   There are no pairing, bn254, bls12, Groth16 or Plonk primitives anywhere in
   `zuse` or `base-dev` — checked. A verifier could in principle run under
   `base-dev/lib/wasm`, but interpreted pairing arithmetic without jets is far
   too slow for per-message verification. This is kernel-and-jets work; track
   it as the eventual answer to §I.7, not as a phase of this project. [open]

---

# Appendix A — Measured results

Run 2026-08-04, Vere 4.6, 408k (`[%zuse 408]`), single machine.

**`lib/ring-ext.hoon` test suite** — 10/10 passing via
`-test /=<desk>=/tests/lib/ring-ext`:

```
test-sign-verify-roundtrip          test-linkage-stable-within-scope
test-ring-has-three-members         test-linkage-differs-across-signers
test-rejects-wrong-scope            test-linkage-differs-across-scopes
test-rejects-tampered-message       test-derive-keypair-relation
test-no-scope-no-tag                test-any-member-can-sign
```

**Interactive validation** (the parts that scry and so cannot run under the
test harness):

- `+sign-pinned` produces a `ring-signature` accepted by **unmodified**
  upstream `verify:ring`, with `participants` returned unchanged and a
  tampered message rejected. Drop-in compatibility confirmed.
- Both `signer-not-in-ring` guards fire with named errors.
- A public key equals `scalarmult-base` of its private scalar, for a real
  ship's `+vein` seed — the relation `+derive-keypair` relies on.

**Pills and boot:**

| | minimal pill | stock `urbit-v4.6.pill` |
|---|---|---|
| size | 9.0 MB | 201 MB |
| build | 116 s | — |
| fake-ship boot | 33.8 s | 54.8 s |

Real comets from the minimal pill: **78.8 s, 162 s, 51 s**. All three came up
with the demo desks installed and serving HTTP.

**Signature size:** a 3-participant `raw-ring-signature` jams to 170 bytes;
`s` holds one scalar per participant.

**End-to-end anonymous vote**, two fake galaxies, `%tally` at 408k:

```
votes { [ p 0x3ee1.4c39.ecd5.382d…      ::  linkage tag, hex @uxpoint
          q [ p=%.y
              q [ ch0 3.480.667…
                  s ~[6.330…, 6.384…]   ::  two scalars = 2-member ring
                  y [~ 0x3ee1.4c39…] ] ] ] }
```

# Appendix B — What is *not* verified

Listed explicitly so nobody quotes this document beyond its evidence:

- **`+sign-pinned` across an actual breach.** Its mechanism is right — `+vein`
  and `+deed` both take `life` as a parameter, so it reads the key matching
  the pinned entry rather than the current one. But every test ship was at
  life 1, so the drift case itself is untested. This is the arm's entire
  reason to exist; **test it against a breached ship before relying on it.**
- Whether jael retains private keys for superseded lives indefinitely. If it
  does not, `+sign-pinned` fails loudly at signing time rather than
  mysteriously at verification — still an improvement, but a different
  guarantee.
- Whether Vere accepts a pre-mined comet key via `-G`/`-k` (§IV.2).
- Everything in Part II beyond the Appendix A measurements.
- The §I.2 vouching scheme, which is designed but not built.

# Appendix C — Upstream findings

**`%tally` already excludes comets and moons from rings.** `get-members` in
`app/tally.hoon` filters candidates with:

```hoon
?|  =(our.bol ship)
    ?=(?(%czar %king %duke) (clan:title ship))
==
```

[verified] `clan:title` returns `%czar`/`%king`/`%duke`/`%earl`/`%pawn` by
address width, so both comets (`%pawn`) and moons (`%earl`) are **silently
dropped from every ring**. Two comets sharing a `%squad` produce a one-member
ring, which then cannot sign at all.

This independently confirms §II.1's layering rule from the reference
implementation. It is not advice this document adds — it is a constraint
upstream already enforces, and it **fails closed**: a design that puts free
identities in a ring produces an unsignable ring rather than a fake anonymity
set. Preserve this behavior deliberately rather than rediscovering it.

**The 408k ring API differs from the widely-published example.** Two changes:
`@udpoint`/`@udscalar` became `@uxpoint`/`@uxscalar` (`+crub` → `+cric`,
suite C, commit `90109257fe`), and `+sign` now takes `anonymity-set=(set @p)`
rather than `members=(set [=ship =life])`, resolving lives itself via a
`%jael` `%lyfe` scry and skipping ships it cannot resolve (commit
`986d273b5f`, rabsef-bicrym, Mar 2022). The second is what motivates
`+sign-pinned`; the commit message flags the tradeoff explicitly — *"This is a
choice - happy to change it back the other way."*

See urbit/docs-examples#18 for the corresponding fix to the published example.
