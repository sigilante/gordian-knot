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

**One framing to fix before reading further**, because the document is easy to
read backwards. The target deployment is a credentialed but anonymous forum: a
host that already knows who is eligible, and members who must not be linkable
to what they say. Sybil resistance, ban durability and roster opacity all rest
on **blind credential issuance** (§I.2). The ring proves membership in the
issued set and does nothing else. This is a *credential-issuance scheme with a
ring signature as its presentation layer*, not a ring-signature scheme with
credentials bolted on.

---

## 0.1 Status and provenance

This document distinguishes three kinds of claim, and the distinction is
load-bearing — do not promote one to another when quoting it:

- **[verified]** — executed and observed on a 408k ship. Appendix A records
  what was run.
- **[designed]** — worked out but not built. Most of Parts II and III.
- **[open]** — a decision or unknown, listed in §IV.3.

Part I's `%keys` *signing and verification* path is `[verified]` at the library
level; `lib/ring-ext.hoon` in this repo has a passing test suite. The
enrollment scheme in §I.2 is `[designed]` — it is the load-bearing piece of
this document and none of it is built. Part II is `[designed]` apart from the
comet measurements in Appendix A.

---

## 0.2 Threat model

State this before anything else, because "anonymous chat" promises far more
than this system delivers.

**What it gives you.** A reader of the message log — including a subpoenaed
host, including a member who later leaks state — learns only that each message
was authored by *some* holder of a key in a known ring, plus a durable
per-room pseudonym linking that author's messages. Authorship is
information-theoretically hidden within the ring. There is no master key that
unmasks it later, because no such key exists.

With the knot layer, the host additionally does not learn which *machine*
delivered the message.

**Membership disclosure requires one party rather than `n+1`.** This is the
headline benefit of blind issuance (§I.2), and a larger win than the change in
what the host knows. Under a named Azimuth ring every member holds the roster,
so any *one* of `n` members can burn the whole membership by leaking state —
`n+1` parties each hold the entire secret. Under blind issuance a leaking
member discloses `n` opaque points and themselves. The map from roster keys to
people is not held anywhere, because it is never computed.

**What the host knows is the credential list, not the roster** — the set of
`@p` it issued to, which is not the same object as the set of keys that
enrolled. If everyone issued to enrolled, the two coincide in practice. If not,
the host over-counts the membership without knowing which entries are stale.
Assume the former when reasoning about disclosure; the difference favours the
member and should not be leaned on.

**Criteria leakage bounds all of the above.** Roster opacity is only as strong
as the secrecy of the eligibility *rule*. If eligibility is "planets sponsored
by ~marzod", the candidate set is reconstructible by anyone with an Azimuth
mirror, without the host's cooperation and without touching the roster. This is
operational, not cryptographic, and it is the cheapest way to lose §I.1's
property by accident.

**Admission is one-way.** The roster is append-only (§I.4) and no party can
identify which key belongs to whom, so a wrongly admitted member cannot be
removed — only muted, permanently and effectively (§I.8). This is an acceptable
trade given durable mutes, but it makes the eligibility check at issuance the
one point in the system where a mistake cannot be walked back.

**What it does not give you.**

- **Network-layer anonymity.** Ames is UDP over IP. See §II.5 — this is the
  single largest gap and it cannot be closed inside Urbit.
- **Traffic analysis resistance**, without cover traffic. Timing and volume
  correlate a pseudonym to a ship irrespective of signature soundness.
- **Anonymity in small rings.** A 2-member ring proves nearly nothing: the
  other member knows precisely who spoke. `1/n` is the ceiling and `n` is
  small.
- **Protection against key compromise.** The linkage tag is derived
  deterministically from the private key. An adversary who obtains a member's
  key can test it against every historical tag and retroactively attribute
  every message that member ever sent. Upstream's own comments say so. Ring
  signatures hide *which* member; they do not protect a member whose key is
  stolen.

**Stylometry is the primary residual risk**, named separately because it is no
longer one bullet among several. Pseudonyms are durable by construction
(§I.5), so a handle accumulates thousands of words against a candidate set
already bounded by the eligibility criteria. That is attributable from text
alone by anyone sufficiently motivated, and no part of this design resists it.

This is a deliberate trade, and should be presented as one: durable handles are
what make bans, standing, rate limits and coherent conversation possible at all
(§I.5, §I.8). Rotation would blunt stylometry and take moderation with it.

The implementation owes users an operational escape hatch — a way to burn a
handle voluntarily and start clean, accepting the loss of standing. Mechanically
that is a second issuance to the same `@p` (§I.2), which costs the host a
credential it cannot verify is going to the same person as the retiring handle,
and which wants the same batching discipline as the first. Treat it as a
deliberate, infrequent operation rather than a per-user button.

**Optional and worth documenting: the host may delete the issuance ledger.**
Once the enrollment window closes, deleting the list of who was issued to
leaves no party anywhere holding any part of the mapping. This is strictly
stronger than trusting the host not to disclose, and unlike a promise it
survives a subpoena. The cost is real: no late joiners, no re-credentialing a
lost key, and no escape hatch above. A deliberate end-of-enrollment act, never
a default. See §IV.3.

The honest one-line summary: *unlinkable authorship among a small, bounded set
of peers, against an adversary who reads the log and the network but does not
hold a member key, does not run the majority of couriers, and cannot do
stylometry.*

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
- **Moderation discloses nothing.** The roster never shrinks (§I.4) and
  enforcement is by linkage tag (§I.8), so banning touches no roster entry and
  reveals no point, opaque or otherwise. Under `%azimuth` the corresponding
  operation names a ship.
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
  practice. Losing the key means losing membership; recovering it means asking
  the host for a second credential (§I.2), which it may refuse and which it
  cannot offer at all once the issuance ledger is deleted (§0.2).

### `%azimuth` mode remains available

Rooms that want ship-anchored membership keep it:

```hoon
+$  ring-source
  $%  [%keys keys=(set @uxpoint)]                  ::  default
      [%azimuth participants=(set [ship=@p =life])]
  ==
```

This is the *signing* view — what gets handed to the crypto for one message.
The room stores the same membership as an ordered, append-only `roster` (§I.3)
and derives this set from a prefix of it; the ordering exists so that a pinned
ring version can be a length rather than a copy (§I.4).

Verification is `verify:raw` in both cases; only key resolution differs. In
`%azimuth` mode, sign with `+sign-pinned`, never upstream `+sign` — see
Appendix B for what about it is and is not verified.

## I.2 Enrollment — blind credential issuance

`%keys` mode is only as good as its admission control, and this deployment has
a party responsible for admission. The host already assembles the eligible set
out of band — that is what "credentialed but anonymous" means. The one thing it
must not learn is *which roster key belongs to which eligible party*.

That is a blind signature, and it needs no zero-knowledge machinery.

**Issuance.** To enroll:

1. The host assembles the credentialed list of `@p`.
2. The member generates a **fresh** keypair and submits the blinded public key.
3. The host checks the requester is on the list and has not been issued to,
   signs the blinded value, and returns it.
4. The member unblinds, and now holds a host signature over `K` that the host
   cannot link to any issuance session.
5. The member presents `[K, sig]` over the knot. The host verifies its own
   signature and appends `K` to the roster.

Note the asymmetry between steps 2 and 5, which is the whole construction: the
issuance request **is** attributed — it must come from the member's own ship,
and `src.bol` is exactly the right thing to check there — while presentation
must not be. This is the one place in the design where the host authenticates a
ship, and it is deliberate.

The host ends holding two sets it cannot join: the patps it issued to, and the
keys in the roster. The mapping between them is not deleted — it is never
computed. Blinding is hiding with respect to the signer.

**Sybil resistance is the issuance ledger.** One credential per patp, tracked
by patp. The host knows exactly *who* it issued to and does not know *what* it
issued. Scarcity is inherited from whatever the eligibility criteria are
anchored in, and no coalition of members can manufacture more of it, because
members issue nothing.

### Constraints, all normative

- **Issue in batches.** Signing for one party and then observing one key appear
  shortly afterwards rejoins by timing exactly what the mathematics separated.
  The anonymity set of an issuance is its batch, not the roster.
- **Serialize issuance sessions.** Blind Schnorr is vulnerable to the ROS
  attack under many concurrent sessions. Serializing defeats it, and batching
  wants serialization anyway.
- **Presentation must not originate from the member's planet.** Step 5 above
  otherwise hands the host the linkage that steps 2–4 spent effort removing.
  This makes the knot layer load-bearing at enrollment rather than an optional
  later phase — see §IV.2, where it moves the knot forward in the build order,
  and §III.3, where it constrains what deployment tier 1 may honestly claim.

### Primitives

Blind RSA would need machinery absent from `zuse`. **Blind Schnorr over
ed25519** needs only ed25519 scalar multiplication and scalar arithmetic mod
`L`, both already present and exercised: `+derive-keypair` in
`lib/ring-ext.hoon` uses `scalarmult-base:ed:crypto`, and `++raw` in
`lib/ring.hoon` performs both throughout its challenge chain. No new jets are
required. [designed] — the construction is not built, and Appendix B says so.

**Bootstrapping** is by operator fiat: the room's creator defines the
eligibility criteria and is the first issuer. Nothing inside the system can
derive either. There is no way around this and no point pretending otherwise.

### Roster keys must be freshly generated

Stated explicitly because the failure mode is invisible in the data model. If
the roster holds members' **Azimuth network keys**, discarding the patps
accomplishes nothing: those points are publicly resolvable, so anyone with an
Azimuth mirror builds the reverse map and enumerates the membership at leisure.
The roster looks opaque and is not.

Only keypairs generated fresh for this purpose, with no relationship to any
ship, deliver the property §I.1 claims. The client must generate rather than
reuse, and a host implementation should reject any submitted key it can resolve
to a point on Azimuth.

## I.3 Data model

```hoon
::  the roster is append-only and ordered; a ring version is a prefix of it
+$  roster   $%  [%keys keys=(list @uxpoint)]                  ::  default
                 [%azimuth participants=(list [ship=@p =life])]
             ==
::
::  a pinned ring version is a prefix length, not a copy of the set
::  (%keys mode; see §I.4 for why %azimuth cannot do this)
+$  ring-id  @ud
+$  ring     $:  size=@ud              ::  the first `size` roster entries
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
+$  rosters  (map room roster)
+$  rings    (map [=room =ring-id] ring)
+$  msg-jar  (jar room msg)
+$  banned   (set [=room =tag])
```

There is no `who=@p`. `%hut` today carries `msg = [who=@p what=@t]` and its
`on-poke` enforces `?> =(src.bol who.msg.act)` — "you may post only as
yourself". Deleting that check is the entire point; the host **must not**
consult `src.bol` anywhere in the message path. The single exception is the
issuance request in §I.2, which is authenticated by ship on purpose; that is
the boundary, and nothing downstream of it may look at `src.bol` again.

The UI renders `(need y.sig)` as a handle — a deterministic pet-name derived
from the tag. Under §I.5 that handle is durable for the life of the room, so it
is a name in the ordinary sense and should be presented as one.

**The signed payload must bind more than the text:**

```hoon
=/  message  [%gk-msg-0 room ring-id seq what]
```

Without this, a signature is replayable into another room or another position
in the log. `%tally` gets away with signing a bare `choice` only because its
link-scope is the poll id, which makes signatures non-transferable between
polls. Do not rely on that side effect; bind explicitly. The version tag
prevents cross-protocol reuse of a signature against the same ring, which
matters the moment the ring is asked to sign anything besides message text.

## I.4 Ring versions — the roster is append-only

A poll is short-lived with fixed membership, so `%tally` pins one ring and is
done. A chat room lives for months and its membership grows. Pinning the whole
ring into every message would cost O(n) storage per message on top of an
already O(n) signature, so the room keeps pinned ring versions and each message
cites a `ring-id`.

**The roster only ever grows.** A new ring version is minted on enrollment, and
on nothing else:

1. Membership grows — a credential is presented and a key appended.
2. *(`%azimuth` mode only)* any member's `life` changes.

Case 2 vanishes under the `%keys` default. This is a concrete simplification,
not an aesthetic one: it removes a whole class of "signature mysteriously fails
to verify" bug.

**There is no removal.** Departure is a key that goes quiet, which is
indistinguishable from a member who stopped posting. This is strictly better
than removal on every axis that matters:

- A departed member's key keeps padding everyone else's anonymity set
  indefinitely. Under a shrinking roster, every departure costs every remaining
  member a unit of protection at exactly the moment nothing was gained.
- Nothing ever shrinks a durable handle's anonymity set, which is what lets
  §I.5 dispense with rotation entirely.
- The sequential correlation attack that removal invites — ban a tag, then
  remove a key, and let an observer pair the two events — has no premise here,
  so it needs no procedural mitigation and gets none.

Removal was in any case not constructible here: minting a ring without the
offender's key requires knowing which key produced the offending tag, and under
blind issuance no party holds that mapping (§I.8).

**A `ring-id` is therefore an index into an append-only vector, not a pointer
to an independent set.** Verification still needs the roster *as it stood when
the message was signed* — signatures carry one scalar per participant — but
that roster is now a prefix, so a pinned ring is a length rather than a copy.
"Old rings stay in state" costs nothing. The ordered `roster` in §I.3 exists
for exactly this reason; the set handed to `verify-keys` is
`(sy (scag size.ring keys.roster))`.

This representation is `%keys`-only. A `life` change mutates a roster entry
rather than appending one, so in `%azimuth` mode the roster is not append-only
and a pinned version must carry its `[ship life]` set outright. One more cost
of that mode, and one more reason `%keys` is the default.

**Keep the `active` restriction, with new semantics:** only the newest
`ring-id` may be cited by new messages. Without it a member can sign against a
short early prefix and post with a far smaller anonymity set than the room
believes it is providing — and the room cannot tell the difference by
inspection.

**Anonymity in the UI becomes honest and simple.** The number to show is the
current roster size. It never decreases, and no member has to reason about the
intersection of successive rings to know what they are actually protected by.

## I.5 Link-scope — durable handles

**`link-scope` is `` `[room] ``.** One handle per member per room, for the life
of the room. No epochs, no rotation.

This is not a knob, though it looks like one. Rotating the scope on a timer is
the obvious alternative and it loses, because rotation and moderation are in
direct conflict.

**Ban-by-tag is the only enforcement mechanism that exists.** Roster removal
was presented as the durable escalation behind it, and is not constructible
(§I.4, §I.8). So tag-banning is not the first rung of a ladder — it is the
only rung.

**Rotation therefore caps every ban at one epoch.** At `~d1` a
permanent-looking ban is a one-day mute. Strike counts, rate limits and any
notion of standing reset on the same timer, and a member who wants to evade all
of it need only wait.

**No patch exists**, because a reputation handle and a deanonymization handle
are the same object. Carrying a second stable "ban tag" alongside a rotating
message tag attaches a permanent linker to every message — losing rotation's
benefit entirely while appearing to keep it.

Consequences of durable handles, taken deliberately:

- Bans are permanent by construction. The blocklist is one set lookup and
  never expires.
- Strike counts, rate limits and standing accumulate against a stable tag.
- Conversation is coherent — the difference between a forum and an imageboard,
  and the reason the target deployment wants this system at all.
- A banned member is muted, not expelled. They keep their key, stay in the
  roster, and go on padding everyone else's anonymity set (§I.4).
- Stylometry becomes the primary residual risk (§0.2). This is the price, it
  is not small, and it should be stated to users rather than discovered by
  them.

`ring-id` is deliberately **not** in the scope. Coupling them is a natural
mistake, since every message cites one — but `+sign` takes ring and scope
independently, there is no protocol reason to bind them, and under §I.4 there
is no rotation trigger left to bind to.

`~` (no scope at all) remains forbidden. The linkage tag is the only abuse
lever this design has; discarding it means one member can flood a room with no
possible recourse.

## I.6 Message lifecycle

**Enroll.** Once, before any of the below: obtain a blind credential and
present it over the knot (§I.2). Everything downstream assumes the roster key
arrived this way.

**Post.** The client takes the room's newest ring and next `seq`, builds the
payload, and signs with `+sign-keys` (or `+sign-pinned` in `%azimuth` mode) on
scope `` `[room] ``.

**Accept.** The host checks, cheapest first, because `verify` is by far the
expensive step:

1. `ring-id` names the room's newest ring, which is the only `active` one
   (§I.4).
2. `seq` is the expected next value — replay and ordering.
3. `(need y.sig)` is not in `banned` — a permanent check, not a windowed one.
4. The rate limit for this tag is not exceeded.
5. `verify-keys` against the pinned prefix. [verified] round-trips, and rejects
   both a tampered message and a wrong scope.

Only then append and fan out. The host's eager verification at step 5 is the
accept gate and is not optional.

**Receive.** Subscribers hold the same pinned rings and re-verify
independently; the host is trusted for ordering and availability, never for
soundness. Client verification is **lazy by default** and this is normative,
not a hint: verify on read, cache the result by message id, and spot-check the
backlog in the background. A client that verifies only what a human actually
reads does a small fraction of the work described in §I.7.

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

**The ~50 ceiling is asserted, not measured, and should be resolved by
measurement.** Appendix A benchmarks signature size and boot times; there is no
verification benchmark anywhere in this document. Run `verify-keys` at
n = 50, 100, 200 and 500 on the existing rig. `scalarmult` is jetted, so the
open question is how much Hoon-level loop overhead sits on top of the jetted
arithmetic — and if n=200 verifies acceptably, the anonymity set quadruples for
free. Until that number exists, treat 50 as a placeholder and cap the roster at
a configured value rather than degrading silently.

**Lazy client verification is the other half of the budget** and is specified
in §I.6: the host verifies eagerly because it is the accept gate, clients
verify on read and cache by message id. The per-message cost above is a
worst-case that a sensible client rarely pays in full.

**Batch verification is not available.** AOS is a sequential hash chain, so
there is nothing to combine within a single signature, and Urbit's event loop
offers no parallelism across them. Do not plan around it.

This is inherent to AOS ring signatures — the anonymity set *is* the cost. If
large anonymous rooms are a goal, ring signatures are the wrong primitive and
the answer is a succinct membership proof (§IV.3).

### On composing rings for larger groups — don't

Recorded because it is the obvious idea and it is worse than it looks.
Partitioning `N` members into subrings of 50 does not merely fail to deliver
`1/N` anonymity; the partition itself discloses a bucketing of the population.

Resampling a fresh subring per message is worse still. The linkage tag tells an
adversary precisely which messages to intersect, and each subsequent 50-of-500
sample retains roughly 10% of the surviving candidates — three messages are
enough. If this is ever attempted, the partition **must** be derived
deterministically from the scope so that it cannot be resampled.

The interaction that makes it a non-starter here: partitioning turns stylometry
from a nuisance into a full deanonymization, because linking an author across
two partitions leaves on the order of five candidates. Durable handles (§I.5)
make stylometric linkage easier, not harder. The two changes do not compose.

**Minimum ring size.** [verified] `sign:raw` requires at least 2 participants;
with one, `random-s-values` is `~` and `?> ?=(^ random-s-values)` at
`lib/ring.hoon:177` fails. This is pre-existing upstream behavior, not a 408k
regression. Enforce a floor well above the technical minimum — refuse posting
below ~5 members — and **surface the ring size in the UI**, because a user's
actual anonymity is `1/n` and they deserve to know `n`.

## I.8 Moderation

**Ban by linkage tag is permanent, and is the entire mechanism.** Not a
cooldown, not a first step, not one option among several. Because `link-scope`
is `` `[room] `` (§I.5), a tag is a member's handle for the life of the room:
adding it to `banned` mutes that member permanently, at the cost of one set
insertion. The same stability makes strike counts, rate limits and standing
meaningful, since they accumulate against something that does not reset.

The banned member is muted, not expelled. They keep their key, remain in the
roster, and go on padding everyone else's anonymity set (§I.4). This is a
feature: enforcement costs the room's anonymity nothing.

**Roster removal does not exist, and could not.** Minting a ring without the
offender's key requires knowing which key produced the offending tag — and
under blind issuance no party holds that mapping. Not the host, which never
learned it (§I.2); not the members, who see only opaque points. Asking members
to prove which tags are theirs would identify the offender by non-response and
burn the property for everyone at once. Whatever else moderation does here, it
does not touch the roster.

**Ban evasion is the one live risk**, and it is answered entirely at the
credential layer. A muted member can re-enroll under a fresh key only if
someone issues them a second credential — so bans are durable exactly because
issuance is host-gated and one-per-patp (§I.2). Under member-driven admission —
anonymous vouching, say — they would not be: a friend could vouch you straight
back in, anonymously, and the room could not even tell it had happened. Peer
admission and durable moderation are not compatible, which is a second reason
admission rests on the host rather than on members.

The residual is a host that issues carelessly, or an eligibility criterion that
lets one person hold several patps. Both are operational, both sit at the same
single point identified in §0.2, and neither has a cryptographic remedy in this
design. The eventual one is named in §IV.3: blocklistable anonymous
credentials.

## I.9 On rate-limiting nullifiers

A recurring suggestion is to add nullifiers. **We already have one: the
linkage tag.** `y = [x]·H(scope)` is Semaphore's nullifier construction in
substance — deterministic in (secret, scope), hiding with respect to the key,
colliding exactly when the same key signs the same scope twice. There is
nothing to add at the primitive level.

Full RLN exists because Ethereum has no trusted sequencer, so rate limits must
be self-enforcing via key-slashing. **In a host-relay topology the host
already orders messages and can simply count per tag.** The machinery buys
nothing here. It becomes interesting only in a hostless broadcast variant.

If a rate limit without a trusted counter is ever needed, there is a ring-only
construction requiring no zk: use `k` parallel scopes per period,
`[room period i]` for `i` in `0..k-1`. A member gets `k` messages per period
and the `k+1`st forces a scope reuse, surfacing as a duplicate tag. The costs
are that those `k` tags are mutually unlinkable, so a member appears as up to
`k` distinct anons per period, and that it reintroduces the rotating scope
§I.5 removed — dissolving conversation coherence and capping every ban at one
period. Not worth it while a host counter exists.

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
| to attack | must first be issued a credential (§I.2) | just run comets — free, unlimited |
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
  supplied locally by the issuing host (§I.2).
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
| host alone | learns the log and the credential list; cannot join them, cannot attribute authorship |
| host observing presentation origin | joins them for whoever presented from their own planet — see §I.2, §III.3 tier 1 |
| any one member leaking room state | discloses `n` opaque points and themselves; the membership survives |
| host + first hop | that message's origin comet is attributed |
| host + first hop + comet↔operator link | full deanonymization of that message |
| `c` of `n` couriers | ~`c/n` of origins attributed, silently |
| one ring member's key | *all* of that member's past messages attributed retroactively |
| enough text from one durable handle | attributable by stylometry against the eligible set, by anyone (§0.2) |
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

Note that enrollment does not defer the same way. Credential presentation must
not originate from the member's planet (§I.2), so tier 1 does not deliver
roster opacity against the host even though it delivers everything else.

1. **Trusted host.** Anonymous among peers, not to the host. Honest, cheap,
   genuinely useful for "anonymous feedback within a group I'm in" — provided
   the UI says plainly that the host can link credential to key by observing
   where presentation came from, and therefore that the roster is opaque to
   everyone *except* the host at this tier.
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
   append-only roster with prefix-pinned ring versions, trusted host, `%keys`
   mode, scope `` `[room] ``. The ring lifecycle is where the design risk
   lives — get it working before any UI. Ring versioning is now bookkeeping
   over a growing list, which is why it folds in here rather than into a phase
   of its own.
2. **Blind credential issuance.** §I.2 end to end: blind Schnorr over ed25519,
   the issuance ledger, batching and serialization, presentation and roster
   append. This is the novel work and the thing the rest of the design rests
   on.
3. **Moderation.** Tag blocklist, rate limiting, ring-size floor, and the UI
   that makes ring size and its consequences legible.
4. **Knot transport.** Courier pill, pool, roster, batching, relay.

Phases 1–2 hold the novel work. Phase 1 is small: `%hut` is a compact agent
and the ring machinery is proven working at 408k.

**The knot cannot stay strictly last.** It is listed as phase 4 and framed in
§III.3 as a tier-3 luxury, but credential presentation must not come from the
member's planet, so *some* unattributable path — full knot, or a stopgap relay
— is required for the security of enrollment itself. Either build the courier
path far enough to carry presentation by phase 2, or ship tier 1 with the UI
disclosure in §III.3 and no pretence of roster opacity against the host.

**Spike before phase 4:** test whether Vere accepts a pre-mined comet key via
`-G`/`-k`. If it does, comet boot becomes ~34 s and deterministic and pool
replenishment stops being a constraint at all. It is the highest-value unknown
in Part II.

## IV.3 Open decisions

1. **Ring size cap.** [open] — resolve by measurement, not assumption. The
   benchmark to run is specified in §I.7.
2. **Mixed rooms** — may signed and anonymous messages coexist in one room?
   Friendlier, but a member who posts both ways links their tag to their
   identity, and under durable handles (§I.5) that linkage is permanent rather
   than bounded by an epoch. That argues for forbidding it. [open]
3. **Decentralized issuance** — §I.2 rests on a single host holding the
   eligibility list. Blind issuance already recovers Azimuth-style scarcity
   while keeping the roster opaque, which was the substance of the old open
   question here; the residual is whether issuance can be split across several
   issuers (threshold, or `k`-of-`m` independent credentials) so that no one
   party is the single point identified in §0.2. [open]
4. **Succinct membership proofs.** [open] Would remove the ~50 member ceiling.
   The right target is *not* pairing-based zk-SNARKs: there are no pairing,
   bn254, bls12, Groth16 or Plonk primitives anywhere in `zuse` or `base-dev`
   — checked — and interpreted pairing arithmetic under `base-dev/lib/wasm` is
   far too slow for per-message verification.

   The relevant family is **one-out-of-many proofs** in the Groth–Kohlweiss
   line, specifically **Triptych** (Monero Research Lab, built for exactly this
   problem): plain ed25519, no pairing curve, no trusted setup, log-size
   proofs, and a key image that is our linkage tag under another name.
   Verification stays O(n) group operations but collapses into a single
   multi-exponentiation rather than `n` independent scalar multiplications.

   The Hoon-side ask is therefore roughly **one `multiexp` jet**, not a pairing
   library. That is a very different conversation with kernel maintainers, and
   this item should be reframed around it before being filed as permanently
   blocked.
5. **Blocklistable anonymous credentials** (BLAC and successors) — proving one
   is *not* on a blocklist without revealing which member one is. This is the
   eventual answer to ban evasion (§I.8) without a gatekeeper, and would remove
   the last structural reason the host must exist. Out of reach for the same
   reasons as #4, but it is the correct primitive and worth naming so it is not
   reinvented badly. [open]
6. **Issuance-ledger deletion at enrollment close** (§0.2) — whether to specify
   it, and what it costs operationally. It is the strongest available
   disclosure guarantee and it forecloses late joiners, lost-key recovery and
   the handle-burning escape hatch. [open]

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
- **The §I.2 blind issuance scheme**, which is designed but not built. The
  claim that blind Schnorr needs no primitives beyond those `++raw` and
  `ed:crypto` already expose is a reading of the code, not a working
  implementation.
- **Verification cost at any ring size.** There is no `verify-keys` benchmark
  in Appendix A or anywhere else, so the ~50 member ceiling in §I.7 is an
  estimate from the O(n) structure and nothing more. This is the cheapest
  unknown in Part I to close.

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
