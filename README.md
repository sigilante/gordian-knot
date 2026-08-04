# gordian-knot

Ring-signed anonymous chat over a comet mixnet, for Urbit.

Two independent protocols meeting at a narrow interface: a **ring layer** that
proves a message came from a group member without revealing which, and a
**knot layer** that carries it through disposable comets so the recipient never
learns which machine sent it. The knot carries an opaque blob and learns
nothing; the ring signature inside it is self-authenticating.

Read **[SPEC.md](SPEC.md)** first — particularly §0.2 (threat model) and
§II.5, which describes a limitation no amount of cryptography here can fix.

## Status

Early. The spec is complete enough to build against; `lib/ring-ext.hoon` is
implemented and tested; the agent is not written yet.

The spec marks every claim as **[verified]**, **[designed]** or **[open]**.
Appendix B lists explicitly what has *not* been verified. Please preserve that
discipline when editing — the distinctions are load-bearing.

## Layout

```
SPEC.md              the design
desk/lib/ring-ext.hoon    pinned-ring and bare-key extensions to /lib/ring
desk/tests/lib/ring-ext.hoon
desk/sys.kelvin      [%zuse 408] …
```

Piers, pills and vendored dependencies deliberately live outside this repo.
The pill is a 9 MB build artifact reproducible in ~2 minutes; see SPEC.md
Appendix A.

## `lib/ring-ext.hoon`

Two signing entry points that upstream `/lib/ring` does not provide. Both are
thin wrappers over its `+raw` and `+detail` cores — **no upstream arm is
modified or copied**, so this stays compatible and is a candidate to send
upstream once validated in anger.

- **`+sign-keys` / `+verify-keys`** — ring signatures over a bare
  `(set @uxpoint)` with no Azimuth dependency at all. Pure; performs no
  scries. This is the default identity mode, because a bare-key ring does not
  disclose its own membership the way a `(set [ship life])` ring does.
- **`+sign-pinned`** — signs against a ring pinned as `[ship life]` pairs,
  using the key for the *pinned* life rather than the current one. Upstream
  `+sign` re-resolves lives at signing time, so a breach between pinning and
  signing produces a signature over a different key set than the verifier
  reconstructs. Output is accepted by unmodified `verify:ring`.
- **`+derive-keypair`** — deterministic bare keypair from a seed.

### Building

The desk needs upstream `lib/ring.hoon` and `sur/ring.hoon` alongside these
files. Copy them from a 408k ship's `%base` desk:

```
|mount %base
cp <pier>/base/lib/ring.hoon  <pier>/<desk>/lib/
cp <pier>/base/sur/ring.hoon  <pier>/<desk>/sur/
```

They are byte-identical to `urbit/urbit` `pkg/base-dev` at `f97ab707f3`. Tests
additionally need `lib/test.hoon` from the same place.

### Testing

```
|commit %<desk>
-test /=<desk>=/tests/lib/ring-ext
```

10/10 passing as of 2026-08-04 on Vere 4.6 at `[%zuse 408]`. The suite covers
the `%keys` path only, which is pure; `+sign-pinned` reads jael and is
validated interactively instead (SPEC.md Appendix A).

## Related

- [urbit/docs-examples#18](https://github.com/urbit/docs-examples/pull/18) —
  bumps `%tally`, `%squad` and `%hut` to 408k, including the `+sign` call-site
  change that motivated `+sign-pinned`.
