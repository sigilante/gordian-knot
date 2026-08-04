/-  *ring
/+  rng=ring
::  /lib/ring-ext: pinned-ring and bare-key extensions to /lib/ring
::
::    Two signing entry points that upstream /lib/ring does not provide.
::    Both are thin wrappers over its +raw and +detail cores; no upstream
::    arm is modified or copied.
::
::    +sign-pinned  signs against a ring pinned as [ship life] pairs, using
::                  the key for the *pinned* life rather than the current
::                  one. Upstream +sign re-resolves every life at signing
::                  time, so a breach between pinning and signing yields a
::                  signature over a different key set than the verifier
::                  will reconstruct, and verification fails with no useful
::                  diagnostic. This fails loudly at signing time instead,
::                  or succeeds.
::
::    +sign-keys    signs against a bare (set @uxpoint) with no Azimuth
::                  dependency whatsoever, for rings whose membership is
::                  not Urbit ships. Pure: performs no scries.
::
|%
::  +keypair: a bare signing identity, independent of Azimuth
::
+$  keypair  [public=@uxpoint private=@uxscalar]
::  +hash-message: message digest, matching upstream +sign
::
++  hash-message
  |=  message=*
  ^-  @
  (shaz (jam message))
::  +hash-scope: linkage scope digest, matching upstream +sign
::
++  hash-scope
  |=  link-scope=(unit *)
  ^-  (unit @)
  (bind link-scope |=(a=* (shaz (jam a))))
::  +derive-keypair: deterministic bare keypair from a seed
::
::    The public key is the base point multiplied by the private scalar,
::    which is the same relation upstream relies on between a ship's
::    +vein seed and the auth key in its deed.
::
++  derive-keypair
  |=  seed=@I
  ^-  keypair
  =/  private=@uxscalar  (seed-to-private-key-scalar:detail:rng seed)
  [(scalarmult-base:ed:crypto private) private]
::  +sign-keys: ring-sign with a bare key set
::
++  sign-keys
  |=  $:  eny=@uvJ
      ::
          message=*
          link-scope=(unit *)
          keys=(set @uxpoint)
          =keypair
      ==
  ^-  raw-ring-signature
  ~|  %ring-ext-signer-not-in-ring
  ?>  (~(has in keys) public.keypair)
  %-  sign:raw:rng  :*
    (hash-message message)
    (hash-scope link-scope)
    keys
    public.keypair
    private.keypair
    eny
  ==
::  +verify-keys: verify against a bare key set
::
++  verify-keys
  |=  $:  message=*
          link-scope=(unit *)
          keys=(set @uxpoint)
          signature=raw-ring-signature
      ==
  ^-  ?
  %-  verify:raw:rng  :*
    (hash-message message)
    (hash-scope link-scope)
    keys
    signature
  ==
::  +sign-pinned: ring-sign against a pinned [ship life] ring
::
::    Produces a +ring-signature verifiable by upstream +verify:ring with
::    no changes, so this is drop-in for existing consumers such as %tally.
::
++  sign-pinned
  |=  $:  our=@p
          now=@da
          eny=@uvJ
      ::
          message=*
          link-scope=(unit *)
          participants=(set [ship=@p =life])
      ==
  ^-  ring-signature
  ::  locate our own pinned entry; the ring is fixed, so we must already
  ::  be in it and must appear exactly once
  ::
  =/  ours=(list [ship=@p =life])
    (skim ~(tap in participants) |=([s=@p *] =(s our)))
  ~|  %ring-ext-signer-not-in-pinned-ring
  ?>  ?=([* ~] ours)
  =/  our-life=life  life.i.ours
  ::  every public key comes from the pinned life, never the current one
  ::
  =/  keys=(set @uxpoint)
    %^  build-verifying-participants:detail:rng  our  now
    ~(tap in participants)
  =/  public-key=@uxpoint
    (ship-life-to-pubid:detail:rng our now our our-life)
  ::  and so does our private key: +vein is keyed by life, so this is the
  ::  key that actually corresponds to our entry in the ring
  ::
  =/  secret-ring=ring
    .^(ring %j /(scot %p our)/vein/(scot %da now)/(scot %ud our-life))
  =/  secret-auth-seed=@
    +:(get-private-key-from-ring:detail:rng secret-ring)
  ::
  :-  participants
  :-  link-scope
  %-  sign:raw:rng  :*
    (hash-message message)
    (hash-scope link-scope)
    keys
    public-key
    (seed-to-private-key-scalar:detail:rng secret-auth-seed)
    eny
  ==
--
