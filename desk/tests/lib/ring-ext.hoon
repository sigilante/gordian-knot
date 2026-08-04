/+  *test, ring-ext
::  tests for /lib/ring-ext
::
::    Only the %keys path is unit-tested here: it is pure. +sign-pinned
::    reads jael (+vein, +deed) and so cannot run under the test harness;
::    it is validated interactively instead, see SPEC.md §13.
::
|%
++  eny  `@uvJ`0xbeef.f00d.1234.5678.9abc.def0
::
++  key
  |=  seed=@
  ^-  keypair:ring-ext
  (derive-keypair:ring-ext seed)
::
++  ring-of
  |=  ks=(list keypair:ring-ext)
  ^-  (set @uxpoint)
  (silt (turn ks |=(k=keypair:ring-ext public.k)))
::  a public key is the base point times the private scalar
::
++  test-derive-keypair-relation
  =/  k  (key 0xdead.beef)
  %+  expect-eq
    !>(`@uxpoint`public.k)
    !>(`@uxpoint`(scalarmult-base:ed:crypto private.k))
::  distinct seeds give distinct ring members
::
++  test-ring-has-three-members
  =/  r  (ring-of ~[(key 0xdead.beef) (key 0xcafe.babe) (key 0x1234.5678)])
  (expect-eq !>(3) !>(~(wyt in r)))
::  a signature verifies against the message and scope it was made on
::
++  test-sign-verify-roundtrip
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  sig  (sign-keys:ring-ext eny %hello `42 r a)
  (expect !>((verify-keys:ring-ext %hello `42 r sig)))
::  a signature does not verify against a different message
::
++  test-rejects-tampered-message
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  sig  (sign-keys:ring-ext eny %hello `42 r a)
  (expect !>(!(verify-keys:ring-ext %goodbye `42 r sig)))
::  a signature does not verify against a different linkage scope
::
++  test-rejects-wrong-scope
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  sig  (sign-keys:ring-ext eny %hello `42 r a)
  (expect !>(!(verify-keys:ring-ext %hello `43 r sig)))
::  one signer on one scope always yields the same linkage tag, whatever
::  the message. this is what makes rate limiting and double-action
::  detection possible.
::
++  test-linkage-stable-within-scope
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  one  (sign-keys:ring-ext eny %hello `42 r a)
  =/  two  (sign-keys:ring-ext eny %world `42 r a)
  (expect-eq !>(y.one) !>(y.two))
::  the same signer on a different scope yields an unrelated tag, so
::  pseudonyms cannot be correlated across scopes
::
++  test-linkage-differs-across-scopes
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  one  (sign-keys:ring-ext eny %hello `42 r a)
  =/  two  (sign-keys:ring-ext eny %hello `99 r a)
  (expect !>(!=(y.one y.two)))
::  different signers on the same scope yield different tags, so the
::  double-action guard does not collide between distinct members
::
++  test-linkage-differs-across-signers
  =/  a  (key 0xdead.beef)
  =/  b  (key 0xcafe.babe)
  =/  r  (ring-of ~[a b (key 0x1234.5678)])
  =/  one  (sign-keys:ring-ext eny %hello `42 r a)
  =/  two  (sign-keys:ring-ext eny %hello `42 r b)
  (expect !>(!=(y.one y.two)))
::  an unlinked signature carries no tag at all
::
++  test-no-scope-no-tag
  =/  a  (key 0xdead.beef)
  =/  r  (ring-of ~[a (key 0xcafe.babe) (key 0x1234.5678)])
  =/  sig  (sign-keys:ring-ext eny %hello ~ r a)
  (expect !>(?=(~ y.sig)))
::  every member of the ring can sign, not just the first
::
++  test-any-member-can-sign
  =/  c  (key 0x1234.5678)
  =/  r  (ring-of ~[(key 0xdead.beef) (key 0xcafe.babe) c])
  =/  sig  (sign-keys:ring-ext eny %hello `42 r c)
  (expect !>((verify-keys:ring-ext %hello `42 r sig)))
--
