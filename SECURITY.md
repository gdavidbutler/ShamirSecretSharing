# Security Policy

## Reporting

Report a security issue privately through GitHub's advisory form:
https://github.com/gdavidbutler/ShamirSecretSharing/security/advisories/new

Do not open a public issue for a security problem. The report is visible
only to the reporter and the repository owner until a fix is published.

## Threat model and known limitations

### Cache-timing side channel in `sss()`

The core interpolation in `sss.c` uses data-dependent lookups into a 64 KB
Conway multiplication table (`Cmt[256][256]`). The table is far larger than
typical L1 data caches, so the cache-line access pattern during sharing is a
function of the secret bytes and of the code points. An adversary
co-resident on the CPU (SMT sibling, same-host VM, JavaScript sandbox, etc.)
can recover secret bytes, and code points the caller holds secret, through
cache-timing measurement. This is the same class of attack used to
break early table-based AES implementations.

Recovery from shares leaks the share bytes and the code points (not the
reconstructed secret) through the same channel; the share bytes are usually
less sensitive because shares are already shared material, but code points
the caller holds secret are not.

Mitigations for callers:

- Isolate the code that handles secrets from untrusted co-tenants
  (dedicated physical core, no SMT sharing, no guest VMs).
- Keep secrets in RAM for as short a time as possible.
- A bitsliced or carry-less-multiplication implementation would remove
  this channel, at the cost of larger code and loss of the original
  portability guarantee. The current library does not offer one.

### Guessable secrets

A leaf, `H(0x00 || ocp || share)`, is a fixed function of a share and its
code point, and a proof carries the hashes that connect its share to the
root. `sss()` works on each byte position separately, so a holder of
threshold-1 shares who guesses the secret, and the code points (below),
knows enough points of every byte's polynomial to compute every other
share, and checks each guess against the leaves and the root. To that
holder the tree is a hash of the secret as shared (the value given to
`sss()`, padding included). A holder of fewer shares cannot check a guess
this way: each share they lack leaves every byte of the others free.

The rest of what a guess needs is cheap. scp falls in at most 256 hashes
from the root and any one share and its proof (see below), paid once, and
each code point the holder does not know multiplies the guesses by at most
256. None of this comes near 128 bits.

A caller whose secret may carry less than 128 bits that a threshold-1
holder cannot guess pads it with at least 16 uniformly random bytes before
`sss()`, and strips them after recovery. A pad the holder knows, zeros
included, adds nothing: each known pad byte is one more known point of its
polynomial. `sssMkHash` and `sssMkExtract` refuse share data shorter than
`SSSMK_L_MIN` (16 bytes): against a holder of threshold-2 or fewer shares
that length is enough, and against a threshold-1 holder it is necessary,
not sufficient, since the library cannot measure what the caller's bytes
hide. With a threshold of one every share is the secret as shared, and
anyone holding the root and the code points can test guesses with no
share at all.

A hash of the secret that an application publishes exposes a guessable
secret to anyone, share or not, and padding the shares does not help
there: it must hash the secret as shared, or the bare secret must itself
be too hard to guess.

### Work-area residue and the secret code point

`sssMkHash` leaves `H(0x00 || ocp_i || share_i)` for every share in the
tree work area, the inner root in slot 1 and the root
`H(0x02 || scp || n_hi || n_lo || inner_root)` in slot 0. Callers should
zero the work area when done. Anyone holding it finds scp in at most 256
hashes, with no share at all, and anyone holding a share and the work area
finds that share's code point in at most 256 more. The published root
gives up scp the same way to anyone holding one share and its proof, who
recomputes the inner root. So keeping scp secret adds at most 256
hashes, once, to an attack by anyone holding the work area or a share
and its proof.

### Constant-time root comparison

`sssMkExtract` returns a hash pointer; the caller is responsible for the
comparison against the expected root. Use a constant-time comparison
(e.g. `x = 0; for (i = 0; i < b; ++i) x |= a[i] ^ e[i];` then test `x == 0`)
if the tree is verifying shares received from an adversary that may time
the response.

### `n` binding

Since the commit of this document, the Merkle root commits to `n` (share
count) via a final `H(RootTag || scp || n_hi || n_lo || inner_root)` hash.
Proofs produced with one `n` do not verify under a different `n`. Roots
produced by earlier versions of `sssMk` are **not** compatible with the
current verifier.
