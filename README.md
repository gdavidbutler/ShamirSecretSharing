# ShamirSecretSharing
A C implementation of Shamir's Secret Sharing by David Madore

No dependencies. No dynamic memory allocation. No recursion. Small and Fast.

This is a thread safe C library version of [David Madore](http://www.madore.org/~david/)'s excellent command line implementation of [Shamir's secret sharing](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing).

The code points, not only the values, may be the caller's secret: an adversary who does not know which point is the secret's, or which point a share was taken at, has more to search.
So before returning, every function zeroes, with volatile stores, each object it declares that held a code point or anything derived from one, as far as the points it was given reach -- so a call over a few shares does not pay, in stores no compiler may merge or skip, to clear arrays sized for 256; it promises nothing about the copies a compiler makes in registers, spill slots or temporaries, which C source cannot reach, so the promise is checked by reading the source, not by any one compiler's output.
The value buffers are the caller's, and so is clearing them.

When creating shares, no output point may be the secret's own point: every share lies on the polynomial through the secret, so a share taken there is the secret itself.

## Merkle Tree Authentication

`sssMk.h` provides Merkle tree operations for authenticating individual shares. Each share can be independently verified against a root hash using a compact proof, without needing all other shares.

The hash function is pluggable via `sssMkHsh_t`, which provides allocate, initialize, update, finalize, and deallocate callbacks plus a hash size parameter h (hash is 2^h bytes).
The hash context belongs to the plugged suite: `sssMkHash` and `sssMkExtract` each allocate one and hand it back through deallocate (when none is plugged, it stays where allocate put it), and what it still holds after finalize is the suite's to clear; the finals of rmd128, sha256 and sha3 zero their context, so with those nothing is left (rmd160 cannot be plugged in: its 20-byte digest is not 2^h bytes).
A leaf is a fixed hash of its share and a proof carries the hashes that connect its share to the root, so a holder of threshold-1 shares can test guesses of the secret against them: the secret as shared must be too hard to guess.
A secret with less than 128 bits such a holder cannot guess is padded with at least 16 random bytes (a pad the holder knows adds nothing), and share data shorter than `SSSMK_L_MIN` (16 bytes) is refused; SECURITY.md has the reasoning.

The leaf binds each share to its output code point, and the root commits to the secret code point and `n` (share count), so proofs cannot be replayed under a different code point, between trees of different sizes, or between different secret points. Tag-byte domain separation is used: leaves are `H(0x00 || ocp || share)`, internal nodes are `H(0x01 || L || R)`, and the root is `H(0x02 || scp || n_hi || n_lo || inner_root)`.

### Build Tree

```c
unsigned char *sssMkHash(
  const sssMkHsh_t *h,
  unsigned char scp,              /* secret code point (bound at root) */
  const unsigned char *op,        /* n output code points (op[i] in leaf i) */
  const unsigned char *const *s,  /* n share data pointers */
  unsigned int l,                 /* share length in bytes (at least SSSMK_L_MIN) */
  unsigned int n,                 /* number of shares (1..256) */
  unsigned char *w                /* work area (sssMkWaSz bytes) */
);
```

Returns pointer to root hash in work area, 0 on error. Internally pads to next power of 2 with zero hashes.

### Extract Proof

```c
unsigned char *sssMkProof(
  const sssMkHsh_t *h,
  unsigned int n,                 /* number of shares */
  unsigned int i,                 /* share index (0..n-1) */
  const unsigned char *w,         /* work area (from sssMkHash) */
  unsigned char *pf               /* proof output (sssMkPfSz bytes) */
);
```

Returns pointer past proof, 0 on error. Proof size is ceil(log2(n)) hashes.

### Verify Share

```c
unsigned char *sssMkExtract(
  const sssMkHsh_t *h,
  unsigned char scp,              /* secret code point (must match sssMkHash) */
  unsigned char ocp,              /* this share's output code point */
  const unsigned char *s,         /* share data */
  unsigned int l,                 /* share length (at least SSSMK_L_MIN) */
  unsigned int i,                 /* share index */
  unsigned int n,                 /* total shares */
  const unsigned char *pf,        /* proof (sssMkPfSz bytes) */
  unsigned char *w                /* work area (sssMkVfSz bytes) */
);
```

Returns pointer to computed root hash in work area, 0 on error. Caller compares returned hash with the expected root -- use a constant-time compare if the comparison is security-sensitive.

### Size Functions

- `sssMkWaSz(h, n)` - work area for tree construction
- `sssMkPfSz(h, n)` - proof size per share
- `sssMkVfSz(h)` - work area for verification

## Examples

* test/main.c - [David Madore](http://www.madore.org/~david/)'s command line interface to the library
* test/sssMkTest.c - Merkle tree authentication test
