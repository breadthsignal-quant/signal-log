# signal-log

Daily hash log with OpenTimestamps proofs.

Each line of a `<chain>.log` file is a commitment to a set of files issued after one market session. The files
themselves are private. The log proves that they existed on that date and were never changed, dropped or reordered
afterwards, once their owner shows them.

## The files

- `<chain>.log`: one line per issued session: `<session> <commitment> <prev> <line>`.
  - `commitment` = SHA-256(nonce || record). The record lists each private file's name, size and SHA-256; the nonce is
    32 random bytes, new each day, so a short file cannot be guessed from its hash.
  - `line` = SHA-256 of `"<chain> <session> <commitment> <prev>"`; `prev` = the `line` of the line before (64 zeros for
    the first). Changing, removing, inserting or moving any line breaks every line after it.
  - A session issued twice (a retried night) has two lines; the second is revision 1.
- `proofs/<chain>/<session>.line`: that line as its own file, with
  - `.line.ots`: an OpenTimestamps proof (anchored in Bitcoin; it says "pending" for the first hours), and
  - `.line.tsr`: an RFC 3161 timestamp from freetsa.org (missing on a night freetsa.org could not be reached).
- `tsa/`: freetsa.org's certificates, for checking the `.tsr` files.
- `tools/verify_fingerprints.py`: the checker.

Logging starts on the first line's session. Earlier sessions cannot be added after the fact.

## How to verify

With this repository alone (the chain and the timestamps):

    pip install opentimestamps
    ots verify proofs/FP1/<session>.line.ots          (optional: the opentimestamps-client tool, with a Bitcoin node)
    openssl ts -verify -data proofs/FP1/<session>.line -in proofs/FP1/<session>.line.tsr \
        -CAfile tsa/freetsa_cacert.pem -untrusted tsa/freetsa_tsa.crt
    python tools/verify_fingerprints.py --public . --chain FP1 --online

With the private archive of a date range, which the owner shows (one folder per session: `record.json`,
`nonce.hex`, `files/`):

    pip install opentimestamps
    python tools/verify_fingerprints.py --public . --archive <archive>/FP1 --chain FP1 --online

The checker recomputes every hash, checks the chain, verifies both timestamps (`--online`: Bitcoin block headers from
blockstream.info, openssl for freetsa.org), and lists any gap and any stamp made more than 24 hours after the issue
time.
