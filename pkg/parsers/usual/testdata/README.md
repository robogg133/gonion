# Consensus parser fixture provenance

These are fixed, package-owned **structural parser excerpts**, not authenticated
consensuses. They are embedded into the test binary and SHA-256 pinned before
parsing. No test writes these paths. The `.fixture` extension avoids the root
`.gitignore` rule `*.txt`.

## Source and exact extraction

The fixtures were extracted on 2026-09-26 from two local signed consensus
captures (historical files not tracked in this repository):

| Historical capture | Valid-after (UTC) | Whole-file SHA-256 |
| --- | --- | --- |
| `consensus.txt` | 2026-09-20 13:00:00 | `d892c089e433e6edb818a0289a242b87c98e5229bb5454bdc3ac182455b8846d` |
| `consensus-microdesc.txt` | 2026-08-22 17:00:00 | `324a5cb551d3b777eeda849a74860fed709bcaf57e64a59bf4647e5434938e4e` |

The fixtures concatenate these inclusive, one-based source line ranges without
changing any retained byte (including final newlines):

- `ns.fixture`: `consensus.txt` lines 1–6, 45–57, 61826–61836.
- `microdesc.fixture`: `consensus-microdesc.txt` lines 1–6, 45–57, 66142–66152.

Each retains the initial header, two complete router entries, footer/weights,
and the first signature block. Other headers, routers and signatures are omitted.
The retained signatures therefore **cannot authenticate the excerpts**. Their
purpose here is signature-block framing only. These tests must never mark the
parsed model authenticated or feed it into traffic selection.

Fixture SHA-256:

- ns: `311f5cce0d5ce24fe80c3078eeb6d298efd5c408da407182b3a20b3d8c655d04`
- microdesc: `4dfe402182196b7cb45bdff63df7560b1393ec1223c70d1ea06d869649d49fa9`

Extraction was independently checked using Python byte-range concatenation,
not Gonion's parser. Router field counts and base64-decoded digest sizes were
also checked independently against
[dir-spec.txt](https://gitlab.torproject.org/tpo/core/torspec/-/blob/main/dir-spec.txt)
sections 3.4.1 (lines 2300–2318) and 3.9.2 (lines 3387–3420): ns has the
server-descriptor digest in the fourth `r` token; microdesc omits that token and
has a SHA-256 digest on its `m` line. The fixed expected values in the test are
transcribed from those source fields, not computed by the parser under test.

The regression checks cover both routers' fixed digests, empty other-flavor
digest fields, fixed relay count, first-router address/port layout, byte-exact
formatting, absence of authentication, and effective malformed-input mutations.
