#!/usr/bin/env python3
"""Write the receipt-of-consistency cases and their expected verdicts.

    python3 tools/companion/gen_cases.py           # write cases/ and verify-expected.txt
    python3 tools/companion/gen_cases.py --check   # fail if the files differ from a fresh build

Every node value comes from the independent reference MMR in
../check_python_blocks.py and every proof from the draft's own
consistency_proof_paths, over the same 21 leaves as known-answers.json.
Each reject case is one change to an accept case, named in "parent".
Standard library only.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_python_blocks import load, peaks_of, reference_mmr  # noqa: E402

# vds is TBD_1 in the draft. The cases use this integer in its place, in the
# trusted state and in the protected header alike; only their equality matters.
VDS = -65934
ALG = -7

NS = load()
NODES, HEIGHTS = reference_mmr(21)


def uint(major, n):
    """A CBOR head with its argument in the shortest form."""
    if n < 24:
        return bytes([major << 5 | n])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | info]) + n.to_bytes(width, "big")
    raise ValueError(n)


def cbor_int(v):
    return uint(0, v) if v >= 0 else uint(1, -1 - v)


def protected(*pairs, count=None):
    """A protected header map from (encoded label, encoded value) pairs, in the order given."""
    n = len(pairs) if count is None else count
    return uint(5, n) + b"".join(label + value for label, value in pairs)


L_ALG, L_CRIT, L_VDS, L_TS2 = cbor_int(1), cbor_int(2), cbor_int(395), cbor_int(-65933)


def header(ts2, vds=VDS):
    return protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(vds)), (L_TS2, cbor_int(ts2)))


def accumulator(size):
    return [NODES[p].hex() for p in peaks_of(size, HEIGHTS)] if size else []


def proof(sa, sb):
    """The honest consistency-proof from sa to sb, right-peaks included."""
    paths = NS["consistency_proof_paths"](sa - 1, sb - 1) if sa else []
    acc = [bytes.fromhex(x) for x in accumulator(sa)]
    prf = [[NODES[x] for x in p] for p in paths]
    roots, nright = NS["consistent_roots"](sa, sb, acc, prf)
    target = accumulator(sb)
    assert [r.hex() for r in roots] == target[:len(roots)], (sa, sb)
    return {"tree-size-1": sa, "tree-size-2": sb,
            "consistency-paths": [[x.hex() for x in p] for p in prf],
            "right-peaks": target[len(roots):]}


def case(why, cites, trusted_size, proofs, hdr, signed=None, parent=None, trusted_vds=VDS):
    final = proofs[-1]["tree-size-2"]
    return {"why": why, "cites": cites, "parent": parent,
            "trusted": {"vds": trusted_vds, "size": trusted_size, "accumulator": accumulator(trusted_size)},
            "protected": hdr.hex(),
            "consistency-proofs": proofs,
            "signed-payload": accumulator(final) if signed is None else signed}


def build():
    p7_16, p7_10, p10_16 = proof(7, 16), proof(7, 10), proof(10, 16)
    cases = {}

    def add(name, verdict, c):
        cases[name] = (verdict, c)

    add("accept-one-proof", "valid", case(
        "One honest proof from a trusted MMR(7) to MMR(16), with the one right-peak it needs.",
        "Verifying the Receipt of consistency, steps 1 to 7", 7, [p7_16], header(16)))
    add("accept-two-proofs", "valid", case(
        "Two proofs, 7 to 10 then 10 to 16, folded in order; the protected tree-size-2 is the last proof's.",
        "Verifying the Receipt of consistency, step 6", 7, [p7_10, p10_16], header(16)))
    add("accept-from-empty-tree", "valid", case(
        "Verification from the empty tree: no paths, and every peak of MMR(16) arrives as a right-peak.",
        "The empty tree, with tree size 0 and an empty accumulator, is a valid trusted state",
        0, [proof(0, 16)], header(16)))
    add("accept-tree-size-2-long-encoding", "valid", case(
        "tree-size-2 is 16 in a three-byte encoding. The encoding rules bind the map and its labels; "
        "a recognised label is read by value, whatever its encoding.",
        "the value of a label need only be well-formed CBOR", 7, [p7_16],
        protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(VDS)), (L_TS2, bytes([0x19, 0x00, 0x10]))),
        parent="accept-one-proof"))
    add("accept-unknown-label-any-value", "valid", case(
        "An unrecognised label, not in crit, whose value is an indefinite-length map with a "
        "non-minimal integer inside: well-formed CBOR, stepped over unread.",
        "Labels the verifier does not recognise are skipped", 7, [p7_16],
        protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(VDS)), (L_TS2, cbor_int(16)),
                  (cbor_int(-70000), bytes([0xBF, 0x01, 0x19, 0x00, 0x02, 0xFF]))),
        parent="accept-one-proof"))

    add("reject-tree-size-2-missing", "invalid", case(
        "The protected header has alg and vds and no tree-size-2.",
        "A receipt of consistency under this profile that omits the protected tree-size-2 MUST be rejected.",
        7, [p7_16], protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(VDS))), parent="accept-one-proof"))
    add("reject-tree-size-2-negative", "invalid", case(
        "tree-size-2 is the negative integer -17 (major type 1).",
        "tree-size-2 MUST be present and MUST be an unsigned integer", 7, [p7_16],
        protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(VDS)), (L_TS2, cbor_int(-17))),
        parent="accept-one-proof"))
    confused = dict(proof(7, 8), **{"tree-size-2": 10})
    add("reject-proof-size-relabelled", "invalid", case(
        "The honest 7 to 8 material with the unprotected tree-size-2 rewritten to 10. consistent_roots "
        "accepts it at 10 and the final accumulator is the signed one; only the comparison with the "
        "signed tree-size-2 (8) rejects it. This is known-answers.json confusable_sizes[0] as a receipt.",
        "The protected tree-size-2 MUST equal tree-size-2 of the last consistency-proof.",
        7, [confused], header(8), signed=accumulator(8)))
    add("reject-tree-size-2-of-first-proof", "invalid", case(
        "Two proofs, 7 to 10 then 10 to 16, but the protected tree-size-2 is 10, the first proof's.",
        "The protected tree-size-2 MUST equal tree-size-2 of the last consistency-proof.",
        7, [p7_10, p10_16], header(10), parent="accept-two-proofs"))
    add("reject-vds-differs", "invalid", case(
        "The protected vds is not the trusted vds.",
        "The protected vds value MUST equal the trusted vds value.", 7, [p7_16], header(16, vds=VDS + 1),
        parent="accept-one-proof"))
    add("reject-stale-start", "invalid", case(
        "The verifier holds MMR(10); the receipt proves 7 to 16, from a state older than the one held. "
        "Every proof in it is correct.",
        "tree-size-1 of the first consistency-proof MUST equal the trusted tree size.", 10, [p7_16],
        header(16), parent="accept-one-proof"))
    add("reject-restart-from-empty", "invalid", case(
        "The verifier holds MMR(7); the receipt proves 0 to 16, starting again from the empty tree.",
        "including a receipt that starts from the empty tree once a later state is held", 7, [proof(0, 16)],
        header(16), parent="accept-from-empty-tree"))
    add("reject-proofs-not-chained", "invalid", case(
        "Two proofs, 7 to 10 then 8 to 16: the second does not start where the first ended.",
        "tree-size-1 of the proof MUST equal sizefrom.", 7, [p7_10, proof(8, 16)], header(16),
        parent="accept-two-proofs"))
    add("reject-right-peak-missing", "invalid", case(
        "The 7 to 16 proof with its one right-peak dropped. The count check rejects it before the "
        "signature step is reached.",
        "The length of right-peaks MUST equal nright.", 7, [dict(p7_16, **{"right-peaks": []})],
        header(16), parent="accept-one-proof"))
    add("reject-payload-differs", "invalid", case(
        "Every proof step passes; the signature covers an accumulator whose last peak differs from the "
        "one the proof completes.",
        "Use the final accumulator accumulatorfrom as the detached payload and verify the signature",
        7, [p7_16], header(16), signed=accumulator(16)[:-1] + [NODES[0].hex()], parent="accept-one-proof"))
    add("reject-labels-unsorted", "invalid", case(
        "vds (395) is encoded before alg (1).",
        "The labels MUST also be sorted in the bytewise lexicographic order of their encodings", 7, [p7_16],
        protected((L_VDS, cbor_int(VDS)), (L_ALG, cbor_int(ALG)), (L_TS2, cbor_int(16))),
        parent="accept-one-proof"))
    add("reject-label-duplicated", "invalid", case(
        "tree-size-2 appears twice with the same value.",
        "A verifier MUST reject a receipt whose protected header ... contains duplicate labels", 7, [p7_16],
        protected((L_ALG, cbor_int(ALG)), (L_VDS, cbor_int(VDS)), (L_TS2, cbor_int(16)), (L_TS2, cbor_int(16))),
        parent="accept-one-proof"))
    add("reject-label-long-encoding", "invalid", case(
        "alg's label 1 is encoded in two bytes (0x18 0x01).",
        "with each argument of the minimum possible length", 7, [p7_16],
        protected((bytes([0x18, 0x01]), cbor_int(ALG)), (L_VDS, cbor_int(VDS)), (L_TS2, cbor_int(16))),
        parent="accept-one-proof"))
    add("reject-map-indefinite", "invalid", case(
        "The protected header map has an indefinite length.",
        "with definite lengths", 7, [p7_16],
        bytes([0xBF]) + L_ALG + cbor_int(ALG) + L_VDS + cbor_int(VDS) + L_TS2 + cbor_int(16) + bytes([0xFF]),
        parent="accept-one-proof"))
    add("reject-trailing-bytes", "invalid", case(
        "One byte (0x00) follows the protected header map.",
        "contains bytes beyond the protected header map", 7, [p7_16], header(16) + b"\x00",
        parent="accept-one-proof"))
    add("reject-crit-unknown-label", "invalid", case(
        "crit lists -70000, a label this profile does not define, which is present.",
        "unless the label is listed in the crit header parameter (Section 3.1 of RFC 9052)", 7, [p7_16],
        protected((L_ALG, cbor_int(ALG)), (L_CRIT, uint(4, 1) + cbor_int(-70000)), (L_VDS, cbor_int(VDS)),
                  (L_TS2, cbor_int(16)), (cbor_int(-70000), cbor_int(1))),
        parent="accept-one-proof"))
    return cases


def render(cases):
    files = {f"cases/{name}.json": json.dumps(c, indent=2) + "\n" for name, (_, c) in sorted(cases.items())}
    files["verify-expected.txt"] = "".join(f"{name}.json {v}\n" for name, (v, _) in sorted(cases.items()))
    return files


def main(argv):
    files = render(build())
    if argv[1:] == ["--check"]:
        stale = [p for p, text in files.items() if not (HERE / p).is_file() or (HERE / p).read_text() != text]
        on_disk = {f"cases/{p.name}" for p in (HERE / "cases").glob("*.json")}
        stale += sorted(on_disk - files.keys())
        for p in stale:
            print(f"stale: tools/companion/{p}")
        return 1 if stale else 0
    (HERE / "cases").mkdir(exist_ok=True)
    for p, text in files.items():
        (HERE / p).write_text(text)
    print(f"wrote {len(files) - 1} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
