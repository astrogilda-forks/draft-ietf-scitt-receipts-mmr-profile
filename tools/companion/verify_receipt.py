#!/usr/bin/env python3
"""Verify one decoded receipt of consistency, following the draft's steps.

Usage: verify_receipt.py CASE.json
Exit 0 if the receipt verifies, 1 if it does not, 2 if the case file is unusable.

This follows "Verifying the Receipt of consistency" step by step, with the
draft's own python blocks (loaded by ../check_python_blocks.py) for
consistent_roots. The protected header is taken as its bytes, so step 1
checks the encoding rules of "COSE Receipt of Consistency". The unprotected
consistency proofs are taken already decoded, from JSON.

Step 7 (the signature) is modelled: the case names the accumulator the
signature covers ("signed-payload"), and the step passes when the final
accumulator equals it. Every case here has a signature that verifies over
exactly those bytes, so the verdict never turns on the signature algorithm.

Standard library only.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from check_python_blocks import ProofError, load  # noqa: E402

ALG, CRIT, VDS, TREE_SIZE_2 = 1, 2, 395, -65933
RECOGNISED = {ALG, CRIT, VDS, TREE_SIZE_2}


class Reject(Exception):
    pass


def head(buf, at):
    """Read a CBOR head. Returns (major, argument or None if indefinite, next offset, minimal)."""
    if at >= len(buf):
        raise Reject("truncated CBOR")
    ib = buf[at]
    major, info = ib >> 5, ib & 0x1F
    at += 1
    if info < 24:
        return major, info, at, True
    if info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if at + n > len(buf):
            raise Reject("truncated CBOR")
        arg = int.from_bytes(buf[at:at + n], "big")
        minimal = arg >= (24 if n == 1 else 1 << (4 * n))
        return major, arg, at + n, minimal
    if info == 31 and major in (2, 3, 4, 5, 7):
        return major, None, at, False
    raise Reject("malformed CBOR head")


def skip(buf, at):
    """Step over one well-formed CBOR data item and return the offset after it."""
    major, arg, at, _ = head(buf, at)
    if arg is None:  # indefinite length, or the break code
        if major == 7:
            raise Reject("unexpected break")
        while True:
            if at >= len(buf):
                raise Reject("truncated CBOR")
            if buf[at] == 0xFF:
                return at + 1
            if major in (2, 3):
                chunk_major = buf[at] >> 5
                if chunk_major != major or buf[at] & 0x1F == 31:
                    raise Reject("malformed indefinite string")
            at = skip(buf, at)
            if major == 5:
                at = skip(buf, at)
    if major in (0, 1, 7):
        return at
    if major in (2, 3):
        if at + arg > len(buf):
            raise Reject("truncated CBOR")
        return at + arg
    if major == 4:
        for _ in range(arg):
            at = skip(buf, at)
        return at
    if major == 5:
        for _ in range(2 * arg):
            at = skip(buf, at)
        return at
    if major == 6:
        return skip(buf, at)
    raise Reject("malformed CBOR")


def int_value(buf, at):
    """Read an integer by value, whatever its encoding. Returns (value, major, next offset)."""
    major, arg, nxt, _ = head(buf, at)
    if major == 0 and arg is not None:
        return arg, major, nxt
    if major == 1 and arg is not None:
        return -1 - arg, major, nxt
    return None, major, skip(buf, at)


def decode_protected(buf):
    """Step 1: the header map and its labels as the draft requires, the values by value."""
    major, count, at, minimal = head(buf, 0)
    if major != 5 or count is None or not minimal:
        raise Reject("protected header is not a definite-length map with a minimal head")
    fields, previous = {}, None
    for _ in range(count):
        start = at
        lmajor, larg, at, lminimal = head(buf, at)
        if lmajor in (0, 1):
            if not lminimal:
                raise Reject("label not in its shortest encoding")
            label = larg if lmajor == 0 else -1 - larg
        elif lmajor == 3:
            if larg is None or not lminimal or at + larg > len(buf):
                raise Reject("text label not definite and minimal")
            label = buf[at:at + larg].decode("utf-8")
            at += larg
        else:
            raise Reject("label is neither an int nor a text string")
        encoded = buf[start:at]
        if previous is not None and encoded <= previous:
            raise Reject("labels duplicated or not in bytewise order")
        previous = encoded
        if label in (ALG, VDS, TREE_SIZE_2):
            value, vmajor, at = int_value(buf, at)
            if value is None:
                raise Reject(f"label {label} does not carry an integer")
            if label == TREE_SIZE_2 and vmajor != 0:
                raise Reject("tree-size-2 is not an unsigned integer")
            fields[label] = value
        elif label == CRIT:
            cmajor, ccount, cat, _ = head(buf, at)
            if cmajor != 4 or ccount is None:
                raise Reject("crit is not a definite array")
            listed = []
            for _ in range(ccount):
                value, _, cat = int_value(buf, cat)
                listed.append(value)
            fields[CRIT] = listed
            at = cat
        else:
            at = skip(buf, at)
    if at != len(buf):
        raise Reject("bytes beyond the protected header map")
    for label in fields.get(CRIT, []):
        if label not in RECOGNISED:
            raise Reject(f"crit lists label {label}, which this verifier does not recognise")
    for label, name in ((ALG, "alg"), (VDS, "vds"), (TREE_SIZE_2, "tree-size-2")):
        if label not in fields:
            raise Reject(f"protected {name} is missing")
    return fields


def verify(case, ns):
    trusted = case["trusted"]
    proofs = case["consistency-proofs"]
    if not proofs:
        raise Reject("no consistency proof")
    fields = decode_protected(bytes.fromhex(case["protected"]))                  # step 1
    if fields[VDS] != trusted["vds"]:                                            # step 2
        raise Reject("protected vds differs from the trusted vds")
    if fields[TREE_SIZE_2] != proofs[-1]["tree-size-2"]:                          # step 3
        raise Reject("protected tree-size-2 differs from the last proof's")
    if proofs[0]["tree-size-1"] != trusted["size"]:                              # step 4
        raise Reject("the first proof does not start from the trusted tree size")
    sizefrom = trusted["size"]                                                   # step 5
    accumulatorfrom = [bytes.fromhex(x) for x in trusted["accumulator"]]
    for proof in proofs:                                                         # step 6
        if proof["tree-size-1"] != sizefrom:
            raise Reject("a proof does not start where the previous one ended")
        paths = [[bytes.fromhex(x) for x in p] for p in proof["consistency-paths"]]
        try:
            roots, nright = ns["consistent_roots"](sizefrom, proof["tree-size-2"], accumulatorfrom, paths)
        except ProofError as e:
            raise Reject(f"consistent_roots: {e}") from e
        right = [bytes.fromhex(x) for x in proof["right-peaks"]]
        if len(right) != nright:
            raise Reject("right-peaks has the wrong length")
        accumulatorfrom, sizefrom = list(roots) + right, proof["tree-size-2"]
    if accumulatorfrom != [bytes.fromhex(x) for x in case["signed-payload"]]:   # step 7
        raise Reject("the signature does not cover the final accumulator")


def main(argv):
    if len(argv) != 2:
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    try:
        case = json.loads(Path(argv[1]).read_text())
    except (OSError, ValueError) as e:
        print(f"unusable case: {e}", file=sys.stderr)
        return 2
    try:
        verify(case, load())
    except Reject as e:
        print(f"invalid: {e}")
        return 1
    print("valid")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
