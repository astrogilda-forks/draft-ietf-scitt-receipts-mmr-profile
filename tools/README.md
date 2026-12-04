# Checking the python blocks

`check_python_blocks.py` extracts every python block from the draft, runs it,
and checks the results against an MMR built independently (standard library
only):

- `add_leaf_hash` builds the same node values as the reference;
- `index_height` matches the structural height, and `index_height(n) == 0`
  exactly when MMR(n) is complete;
- `peaks`, `leaf_count` and `mmr_size_for_leaf_count` match the reference;
- `inclusion_proof_path` with `included_root` proves every node to its peak at
  every complete size;
- `consistency_proof_paths` with `consistent_roots` completes the target
  accumulator for every pair of complete sizes, including from 0;
- each `# if ... -> ERROR` rejection in `consistent_roots` fires on material
  made wrong in exactly that way (the comments are run as checks).

`known-answers.json` holds values computed by the blocks: the node values of
MMR(39), inclusion proofs (including empty paths), consistency proofs
(including from 0 and with several origin peaks), and the confusable target
sizes where the fold accepts the same material (binding the size is the signed
tree-size-2's job). Leaf n is the draft's `leaf_value` at the index of the
leaf, with empty ts-leaf-data and, as its entry-digest, SHA-256 of n as an
8-byte big-endian integer.

    python3 tools/check_python_blocks.py --check-vectors tools/known-answers.json
    python3 tools/check_python_blocks.py --write-vectors tools/known-answers.json

The script supplies nothing but the `hashlib` module, which the blocks use
without importing it. The check fails if a python block is not a function
definition, or if the blocks call a function that none of them defines.

## Receipt-of-consistency cases

`companion/` holds 21 cases for "Verifying the Receipt of consistency", the part
of the draft the python blocks leave to prose: the protected header encoding
rules, the vds and tree-size-2 comparisons, the start from the trusted size,
the chaining of several proofs, and the right-peaks count. Each case is a
decoded receipt (the protected header as its bytes, the consistency proofs as
JSON), a trusted state and the accumulator the signature covers, so the
signature step reduces to comparing that accumulator with the one the proofs
complete. Each reject case is one change to an accept case and cites the
sentence it tests.

`companion/verify_receipt.py` follows the verification steps in order, with
the draft's own `consistent_roots`, and exits 0 for valid and 1 for invalid.
`companion/gen_cases.py` writes the cases from the reference MMR above and the
draft's `consistency_proof_paths`; `--check` fails when the files on disk
differ from a fresh build.

    python3 tools/companion/gen_cases.py --check
    python3 tools/companion/verify_receipt.py tools/companion/cases/accept-one-proof.json

The workflow runs every case through `verify_receipt.py` and compares each
answer with `companion/verify-expected.txt`. It also runs an always-accept and
an always-reject control, so a verifier that answers the same for every case
cannot pass. vds is TBD_1 in the draft; the cases use -65934 in its place, and
only its equality with the trusted value is tested.
