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

The time limit uses SIGALRM. Where the platform has none, as on Windows, the
checks run without it and the script says so.

The script supplies nothing but the `hashlib` module, which the blocks use
without importing it. The check fails if a python block is not a function
definition, or if the blocks call a function that none of them defines.

## Receipt-of-consistency cases

`companion/` holds 29 cases for "Verifying the Receipt of consistency", the part
of the draft the python blocks leave to prose: the protected header encoding
rules, the vds and tree-size-2 comparisons, the start from the trusted size,
the chaining of several proofs, and the right-peaks count. Each case is a
decoded receipt (the protected header as its bytes, the consistency proofs as
JSON), a trusted state and the accumulator the signature covers, so the
signature step reduces to comparing that accumulator with the one the proofs
complete. Each reject case is one change to an accept case and cites the
sentence it tests.

Each case names in `mechanism` the check that decides it: `protected-header`,
`size-binding`, `trusted-state`, `proof-chain` or `proof-material`. Only the
last needs a hash, so a score is worth reading by mechanism and not only as a
total. The generator fails if one mechanism holds more than half of the reject
cases, or if an accept case has no reject case of its own mechanism.

The `size-binding` cases relabel an honest proof with every other size that
`consistent_roots` accepts for it, from MMR(7) up to 15 leaves. The sizes are
generated, not picked: right-peaks carry no height, so with f the height at
which the trusted peaks stop moving, an honest target with p of its f low leaf
bits set has C(f, p) - 1 other sizes. The generator checks that rule against
`consistent_roots` for every pair of sizes up to 21 leaves. The rule for a
verifier is one line: take the size from the signed protected header, compare
it with the proof's, and never record the size the proof declares by itself.

`companion/verify_receipt.py` follows the verification steps in order, with
the draft's own `consistent_roots`, and exits 0 for valid and 1 for invalid.
`companion/gen_cases.py` writes the cases from the reference MMR above and the
draft's `consistency_proof_paths`; `--check` fails when the files on disk
differ from a fresh build.

    python3 tools/companion/gen_cases.py --check
    python3 tools/companion/verify_receipt.py tools/companion/cases/accept-one-proof.json

The workflow runs every case through `verify_receipt.py` and compares each
answer with `companion/expected-verdicts`. It also runs an always-accept and
an always-reject control, so a verifier that answers the same for every case
cannot pass. A reject case passes on the verdict alone (exit 1): the reason a
verifier prints is not compared with a named condition or with a set of
conditions, while a run that reaches no verdict (exit 2, which
`verify_receipt.py` also returns if it crashes) does not pass. vds is TBD_1 in
the draft; the cases use -65934 in its place, and only its equality with the
trusted value is tested.
