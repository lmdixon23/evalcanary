# ReplayDocket name and installation migration

ReplayDocket is the public name beginning with v0.2; earlier v0.1.0/v0.1.1
releases were published as EvalCanary. The descriptor is **Local evidence for
evaluator migrations**. This guide covers the 0.2.1 patch.

## Stable interfaces

| Surface | Supported identity |
|---|---|
| Python distribution | replaydocket |
| Preferred command | replaydocket |
| Compatibility command | evalcanary (supported, not deprecated for v0.2) |
| Python import | evalcanary |
| Assurance import | evalcanary.assurance |
| Module invocation | python -m evalcanary |
| Repository / Action address | lmdixon23/EvalCanary |

Both command names invoke the same maintained implementation. Help and version
output use ReplayDocket. Existing environment variables retain EVALCANARY_*.
Schema IDs, URNs, report IDs, schema versions, extension keys, provenance and
normative generator names remain unchanged. Existing report, queue, input,
contract and default output filenames remain unchanged.

Canonical JSON may therefore still contain EvalCanary or evalcanary, including
legacy provenance, schema titles and recorded command identities. These are
stable machine contracts, not evidence of a different installed product.
Human-facing report headings use ReplayDocket.

The repository remains at https://github.com/lmdixon23/EvalCanary.
Historical Action references and v0.1.0/v0.1.1 tags, release names, assets and
checksums remain unchanged. Updating source action metadata does not publish a
Marketplace update.

## Installation

The old evalcanary distribution and the new replaydocket distribution install
the same evalcanary import files. Side-by-side installation is **not supported**:
uninstalling either could remove shared files.

Prefer a fresh environment and an explicitly supplied, verified release wheel:

    python -m venv .venv
    .venv/bin/python -m pip install --no-deps /path/to/replaydocket-VERSION-py3-none-any.whl

On Windows, use .venv\Scripts\python.exe. Replace VERSION and the path with
the actual supplied artifact; the example is not a claim that a package is
currently available from an index.

To replace an existing installation in the same environment:

    python -m pip uninstall evalcanary
    python -m pip install --no-deps /path/to/replaydocket-VERSION-py3-none-any.whl
    python -c "import evalcanary; import evalcanary.assurance"
    replaydocket --version
    evalcanary --version
    python -m evalcanary --version

Keep application dependency declarations consistent: replace the distribution
requirement evalcanary with replaydocket when adopting the new distribution,
while retaining Python imports. Do not uninstall the compatibility CLI:
it is installed by replaydocket.

For offline source use, scripts/bootstrap_local.py creates both launchers and
a source-path link without contacting a package index. It is a development
bootstrap, not distribution installation.

## Upgrading from 0.2.0

With the verified wheel in your current directory and the intended environment
active, run the following commands. For a fresh install, the same commands work.
If the historical `evalcanary` distribution is installed, uninstall it first
as described above.

```console
python -m pip install --no-deps --upgrade ./replaydocket-0.2.1-py3-none-any.whl
python -m pip check
replaydocket --version
evalcanary --version
python -m evalcanary --version
replaydocket schema report
```

All three version checks should print `ReplayDocket 0.2.1`. If you cache schemas
by URN, replace the cached **report** schema even though its URN is unchanged.
Verify that `properties.contract_status.enum` includes `NOT_EVALUATED`.
For an exact copy on any supported platform, run this once in a fresh directory.

```console
python -c "from evalcanary.assurance.structural import bundled_schema_bytes; open('report-v1.json','xb').write(bundled_schema_bytes('report'))"
```

The bundled file's SHA-256 is
`6f11bc5c4c9353bee108af9d17754ce96e0fa5b8aa83e893cdbc12995ff5358c`.
Shell redirection can change encoding or line endings. The input, contract,
and review-queue schemas are unchanged.

Keep historical reports with their original queues. Revalidate a rejected
`NOT_EVALUATED` report as it stands. For an old `new_status_count` result
with a positive count and an empty list, rerun the frozen input and contract
in a new directory to recover the case IDs. Record the package version alongside
the packet. The stable engine identifier alone cannot distinguish these builds.
Use the entire new packet together because its report ID, report digest,
queue binding, and queue item IDs can change.

## Workflow boundary

For migrate: compare frozen evaluator outputs across versions and produce
deterministic, reviewable evidence without rerunning the evaluator.
The legacy diff workflow executes trusted verifier code. Neither workflow
automatically certifies evaluator correctness.

## Historical imagery

The tracked files docs/assets/evalcanary-demo-report.png,
docs/assets/evalcanary-demo-mobile.png and docs/assets/evalcanary-featured-card.png
are EvalCanary v0.1 imagery. They are not current ReplayDocket promotional assets.
New ReplayDocket assets use separate replaydocket-* filenames. See
[asset provenance](assets/README.md) for candidate screenshot identity and
capture instructions. The original images remain unchanged.
