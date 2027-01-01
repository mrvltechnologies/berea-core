# Release verification

The public distribution is `berea-community`. The 0.2.1 release workflow requires a manual dispatch from reviewed public main and confirmation of the exact tag. Pull requests and pushes cannot publish. Review the build inventory with `python tools/check_distribution.py dist --release` before approval. It builds and checks both distributions, tests installations, runs the four synthetic controls, generates GitHub build provenance, signs the annotated Git tag with Sigstore, then uses PyPI Trusted Publishing with attestations. Publishing privileges are separated from build and test execution. A GitHub release is created only after PyPI file digests and provenance records are present.

Check the [release page](https://github.com/mrvltechnologies/berea-core/releases) and [PyPI project](https://pypi.org/project/berea-community/) for actual publication state. Do not infer a completed release merely from this workflow.

The routine CI gate compares the built source and wheel against the public inventory and checks imports. The release gate additionally compares the SHA-256 digest of sorted source paths and file hashes with RELEASE_INPUTS in tools/check_distribution.py. Review any changed inputs and the distribution inventory together before changing that pin. A matching digest cannot replace code review or provenance verification.

## Verify a completed release

Download its wheel, source archive and SHA256SUMS from the GitHub release. The examples below use 0.1.0a2; substitute the actual released version for earlier or later packages. In their directory:

```sh
sha256sum -c SHA256SUMS
gh attestation verify berea_community-0.1.0a2-py3-none-any.whl --repo mrvltechnologies/berea-core
gh attestation verify berea_community-0.1.0a2.tar.gz --repo mrvltechnologies/berea-core
```

Compare PyPI's published SHA-256 digests and per-file provenance with the release. See [PyPI provenance verification](https://docs.pypi.org/using-pypi/package-security/provenance/).

With a reviewed installation of Sigstore gitsign (v0.18.0 or compatible), clone the public repository and verify the annotated tag's identity:

```sh
git fetch origin tag v0.1.0a2
gitsign verify-tag v0.1.0a2 \
  --certificate-identity 'https://github.com/mrvltechnologies/berea-core/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
git rev-parse 'v0.1.0a2^{commit}'
```

This establishes the release workflow's signing identity, not a personal signature or independent security audit. Match the source commit and package digests to the recorded run. Do not force-update a published tag or overwrite an existing release. If publication stops partway through, reconcile the exact tag, PyPI files, attestations and workflow logs before retrying. Do not use skip-existing to conceal mismatches. Subsequent versions require a separately reviewed release procedure.
