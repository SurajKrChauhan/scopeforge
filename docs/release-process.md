# Release Process

ScopeForge is currently at development version `0.9.0`. A stable `1.0.0` release has not been published.

## Before a release

1. Confirm the intended semantic version (major for incompatible API changes, minor for backward-compatible features, patch for compatible fixes).
2. Update `app/version.py` and the Dockerfile's `SCOPEFORGE_VERSION` default to the same value.
3. Add user-facing changes and migration notes to `CHANGELOG.md`.
4. Run the full test workflow, Docker build and container health smoke test.
5. Confirm the dependency audit and CodeQL workflow are successful.
6. Review `docs/deployment-security.md`, environment configuration, database backup/restore instructions and provider data-flow documentation.
7. Verify the API `/health` version and the Docker image's `org.opencontainers.image.version` label agree.

The test suite includes release-metadata regression checks for the application version, Dockerfile default, changelog and release checklist. CI derives the Docker build argument from `app.version` rather than a separately hard-coded version, then verifies the resulting OCI label. The release image also receives the exact Git commit SHA as `org.opencontainers.image.revision`, and CI verifies that label against `GITHUB_SHA`.

## Tagged release validation

A tag push matching `v*` starts `.github/workflows/release-validation.yml`. It rejects non-semantic tags, requires the tag version to match `app/version.py`, and requires a matching `## [X.Y.Z]` section in `CHANGELOG.md`. It then runs the test suite, JavaScript syntax checks, the Python dependency audit, Docker Compose validation, a version-labelled image build, and container liveness/readiness smoke checks. A tag is not considered validated until this workflow succeeds.

After the container smoke test, the workflow packages a Git-tracked source archive using `scripts/package-release-source.sh`. The helper writes a plain Git archive tar stream and compresses it with `gzip -n`, removing gzip filename and timestamp variability. Git archive uses commit-derived file metadata, so rebuilding the source archive from the same commit and version produces identical bytes; an integration test creates two archives and compares them byte-for-byte. This guarantee applies to the source archive only. The Docker image is traceable to its source commit through OCI metadata, but byte-for-byte reproducibility of the image is not claimed: the base image tag and dependency resolution are not yet fully digest/lockfile pinned. After the container smoke test, the workflow packages a compressed Docker image archive, and a CycloneDX JSON SBOM for Python requirements. It also scans the exact locally built Docker image with Anchore Syft through the pinned `anchore/sbom-action` release and creates a second CycloneDX SBOM covering the packages detected in the final container image, including OS-level and application packages. The workflow validates that the container SBOM is CycloneDX JSON with a non-empty component list. It then generates and verifies SHA-256 checksums for the source archive, image archive and both SBOMs, rejects secret/local-state path patterns in the source archive, and uploads the complete set as a 30-day GitHub Actions artifact. The artifact name includes the tag, workflow run ID and run attempt so reruns cannot be confused with earlier attempts. Hidden files are excluded from the upload, and the upload fails if the expected artifact directory is empty. GitHub repository retention limits may impose a shorter maximum than the workflow requests. The container SBOM describes packages detected in the final image; it does not prove that every runtime-loaded component or external service has been inventoried.

The workflow also creates Sigstore-backed SLSA build provenance attestations for the packaged files and verifies each attestation with the GitHub CLI, restricting the expected signer to this repository's release-validation workflow. This requires GitHub artifact-attestation permissions and a public repository under supported GitHub plans. Consumers can independently verify downloaded files with `gh attestation verify FILE --repo SurajKrChauhan/scopeforge`. SHA-256 checksums detect accidental or malicious file changes; signed attestations provide a separate verifiable claim about build origin.

This workflow validates and stores a release candidate only. It does not publish a container image to a registry, create a GitHub Release, deploy production, or run a live external security assessment. Artifacts are requested to be retained by GitHub Actions for 30 days, subject to the repository's configured maximum retention policy. The run-and-attempt-qualified artifact name is `scopeforge-vX.Y.Z-run-RUN_ID-attempt-ATTEMPT-release-candidate`.


## Python dependency hash locking

The committed `requirements.lock` is the authoritative, fully resolved Python 3.11 dependency set. It pins direct and transitive package versions and records SHA-256 hashes. Docker builds and the Tests and Release workflows install it with `pip install --require-hashes -r requirements.lock`; the Security and Release workflows audit the same locked set. The release Python SBOM is also generated from this lock file. Keep `requirements.txt` as the human-maintained range-based input to the lock-generation workflow. When dependencies change, regenerate the lock with the pinned pip-tools workflow, review the diff, commit both input and lock, and verify the hash-enforced install and CI checks. Do not hand-edit lock hashes.


## Publishing

After the release commit is merged and all required checks pass:

1. Create and push an annotated Git tag named `vX.Y.Z` pointing to that commit.
2. Create a GitHub Release for that tag.
3. Use the matching `CHANGELOG.md` entry as the release notes; call out breaking changes and operational migration steps.
4. Deploy the exact tagged revision and verify `/health`, `/health/ready`, sign-in, and one read-only tool flow.
5. Keep the previous known-good image and a verified database backup available for rollback.

Do not publish a release from a commit with failing or pending required checks. Do not claim a stable release until the tag and GitHub Release actually exist.

## Dependency lock freshness monitoring

The dependency lock freshness workflow runs weekly and whenever dependency inputs or its own definition change. It uses the same pinned Python 3.11, pip and pip-tools versions as lock generation, then resolves to a temporary lock file with SHA-256 hash generation, normalizes only the generated output-path comment, and compares the dependency pins and hashes byte-for-byte with the committed lock. A stale or inconsistent lock fails visibly instead of silently changing the committed lock. The workflow also verifies that the committed lock can still be installed with `--require-hashes`. Review dependency updates and regenerate/commit `requirements.lock` through the lock-generation process; this check does not auto-merge or silently rewrite dependency versions.

## Docker image metadata

The Dockerfile sets OCI title, version, license and source labels. When building a release image, pass the same version explicitly:

- `docker build --build-arg SCOPEFORGE_VERSION=X.Y.Z -t scopeforge:X.Y.Z .`
- `docker image inspect scopeforge:X.Y.Z --format '{{ index .Config.Labels "org.opencontainers.image.version" }}'`


## Independent artifact verification

First identify a successful tagged-release run and confirm its tag, commit and conclusion in GitHub Actions. With GitHub CLI installed and authenticated, download the artifact using its exact run ID and attempt-qualified name:

```bash
gh run view RUN_ID --repo SurajKrChauhan/scopeforge \
  --json conclusion,headBranch,headSha,attempt,url
gh run download RUN_ID --repo SurajKrChauhan/scopeforge \
  --name "scopeforge-vX.Y.Z-run-RUN_ID-attempt-ATTEMPT-release-candidate" \
  --dir release-artifacts
```

Replace `RUN_ID`, `ATTEMPT` and `vX.Y.Z` with values from that successful run. Keep the downloaded files together in `release-artifacts/`. Then verify the four payload files against the manifest and their signed provenance:

```bash
bash scripts/verify-release-artifacts.sh \
  --checksums release-artifacts/SHA256SUMS \
  release-artifacts/scopeforge-X.Y.Z-source.tar.gz \
  release-artifacts/scopeforge-X.Y.Z-image.tar.gz \
  release-artifacts/scopeforge-X.Y.Z-python-sbom.json \
  release-artifacts/scopeforge-container-sbom.cyclonedx.json
```

`SHA256SUMS` is passed with `--checksums`, not as a payload file: the manifest does not checksum itself. Verify the manifest's own signed provenance separately:

```bash
gh attestation verify release-artifacts/SHA256SUMS \
  --repo SurajKrChauhan/scopeforge \
  --signer-workflow SurajKrChauhan/scopeforge/.github/workflows/release-validation.yml
```

The script verifies the complete checksum manifest before checking each supplied file's GitHub attestation. It also requires every supplied artifact to be in the manifest and stored beside it, preventing an unlisted file from being passed through to provenance verification. It restricts the expected signer to `SurajKrChauhan/scopeforge/.github/workflows/release-validation.yml`. Use `--repo OWNER/REPO` for a fork or a renamed repository, but only when that repository's release workflow is the trusted publisher. A checksum match alone does not establish publisher identity; the attestation check is required.

The script is a consumer-side helper and does not download files, authenticate the GitHub CLI, or establish that a release is safe to deploy. The run ID, tag, commit SHA, successful conclusion and attempt number must be checked against the intended release before trusting the downloaded artifact. Do not run or deploy an artifact solely because these checks pass. Independent verification against a real downloaded tagged-release artifact remains pending until an operator-approved tag has completed the release workflow.


The consumer helper is covered by local integration tests using temporary artifacts and a stub GitHub CLI. Tests verify the expected signer on valid input, and reject modified or unlisted files and files outside the manifest directory before invoking GitHub. A separate negative test confirms that a failed GitHub attestation command returns a non-zero result and never prints the success message. These tests validate local failure handling; they do not simulate GitHub's cryptographic verification service. The release workflow also checks that the generated container SBOM is CycloneDX JSON with a non-empty component inventory before checksumming and attesting it.

## GitHub Actions supply-chain pinning

All external GitHub Actions used by repository workflows are pinned to full 40-character commit SHAs rather than mutable version tags. This makes the action code selected by a workflow reviewable and prevents a moved tag from silently changing the dependency. When updating an action, verify the intended upstream release/tag and resolve it to its full commit SHA, review the upstream change and permissions, update the pin, and run the workflow checks. The repository regression test rejects non-SHA action references in workflow YAML. SHA pinning improves immutability but does not by itself prove an action is safe; continue reviewing upstream code, transitive dependencies, and requested permissions.


## Release workflow permissions and artifact safety

The release workflow grants repository-wide `contents: read`; only the tagged-release job receives the additional `id-token: write`, `attestations: write`, and `artifact-metadata: write` permissions required for provenance. The ordinary test workflow has read-only repository contents. The security workflow grants `security-events: write` only to its CodeQL job, while dependency auditing remains read-only. No workflow receives repository contents write permission.

Before checksumming, the release workflow runs `scripts/validate-release-source.py` against the Git archive. It rejects absolute or traversal paths, symlinks and other non-regular archive entries, sensitive/local-state filename patterns, and PEM private-key markers in file contents. Content scanning is deliberately bounded-memory and is a targeted safeguard, not a general-purpose secret scanner; operators must still prevent credentials and tokens from entering Git history.

The consumer verification helper rejects symlinked checksum manifests and artifacts, duplicate or path-bearing checksum entries, missing manifest files, and artifacts outside the manifest directory before checksum and provenance checks. The manifest format is intentionally limited to flat release filenames. These checks reduce path-substitution and traversal risks; they do not replace independent review of downloaded artifacts or GitHub attestation verification.


## Reproducibility and build identity

The source package helper uses `git archive --format=tar` followed by `gzip -n`; this avoids wall-clock timestamps and output-filename metadata in the gzip stream. Git archive derives tracked-file metadata from the selected commit. The automated integration test builds the same versioned archive twice from one fixed test commit and requires byte-identical output.

The Docker image records `org.opencontainers.image.revision` from the exact tagged commit, alongside its version label. CI checks both labels. The Dockerfile pins the official multi-platform `python:3.11-slim` image index to digest `sha256:e88e9763f943ec1834f992a4b51e0f24500486803e8bc534e5767af9ea65f6ce`; update this digest only after checking the official image manifest and supported architectures. This fixes the base-image selection, but does not by itself make the container byte-reproducible: Python dependencies are not yet fully transitive-locked with hashes, and package installation still depends on the package index. A complete hash-locked dependency environment remains a gate before claiming reproducible image output.

## Python dependency hash locking

The repository retains `requirements.txt` as the human-maintained set of version ranges. The manually triggerable and requirements-change-triggered `.github/workflows/dependency-lock.yml` resolves those inputs on Python 3.11 with pinned pip-tools, emits a fully pinned `requirements.lock` with package hashes, and verifies installation using `pip install --require-hashes`. The generated lock is uploaded as a short-lived workflow artifact so it can be reviewed and committed as a normal source change. Do not hand-edit package versions or invent hashes. Until the generated lock has been reviewed, committed, and adopted by Docker and CI, builds remain dependency-resolution-variable and image byte reproducibility is not claimed.
