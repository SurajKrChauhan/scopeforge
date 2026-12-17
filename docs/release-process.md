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

The test suite includes release-metadata regression checks for the application version, Dockerfile default, changelog and release checklist. CI derives the Docker build argument from `app.version` rather than a separately hard-coded version, then verifies the resulting OCI label.

## Tagged release validation

A tag push matching `v*` starts `.github/workflows/release-validation.yml`. It rejects non-semantic tags, requires the tag version to match `app/version.py`, and requires a matching `## [X.Y.Z]` section in `CHANGELOG.md`. It then runs the test suite, JavaScript syntax checks, the Python dependency audit, Docker Compose validation, a version-labelled image build, and container liveness/readiness smoke checks. A tag is not considered validated until this workflow succeeds.

After the container smoke test, the workflow packages a Git-tracked source archive, a compressed Docker image archive, and a CycloneDX JSON SBOM for Python requirements. It also scans the exact locally built Docker image with Anchore Syft through the pinned `anchore/sbom-action` release and creates a second CycloneDX SBOM covering the packages detected in the final container image, including OS-level and application packages. The workflow validates that the container SBOM is CycloneDX JSON with a non-empty component list. It then generates and verifies SHA-256 checksums for the source archive, image archive and both SBOMs, rejects secret/local-state path patterns in the source archive, and uploads the complete set as a 30-day GitHub Actions artifact. The container SBOM describes packages detected in the final image; it does not prove that every runtime-loaded component or external service has been inventoried.

The workflow also creates Sigstore-backed SLSA build provenance attestations for the packaged files and verifies each attestation with the GitHub CLI, restricting the expected signer to this repository's release-validation workflow. This requires GitHub artifact-attestation permissions and a public repository under supported GitHub plans. Consumers can independently verify downloaded files with `gh attestation verify FILE --repo SurajKrChauhan/scopeforge`. SHA-256 checksums detect accidental or malicious file changes; signed attestations provide a separate verifiable claim about build origin.

This workflow validates and stores a release candidate only. It does not publish a container image to a registry, create a GitHub Release, deploy production, or run a live external security assessment. Artifacts are retained by GitHub Actions for 30 days.

## Publishing

After the release commit is merged and all required checks pass:

1. Create and push an annotated Git tag named `vX.Y.Z` pointing to that commit.
2. Create a GitHub Release for that tag.
3. Use the matching `CHANGELOG.md` entry as the release notes; call out breaking changes and operational migration steps.
4. Deploy the exact tagged revision and verify `/health`, `/health/ready`, sign-in, and one read-only tool flow.
5. Keep the previous known-good image and a verified database backup available for rollback.

Do not publish a release from a commit with failing or pending required checks. Do not claim a stable release until the tag and GitHub Release actually exist.

## Docker image metadata

The Dockerfile sets OCI title, version, license and source labels. When building a release image, pass the same version explicitly:

- `docker build --build-arg SCOPEFORGE_VERSION=X.Y.Z -t scopeforge:X.Y.Z .`
- `docker image inspect scopeforge:X.Y.Z --format '{{ index .Config.Labels "org.opencontainers.image.version" }}'`


## Independent artifact verification

Download the source archive, image archive, Python SBOM, container-image SBOM and `SHA256SUMS` from the same tagged workflow run. Keep the files together in one directory. Install and authenticate the GitHub CLI, then run:

```bash
bash scripts/verify-release-artifacts.sh \
  scopeforge-X.Y.Z-source.tar.gz \
  scopeforge-X.Y.Z-image.tar.gz \
  scopeforge-X.Y.Z-python-sbom.json \
  scopeforge-container-sbom.cyclonedx.json \
  SHA256SUMS
```

The script verifies the complete checksum manifest before checking each supplied file's GitHub attestation. It also requires every supplied artifact to be in the manifest and stored beside it, preventing an unlisted file from being passed through to provenance verification. It restricts the expected signer to `SurajKrChauhan/scopeforge/.github/workflows/release-validation.yml`. Use `--repo OWNER/REPO` for a fork or a renamed repository, but only when that repository's release workflow is the trusted publisher. A checksum match alone does not establish publisher identity; the attestation check is required.

The script is a consumer-side helper and does not download files, authenticate the GitHub CLI, or establish that a release is safe to deploy. Do not run or deploy an artifact solely because these checks pass. Independent verification against a real downloaded tagged-release artifact remains pending until an operator-approved tag has completed the release workflow.


The consumer helper is covered by local integration tests using temporary artifacts and a stub GitHub CLI. Tests verify the expected signer on valid input, and reject modified or unlisted files and files outside the manifest directory before invoking GitHub. A separate negative test confirms that a failed GitHub attestation command returns a non-zero result and never prints the success message. These tests validate local failure handling; they do not simulate GitHub's cryptographic verification service. The release workflow also checks that the generated container SBOM is CycloneDX JSON with a non-empty component inventory before checksumming and attesting it.

## GitHub Actions supply-chain pinning

All external GitHub Actions used by repository workflows are pinned to full 40-character commit SHAs rather than mutable version tags. This makes the action code selected by a workflow reviewable and prevents a moved tag from silently changing the dependency. When updating an action, verify the intended upstream release/tag and resolve it to its full commit SHA, review the upstream change and permissions, update the pin, and run the workflow checks. The repository regression test rejects non-SHA action references in workflow YAML. SHA pinning improves immutability but does not by itself prove an action is safe; continue reviewing upstream code, transitive dependencies, and requested permissions.


## Release workflow permissions and artifact safety

The release workflow grants repository-wide `contents: read`; only the tagged-release job receives the additional `id-token: write`, `attestations: write`, and `artifact-metadata: write` permissions required for provenance. The ordinary test workflow has read-only repository contents. The security workflow grants `security-events: write` only to its CodeQL job, while dependency auditing remains read-only. No workflow receives repository contents write permission.

Before checksumming, the release workflow runs `scripts/validate-release-source.py` against the Git archive. It rejects absolute or traversal paths, symlinks and other non-regular archive entries, sensitive/local-state filename patterns, and PEM private-key markers in file contents. Content scanning is deliberately bounded-memory and is a targeted safeguard, not a general-purpose secret scanner; operators must still prevent credentials and tokens from entering Git history.

The consumer verification helper rejects symlinked checksum manifests and artifacts, duplicate or path-bearing checksum entries, missing manifest files, and artifacts outside the manifest directory before checksum and provenance checks. The manifest format is intentionally limited to flat release filenames. These checks reduce path-substitution and traversal risks; they do not replace independent review of downloaded artifacts or GitHub attestation verification.
