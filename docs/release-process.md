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
