# Releasing pqdisco

Releases are cut from `main` by pushing a `vX.Y.Z` tag. `.github/workflows/release.yml` then:

1. checks that the tagged commit is on `main` and that the tag equals `v` + `pqdisco.__version__` (the single version source; `pyproject.toml`
   reads it dynamically);
2. runs the test suite, builds the sdist and wheel, and runs `twine check --strict`;
3. publishes to PyPI through **Trusted Publishing** (OIDC, no API token stored in the repo);
4. creates a GitHub release with the built files and generated notes. Tags containing `a`, `b`
   or `rc` (for example `v2.1.0rc1`) are marked as pre-releases.

## One-time setup

- **PyPI:** on <https://pypi.org/manage/account/publishing/> add a trusted publisher for project
  `pqdisco` with this repository's owner and name, workflow `release.yml`, environment `pypi`.
- **GitHub:** create the `pypi` environment (*Settings → Environments*) and add required reviewers
  so every publish needs a manual approval. Protect `main` and require the `CI` checks (including
  `dco`) before merging. Enable private vulnerability reporting (*Settings → Code security*),
  which `SECURITY.md` relies on.

## Cutting a release

1. Pick the version under [Semantic Versioning](https://semver.org/). Stay on **0.x** until the
   PQDisco Enterprise UI is complete; that milestone ships as **1.0.0** (stable plugin contract).
   On 0.x, bump minor for compatible additions and patch for fixes. After 1.0, removals of
   deprecated APIs need a major version.
2. On a branch, set `__version__` in `src/pqdisco/__init__.py`, and in `CHANGELOG.md` rename
   *Unreleased* to `## X.Y.Z — <summary>` and add a fresh empty *Unreleased* section above it.
   `tests/test_version.py` fails if the changelog has no entry for the current version.
3. Open a pull request, let CI pass, and merge it.
4. Tag the merge commit and push the tag:

   ```bash
   git switch main && git pull
   git tag -s vX.Y.Z -m "pqdisco X.Y.Z"   # -a instead of -s if you do not sign tags
   git push origin vX.Y.Z
   ```

5. Approve the `pypi` deployment in the *Actions* tab when the build job is green.
6. Verify from a clean environment:

   ```bash
   python -m venv /tmp/pqd && /tmp/pqd/bin/pip install "pqdisco==X.Y.Z"
   /tmp/pqd/bin/pqdisco --version
   ```

## If something goes wrong

- **Tag/version mismatch:** delete the tag (`git push --delete origin vX.Y.Z` and
  `git tag -d vX.Y.Z`), fix `__version__` through a pull request, and tag again.
- **Bad release on PyPI:** PyPI files cannot be replaced. Yank the release on PyPI with a
  reason, then ship the fix as the next patch version.
