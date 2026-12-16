# Cutting a release

A release is made by `.github/workflows/release.yml`. Nobody builds release
binaries by hand.

## Once, before the first release

1. On a trusted machine, create the project's signing key with
   [minisign](https://jedisct1.github.io/minisign/):

   ```
   minisign -G -p minisign.pub -s minisign.key
   ```

   Choose a password when asked.
2. Commit the PUBLIC key as `release/minisign.pub`.
3. In the repository settings (Secrets and variables → Actions) create two
   repository secrets:
   - `MINISIGN_SECRET_KEY`: the full contents of `minisign.key` (both lines);
   - `MINISIGN_PASSWORD`: the password of that key.
4. Keep `minisign.key` offline. It is never committed.

## Every release

1. Set the version in `Cargo.toml` (`[workspace.package] version`), run
   `cargo build` so `Cargo.lock` follows, and merge that to `main` with a
   green CI.
2. Tag that commit `v<version>` (for 0.1.0: `v0.1.0`) and push the tag. A
   tag that does not match the version in `Cargo.toml` fails the workflow.
3. The workflow then
   - builds `bmcview` with the release profile for Linux x86_64, macOS arm64,
     macOS x86_64 and Windows x86_64;
   - packs `bmcview-<version>-linux-x86_64.tar.gz`,
     `-macos-arm64.tar.gz`, `-macos-x86_64.tar.gz`, an application bundle
     `-macos-<arch>-app.zip` for each macOS build and
     `-windows-x86_64.zip`;
   - writes `SHA256SUMS` over these six files and signs it
     (`SHA256SUMS.minisig`);
   - verifies: the checksums, the signature against `release/minisign.pub`,
     and, in a network namespace that has only loopback, that the Linux
     binary from the archive starts and that the headless tests of the
     window pass (the tests that start the program start that binary);
   - creates a DRAFT release for the tag with all eight files attached.
4. Read the draft, check the window screenshots of the verify job
   (artefact `release-ui-screenshots`), edit the notes, publish.

A manual run of the workflow (Actions → Release → Run workflow) is a dry
run: it builds and verifies and leaves its files as workflow artefacts, with
no release. Without the signing key it skips the signature; a tag never does.

## What a user checks

```
minisign -V -p minisign.pub -m SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

## Known limits of these builds

- No installer and no package for a distribution.
- macOS: the bundle is signed ad hoc, not with an Apple developer identity,
  and is not notarised; Gatekeeper asks on first start. It has no icon.
- The bundle does not claim `bmcview://` links. Registering them is the
  user's choice: `bmcview link-registration` prints what to add.
- Windows: the program is built as a window application, so a console shows
  the output of `bmcview <verb>` only when it is redirected
  (`bmcview list --json > list.json`, or `| more`).
- The Linux build is made inside Rocky Linux 8 and needs C library 2.28 or
  newer (Rocky/RHEL 8 and 9, Ubuntu 20.04 and later). The workflow fails
  when the binary asks for a newer symbol, and its verify job runs
  `release/el-check.sh` in a Rocky 8 and a Rocky 9 container: the binary
  starts and its window opens on a virtual display. By hand:
  `docker run --rm -v <dir with bmcview>:/b:ro -v $PWD/release/el-check.sh:/el-check.sh:ro quay.io/rockylinux/rockylinux:8 bash /el-check.sh`.
  It is one archive for both, not an RPM. It needs Vulkan or OpenGL drivers (`--software` uses a software
  renderer when one is installed).
