# The `brew` branch

This branch is upstream `master` plus the fixes that the CherryMountain Brewery
range needs from minimega. The range runs on [phēnix](https://github.com/sandialabs/sceptre-phenix),
and its guests can be hostile. Nothing from this branch goes upstream directly:
a pull request to upstream has its own branch, as
[CONTRIBUTING.md](CONTRIBUTING.md) says.

To list the commits that upstream does not have:

```bash
git log --reverse --oneline upstream/master..brew
```

Most of them come from another branch of this fork. Such a commit names its
source in the line `(cherry picked from commit ...)`, and a line `[brew: ...]`
says what is different here. Put a new fix on its own branch first, then take it
with `git cherry-pick -x`.

## Move the branch forward

1. Rebase on upstream. Git drops a commit that upstream took unchanged. If
   upstream took another version of a fix, use `git rebase --skip` for it.

   ```bash
   git fetch upstream
   git rebase upstream/master
   ```

2. Run the checks:

   ```bash
   ./scripts/check.bash
   ./scripts/test.bash
   go vet -tags live ./tests/live/...
   prek run --from-ref upstream/master --to-ref HEAD
   ```

3. Push with `git push --force-with-lease origin brew`. The workflow
   [docker.yml](workflows/docker.yml) then publishes the image
   `ghcr.io/<owner of the fork>/minimega` with the tag `brew` and with the short
   commit ID as a tag.

   No other workflow runs on a push to this branch. To test the image with real
   VMs before you use it, start the workflow [live.yml](workflows/live.yml) on
   this branch with **Run workflow** in the **Actions** tab of the fork, and
   give it the new image.

4. Move the pins to the new commit. The rebase takes the old commit off the
   branch, so do not leave a pin behind:

   - `.github/e2e/minimega.ref` in the phēnix fork
   - the minimega image in the range's repository
