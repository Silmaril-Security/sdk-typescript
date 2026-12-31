#!/usr/bin/env python3
"""Exercise release decisions with local stubs for Git and the registries."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]

STUBS = """
git() {
  [[ "$*" == "ls-remote --exit-code --tags origin refs/tags/$TAG" ]] || return 99
  return "$TAG_STATUS"
}
node() {
  echo "${TAG#v}"
}
sleep() { :; }
npm() {
  if [[ "$*" == "view @silmaril-security/sdk dist-tags --json --prefer-online" ]]; then
    [[ "$LATEST" != unavailable ]] || return 3
    echo "$TAGS"
    return 0
  fi
  if [[ "$*" == "publish ./dist-package/sdk.tgz --access public --tag $NPM_DIST_TAG" ]]; then
    printf '%s\n' "$NPM_DIST_TAG" > "$RUNNER_TEMP/publish-tag"
    return "$PUBLISH_STATUS"
  fi
  if [[ "$*" == "view @silmaril-security/sdk@$NPM_VERSION dist.integrity --prefer-online --fetch-retries=0 --fetch-timeout=10000" ]]; then
    if [[ ! -e "$RUNNER_TEMP/publish-tag" ]]; then
      case "$EXISTING_INTEGRITY" in
        missing) echo E404 >&2; return 1 ;;
        unavailable) echo E503 >&2; return 1 ;;
        *) echo "$EXISTING_INTEGRITY"; return 0 ;;
      esac
    fi
    local attempt=1
    if [[ -f "$RUNNER_TEMP/lookup-attempt" ]]; then
      attempt=$(( $(cat "$RUNNER_TEMP/lookup-attempt") + 1 ))
    fi
    echo "$attempt" > "$RUNNER_TEMP/lookup-attempt"
    if (( attempt <= LOOKUP_FAILURES )) || [[ -z "$REGISTRY_INTEGRITY" ]]; then
      echo "registry metadata unavailable" >&2
      return 3
    fi
    printf '%s\n' "$REGISTRY_INTEGRITY"
    return 0
  fi
  [[ "$*" == "view @silmaril-security/sdk@${TAG#v} version --json" ]] || return 99
  case "$REGISTRY_STATUS" in
    200) echo '"1.2.3"' ;;
    404) echo E404 >&2; return 1 ;;
    *) echo E503 >&2; return 1 ;;
  esac
}
gh() {
  if [[ "$*" == "api --include repos/$GITHUB_REPOSITORY/releases/tags/$TAG" ]]; then
    echo "HTTP/2.0 $RELEASE_STATUS stub"
    [[ "$RELEASE_STATUS" == 200 ]]
  elif [[ "$*" == "release create $TAG --verify-tag --title $TAG --notes Release $TAG --prerelease=$PRERELEASE" ]]; then
    touch "$RUNNER_TEMP/create-attempted"
    [[ "$TAG_STATUS" == 0 ]] || return 1
    touch "$RUNNER_TEMP/release-created"
  else
    return 99
  fi
}
"""


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
        self.plan = next(step["run"] for step in jobs["plan"]["steps"] if step.get("id") == "plan")
        self.publish = next(step["run"] for step in jobs["publish"]["steps"] if step.get("name") == "Publish to the selected npm channel")
        self.release = next(step["run"] for step in jobs["github_release"]["steps"] if "run" in step)

    def run_step(self, step, workdir, *, tag, registry=200, release=200, version="1.2.3",
                 dist_tag="latest", publish_status=0, integrity="", lookup_failures=0, latest="1.2.2",
                 existing_integrity="missing", next_version=None, tag_response=None):
        env = {
            **os.environ,
            "GITHUB_OUTPUT": str(workdir / "output"),
            "GITHUB_REPOSITORY": "example/sdk",
            "RUNNER_TEMP": str(workdir),
            "TAG": f"v{version}",
            "NPM_DIST_TAG": dist_tag,
            "NPM_VERSION": version,
            "LATEST": latest,
            "TAGS": json.dumps(tag_response if tag_response is not None else {"latest": latest, **({"next": next_version} if next_version is not None else {})}),
            "EXISTING_INTEGRITY": existing_integrity,
            "PUBLISH_STATUS": str(publish_status),
            "REGISTRY_INTEGRITY": integrity,
            "LOOKUP_FAILURES": str(lookup_failures),
            "PRERELEASE": str(dist_tag == "next").lower(),
            "TAG_STATUS": str(tag),
            "REGISTRY_STATUS": str(registry),
            "RELEASE_STATUS": str(release),
        }
        return subprocess.run(
            ["bash", "-c", STUBS + step], cwd=workdir, env=env,
            text=True, capture_output=True, check=False,
        )

    def test_plan_distinguishes_missing_versions_from_lookup_failures(self):
        cases = [
            (0, 200, 0, "false", "true"),
            (2, 404, 0, "true", "false"),
            (0, 404, 1, None, None),
            (2, 200, 1, None, None),
            (128, 404, 128, None, None),
            (2, 503, 1, None, None),
        ]
        for tag, registry, exit_code, should_release, reconcile in cases:
            with self.subTest(tag=tag, registry=registry), tempfile.TemporaryDirectory() as temp:
                output = Path(temp) / "output"
                result = self.run_step(self.plan, Path(temp), tag=tag, registry=registry)
                self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                if exit_code:
                    self.assertFalse(output.exists())
                    continue
                self.assertEqual(dict(line.split("=", 1) for line in output.read_text().splitlines()), {
                    "should_release": should_release,
                    "reconcile_release": reconcile,
                    "version": "1.2.3",
                    "tag": "v1.2.3",
                    "dist_tag": "latest",
                })

    def test_publish_uses_the_planned_channel(self):
        for version, expected in (("1.2.3", "latest"), ("1.3.0-rc.1", "next")):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                plan = self.run_step(self.plan, workdir, tag=2, registry=404, version=version)
                self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)
                outputs = dict(line.split("=", 1) for line in (workdir / "output").read_text().splitlines())
                self.assertEqual(outputs["dist_tag"], expected)
                self.qualified_tarball(workdir)
                publish = self.run_step(self.publish, workdir, tag=2, version=version, dist_tag=outputs["dist_tag"])
                self.assertEqual(publish.returncode, 0, publish.stdout + publish.stderr)
                self.assertEqual((workdir / "publish-tag").read_text().strip(), expected)

                release = self.run_step(self.release, workdir, tag=0, release=404,
                                        version=version, dist_tag=outputs["dist_tag"])
                self.assertEqual(release.returncode, 0, release.stdout + release.stderr)
                self.assertTrue((workdir / "release-created").exists())

    def test_prerelease_rechecks_next_before_publishing(self):
        for current, allowed in [
            (None, True), ("1.3.0-beta.11", True), ("1.3.0-rc.2", True),
            ("1.3.0-rc.11", False), ("1.3.0-rc.10.1", False), ("1.3.0", False),
            ("1.4.0-alpha", False), ("invalid", False),
        ]:
            with self.subTest(current=current), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                self.qualified_tarball(workdir)
                result = self.run_step(self.publish, workdir, tag=2, version="1.3.0-rc.10",
                                       dist_tag="next", next_version=current)
                self.assertEqual(result.returncode == 0, allowed, result.stdout + result.stderr)
                self.assertEqual((workdir / "publish-tag").exists(), allowed)

    def test_npm_12_accepts_one_package_and_preserves_channel_order(self):
        for response, channel, allowed in [
            ([{"latest": "1.2.1"}], "latest", True),
            ([{"latest": "1.2.4"}], "latest", False),
            ([{"latest": "1.2.1", "next": "1.2.3-rc.2"}], "next", False),
            ([], "latest", False),
            ([{"latest": "1.2.1"}, {"latest": "1.2.2"}], "latest", False),
            (["1.2.1"], "latest", False),
        ]:
            with self.subTest(response=response), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                self.qualified_tarball(workdir)
                result = self.run_step(self.publish, workdir, tag=2, dist_tag=channel,
                                       version="1.2.3" if channel == "latest" else "1.2.3-rc.1",
                                       tag_response=response)
                self.assertEqual(result.returncode == 0, allowed, result.stdout + result.stderr)
                self.assertEqual((workdir / "publish-tag").exists(), allowed)

    def test_stable_publish_rechecks_latest_under_release_lock(self):
        for latest, allowed in [
            ("1.9.9", True), ("1.10.1", False), ("2.0.0", False),
            ("", False), ("unavailable", False), ("1.10.1-rc.1", False),
        ]:
            with self.subTest(latest=latest), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                self.qualified_tarball(workdir)
                result = self.run_step(self.publish, workdir, tag=2, version="1.10.0", latest=latest)
                self.assertEqual(result.returncode == 0, allowed, result.stdout + result.stderr)
                self.assertEqual((workdir / "publish-tag").exists(), allowed)

    @staticmethod
    def qualified_tarball(workdir):
        package = workdir / "dist-package" / "sdk.tgz"
        package.parent.mkdir()
        content = b"qualified npm distribution"
        package.write_bytes(content)
        checksum = base64.b64encode(hashlib.sha512(content).digest()).decode("ascii")
        return f"sha512-{checksum}"

    def test_rerun_recovers_the_exact_upload_without_moving_latest(self):
        for latest in ("1.2.4", "unavailable"):
            with self.subTest(latest=latest), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                exact = self.qualified_tarball(workdir)
                result = self.run_step(self.publish, workdir, tag=2, latest=latest, existing_integrity=exact)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((workdir / "publish-tag").exists())

    def test_unconfirmed_registry_state_does_not_start_a_publish(self):
        for integrity in ("sha512-other", "unavailable", ""):
            with self.subTest(integrity=integrity), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                self.qualified_tarball(workdir)
                result = self.run_step(self.publish, workdir, tag=2, existing_integrity=integrity)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((workdir / "publish-tag").exists())

    def test_failed_publish_accepts_only_the_qualified_tarball(self):
        for registry_artifact in ("exact", "different", "missing"):
            with self.subTest(registry_artifact=registry_artifact), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                exact = self.qualified_tarball(workdir)
                integrity = {
                    "exact": exact,
                    "different": "sha512-other",
                    "missing": "",
                }[registry_artifact]
                result = self.run_step(self.publish, workdir, tag=2, publish_status=1, integrity=integrity)
                self.assertEqual(result.returncode, 0 if registry_artifact == "exact" else 1,
                                 result.stdout + result.stderr)

    def test_failed_publish_retries_missing_integrity_but_rejects_a_mismatch_immediately(self):
        for lookup_failures, matches, expected_attempts, expected_exit in (
            (2, True, 3, 0), (0, False, 1, 7), (5, True, 5, 7),
        ):
            with self.subTest(lookup_failures=lookup_failures, matches=matches), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                exact = self.qualified_tarball(workdir)
                result = self.run_step(
                    self.publish, workdir, tag=2, publish_status=7,
                    integrity=exact if matches else "sha512-other",
                    lookup_failures=lookup_failures,
                )
                self.assertEqual(result.returncode, expected_exit, result.stdout + result.stderr)
                self.assertEqual(int((workdir / "lookup-attempt").read_text()), expected_attempts)
                if lookup_failures == 5:
                    self.assertIn("registry metadata unavailable", result.stderr)

    def test_build_metadata_is_rejected(self):
        for version in ("1.3.0+build.1", "1.3.0-rc.1+build.2"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                result = self.run_step(self.plan, Path(temp), tag=2, registry=404, version=version)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid package version", result.stdout)
                self.assertFalse((Path(temp) / "output").exists())

    def test_release_is_created_only_for_missing_metadata_and_an_existing_tag(self):
        for status, tag, exit_code, attempted, created in [
            (200, 0, 0, False, False),
            (404, 0, 0, True, True),
            (404, 2, 1, True, False),
            (403, 0, 1, False, False),
            (500, 0, 1, False, False),
        ]:
            with self.subTest(status=status, tag=tag), tempfile.TemporaryDirectory() as temp:
                workdir = Path(temp)
                result = self.run_step(self.release, workdir, tag=tag, release=status)
                self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                self.assertEqual((workdir / "create-attempted").exists(), attempted)
                self.assertEqual((workdir / "release-created").exists(), created)
                if status in (403, 500):
                    self.assertIn(f"HTTP/2.0 {status}", result.stderr)


if __name__ == "__main__":
    unittest.main()
