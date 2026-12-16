#!/usr/bin/env python3
"""Exercise release decisions with local stubs for Git and the registries."""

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
npm() {
  if [[ "$*" == "publish ./dist-package/*.tgz --access public --tag $NPM_DIST_TAG" ]]; then
    printf '%s\n' "$NPM_DIST_TAG" > "$RUNNER_TEMP/publish-tag"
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

    def run_step(self, step, workdir, *, tag, registry=200, release=200, version="1.2.3", dist_tag="latest"):
        env = {
            **os.environ,
            "GITHUB_OUTPUT": str(workdir / "output"),
            "GITHUB_REPOSITORY": "example/sdk",
            "RUNNER_TEMP": str(workdir),
            "TAG": f"v{version}",
            "NPM_DIST_TAG": dist_tag,
            "PRERELEASE": str(dist_tag == "next").lower(),
            "TAG_STATUS": str(tag),
            "REGISTRY_STATUS": str(registry),
            "RELEASE_STATUS": str(release),
        }
        return subprocess.run(
            ["bash", "-c", STUBS + step], cwd=ROOT, env=env,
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
                publish = self.run_step(self.publish, workdir, tag=2, version=version, dist_tag=outputs["dist_tag"])
                self.assertEqual(publish.returncode, 0, publish.stdout + publish.stderr)
                self.assertEqual((workdir / "publish-tag").read_text().strip(), expected)

                release = self.run_step(self.release, workdir, tag=0, release=404,
                                        version=version, dist_tag=outputs["dist_tag"])
                self.assertEqual(release.returncode, 0, release.stdout + release.stderr)
                self.assertTrue((workdir / "release-created").exists())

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
