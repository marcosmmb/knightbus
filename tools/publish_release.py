#!/usr/bin/env python3
"""Collect native packages. Only --publish on a verified merge can write to GitHub."""
import argparse
import json
import os
from pathlib import Path
import subprocess

import release
import release_assets
import release_pr


def api(endpoint, method="GET", **fields):
    command = ["gh", "api", "repos/{owner}/{repo}/" + endpoint, "--method", method]
    if fields:
        command.extend(["--input", "-"])
    result = subprocess.check_output(command, input=json.dumps(fields), encoding="utf-8")
    return json.loads(result) if result else None


def releases():
    pages = subprocess.check_output(["gh", "api", "--paginate", "--slurp",
                                     "repos/{owner}/{repo}/releases"], encoding="utf-8")
    return [item for page in json.loads(pages) for item in page]


def check_tag(tag, commit, create=False):
    ref = f"refs/tags/{tag}"
    matches = api("git/matching-refs/tags/" + tag)
    for match in matches:
        if match["ref"] == ref:
            if match["object"]["sha"] != commit:
                raise ValueError(f"Refusing to move {tag}")
            return
    if not create:
        raise ValueError(f"Missing tag {tag}")
    api("git/refs", "POST", ref=ref, sha=commit)


def notes(tag, commit, signing):
    text = [
        f"<!-- knightbus-release {commit} -->",
        "Download **desktop** for the optional UI, **service** for the daemon and CLI, "
        "or **sdk** for development. Reuse a compatible local service or install it separately. "
        "Native drivers are separate.",
        f"\n[Installation and compatibility](https://github.com/{os.environ['GITHUB_REPOSITORY']}/blob/{tag}/docs/releases.md)\n",
        "### Publisher signatures",
        *[f"- {system} — {mode}" for system, mode in signing.items()],
    ]
    if signing["macos"] == "adhoc":
        text.append("\n**macOS** has no verified publisher or notarization. "
                    "These packages cannot install the privileged USB service.")
    if signing["windows"] == "unsigned":
        text.append("\n**Windows** has no verified publisher. Windows may warn or block installation.")
    text.append("\nCheck SHA256SUMS before installation. Checksums alone do not verify publisher identity.")
    return "\n".join(text) + "\n\n"


def latest(tag, existing):
    version = tag.removeprefix("v")
    if "-rc." in version:
        return False
    for item in existing:
        other = item["tag_name"].removeprefix("v")
        if (not item["draft"] and not item["prerelease"] and release_pr.VERSION.fullmatch(other)
                and release_pr.order(other) > release_pr.order(version)):
            return False
    return True


def publish(directory, tag, commit, signing):
    existing = releases()
    matches = [item for item in existing if item["tag_name"] == tag]
    body = notes(tag, commit, signing)
    candidate = "-rc." in tag
    if matches:
        draft, = matches
        if (not draft["draft"] or draft["prerelease"] != candidate
                or not (draft["body"] or "").replace("\r\n", "\n").startswith(body.rstrip())):
            raise ValueError("Refusing to change a published release or unrelated draft")
    check_tag(tag, commit, create=True)
    if not matches:
        draft = api("releases", "POST", tag_name=tag, target_commitish=commit, draft=True,
                    prerelease=candidate, name="KnightBus " + tag, body=body,
                    generate_release_notes=True, make_latest="false")

    endpoint = f"releases/{draft['id']}"
    expected = {file.name: "sha256:" + release_assets.digest(file) for file in directory.iterdir()}
    missing = set(expected)
    for asset in api(endpoint + "/assets"):
        name = asset["name"]
        if name not in expected:
            raise ValueError(f"Unexpected draft asset {name}")
        if asset.get("digest") == expected[name] and asset["state"] == "uploaded":
            missing.remove(name)
        else:
            # Only this workflow's incomplete draft can be repaired on retry.
            api(f"releases/assets/{asset['id']}", "DELETE")
    if missing:
        subprocess.run(["gh", "release", "upload", tag,
                        *(str(directory / name) for name in sorted(missing))], check=True)
    uploaded = api(endpoint + "/assets")
    if (len(uploaded) != len(expected)
            or {a["name"]: a["digest"] for a in uploaded if a["state"] == "uploaded"} != expected):
        raise ValueError("GitHub did not confirm all expected asset digests")
    check_tag(tag, commit)
    result = api(endpoint, "PATCH", draft=False, prerelease=candidate,
                 make_latest="true" if latest(tag, existing) else "false")
    print(result["html_url"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    commit = release_pr.git("rev-parse", "HEAD")
    if args.publish:
        tag = release_pr.verify(os.environ["RELEASE_BRANCH"])
        signing = release_assets.signing_policy()
    else:
        tag = f"v{release.VERSION}-{commit[:release.BUILD_COMMIT_LENGTH]}"
        signing = dict(macos="adhoc", windows="unsigned", linux="unsigned")
    release_assets.assemble(args.inputs, args.output, os.environ["GITHUB_REPOSITORY"], tag, commit,
                            signing, official=args.publish)
    if args.publish:
        publish(args.output, tag, commit, signing)
    else:
        print("Verified review downloads", args.output)


if __name__ == "__main__":
    main()
