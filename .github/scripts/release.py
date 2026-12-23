"""Fail-closed release validation and additive asset publication.

This script can be tested without touching a registry or repository.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


def package_version(manifest):
    with open(manifest, "rb") as stream:
        package = tomllib.load(stream)["package"]
    if package["name"] != "portlink":
        raise ValueError("expected portlink Cargo package")
    return package["version"]


def validate_tag(manifest, tag):
    version = package_version(manifest)
    if tag != f"v{version}":
        raise ValueError(f"release tag {tag!r} must be v{version}")
    return version


def get_json(url, headers):
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=30) as response:
            if response.status != 200:
                raise RuntimeError(f"unexpected HTTP {response.status} for {url}")
            return json.load(response)
    except HTTPError as error:
        if error.code == 404:
            return None
        raise


def crate_published(version):
    response = get_json(
        f"https://crates.io/api/v1/crates/portlink/{quote(version, safe='')}",
        {"User-Agent": "portlink-release-workflow"},
    )
    if response is None:
        return False
    if response.get("version", {}).get("num") != version:
        raise RuntimeError("crates.io did not return the requested package version")
    return True


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def release_api(repo, tag):
    return get_json(
        f"https://api.github.com/repos/{repo}/releases/tags/{quote(tag, safe='')}",
        {
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )


def gh(*arguments):
    subprocess.run(["gh", "release", *arguments], check=True)


def remote_digest(tag, asset):
    value = asset.get("digest")
    if value and value.startswith("sha256:"):
        return value.removeprefix("sha256:")
    # Older release assets may not expose a server-side digest.
    with tempfile.TemporaryDirectory() as directory:
        gh("download", tag, "--pattern", asset["name"], "--dir", directory)
        return digest(Path(directory) / asset["name"])


ASSETS = (
    "portlink-client-linux-x86_64.tar.gz",
    "portlink-client-windows-x86_64.zip",
    "portlink-linux-x86_64.tar.gz",
    "portlink-server-linux-x86_64.tar.gz",
)


def prepare_assets(directory):
    archives = [directory / name for name in sorted(ASSETS)]
    expected = set(ASSETS)
    found = {path.name for path in directory.iterdir()}
    if expected != found:
        raise RuntimeError(f"unexpected artifact set: {found ^ expected}")
    checksums = directory / "SHA256SUMS.txt"
    checksums.write_text(
        "".join(f"{digest(path)}  {path.name}\n" for path in archives),
        encoding="ascii",
    )
    return [*archives, checksums]


def missing_assets(tag, files, release):
    existing = {asset["name"]: asset for asset in release["assets"]}
    missing = []
    # Validate all existing assets before performing ANY upload.
    for path in files:
        asset = existing.get(path.name)
        if asset is None:
            missing.append(path)
        elif remote_digest(tag, asset) != digest(path):
            raise RuntimeError(
                f"existing release asset {path.name!r} differs from this build; "
                "refusing to overwrite any existing asset"
            )
    return missing


def publish_release(repo, tag, directory):
    files = prepare_assets(directory)
    existing = release_api(repo, tag)
    if existing is None:
        gh("create", tag, "--verify-tag", "--title", f"PortLink {tag}",
           "--generate-notes", *map(str, files))
        return
    missing = missing_assets(tag, files, existing)
    if missing:
        gh("upload", tag, *map(str, missing))
    else:
        print(f"All assets for {tag} already match; nothing to upload.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tag = commands.add_parser("validate-tag")
    tag.add_argument("manifest")
    tag.add_argument("tag")
    crate = commands.add_parser("check-crate")
    crate.add_argument("version")
    release = commands.add_parser("publish-release")
    release.add_argument("repo")
    release.add_argument("tag")
    release.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "validate-tag":
        print(validate_tag(args.manifest, args.tag))
    elif args.command == "check-crate":
        print(str(crate_published(args.version)).lower())
    else:
        publish_release(args.repo, args.tag, args.directory)


if __name__ == "__main__":
    main()
