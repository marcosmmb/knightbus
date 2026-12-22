"""Target-filtered Cargo build inventory and original dependency license texts.

Includes build dependencies (not a claim that every package is linked). Dev-only
edges are excluded. SPDX licenseConcluded remains NOASSERTION: declared licenses
and the accompanying texts are evidence, not an automated legal conclusion.
"""
import datetime
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time
import tomllib
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
NOTICE_PINS = ROOT / "tools/release-notices.json"
NOTICE_TIMEOUT_SECONDS = 15
NOTICE_ATTEMPTS = 3
MAX_NOTICE_BYTES = 256 * 1024  # Bound downloads well above the largest pinned text.


@cache
def download_notice(source, digest):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+/[0-9a-f]{40}/[\w./-]+", source) or ".." in source:
        raise ValueError(f"Expected an immutable GitHub source: {source}")
    url = "https://raw.githubusercontent.com/" + source
    for attempt in range(NOTICE_ATTEMPTS):
        try:
            with urllib.request.urlopen(url, timeout=NOTICE_TIMEOUT_SECONDS) as response:
                data = response.read(MAX_NOTICE_BYTES + 1)
            break
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt + 1 == NOTICE_ATTEMPTS:
                raise RuntimeError(f"Cannot retrieve required notice: {source}") from error
            time.sleep(attempt + 1)
    if not data or len(data) > MAX_NOTICE_BYTES or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Invalid release notice: {source}")
    return data


def pinned_notices(package, pins):
    key = f"{package['name']}@{package['version']}"
    files = {}
    for group in pins:
        if key in group["packages"]:
            for source, digest in group["files"].items():
                name = Path(source).name
                if name in files:
                    raise ValueError(f"Duplicate notice for {key}: {name}")
                files[name] = download_notice(source, digest)
    if not files:
        raise ValueError(f"Dependency has no bundled license text: {key}")
    # A pinned licensing overview can link to the terms without containing them.
    # Check the reviewed fallback set, including separate copyright files.
    text = " ".join(b" ".join(files.values()).decode("utf-8").lower().split())
    required = {
        "MIT": ("permission is hereby granted", "the software is provided", "copyright"),
        "Apache-2.0": ("apache license", "end of terms and conditions"),
        "Zlib": ("the origin of this software", "this notice may not be removed"),
        "MPL-2.0": ("mozilla public license", "exhibit b"),
        "BSD-3-Clause": ("redistribution and use", "neither the name", "copyright"),
    }
    for license_id in package["license"].replace("/", " OR ").split(" OR "):
        if license_id not in required or not all(part in text for part in required[license_id]):
            raise ValueError(f"Incomplete {license_id} terms for {key}")
    return files


def json_write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def dependencies(metadata, roots):
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    pending = [p["id"] for p in packages.values() if p["name"] in roots and p["source"] is None]
    if len(pending) != len(roots):
        raise ValueError("Missing or ambiguous inventory roots")
    visited, edges = set(), set()
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        for edge in nodes[current]["deps"]:
            if any(k["kind"] != "dev" for k in edge["dep_kinds"]):
                edges.add((current, edge["pkg"]))
                pending.append(edge["pkg"])
    return [packages[key] for key in sorted(visited)], sorted(edges)


def license_files(package):
    root = Path(package["manifest_path"]).parent.resolve()
    found = set()
    if package.get("license_file"):
        found.add(root / package["license_file"])
    # Include notices for bundled native code, not only each Rust crate's license.
    for path in root.rglob("*"):
        if re.match(r"^(licen[sc]e|copying|notice|copyright)([._-]|$)", path.name, re.I) and path.is_file() and path.suffix.lower() != ".rs":
            found.add(path)
    for path in sorted(found):
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError(f"License outside dependency: {package['name']}")
        yield path, path.relative_to(root)


def inventory(output, manifest, target, roots, commit, epoch, features=()):
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
               "--manifest-path", str(ROOT / manifest)]
    if features:
        command += ["--features", ",".join(features)]
    metadata = json.loads(subprocess.check_output(command, cwd=ROOT))
    packages, edges = dependencies(metadata, roots)
    lock = tomllib.loads((ROOT / manifest).with_name("Cargo.lock").read_text())
    checksums = {(p["name"], p["version"], p.get("source")): p.get("checksum") for p in lock["package"]}
    identifiers = {p["id"]: "SPDXRef-" + hashlib.sha256(
        (p["name"] + "@" + p["version"] + "@" + (p["source"] or commit)).encode()).hexdigest()[:24]
        for p in packages}
    entries, report = [], []
    license_root = output / "licenses"
    license_root.mkdir()
    pins = json.loads(NOTICE_PINS.read_text())
    for p in packages:
        external = p["source"] is not None
        checksum = checksums.get((p["name"], p["version"], p["source"]))
        if external and (not p.get("license") and not p.get("license_file")):
            raise ValueError(f"Dependency lacks license metadata: {p['name']}")
        if external and (not p["source"].startswith("registry+") or not checksum):
            raise ValueError(f"Unpinned or unsupported dependency source: {p['name']}")
        identifier = identifiers[p["id"]]
        item = dict(SPDXID=identifier, name=p["name"], versionInfo=p["version"],
                    downloadLocation=f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download" if external else "NOASSERTION",
                    filesAnalyzed=False, licenseConcluded="NOASSERTION",
                    licenseDeclared=(p.get("license") or "NOASSERTION").replace("/", " OR "), copyrightText="NOASSERTION")
        if checksum:
            item["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
        if external:
            item["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                     "referenceLocator": f"pkg:cargo/{p['name']}@{p['version']}"}]
            texts = {relative: path.read_bytes() for path, relative in license_files(p)}
            if not texts:
                texts = pinned_notices(p, pins)
            # Supply exact published source for dependencies with file-level
            # copyleft, including their existing source copyright notices.
            if "MPL" in (p.get("license") or ""):
                cache = Path(p["manifest_path"]).parent
                archive = cache.parents[2] / "cache" / cache.parent.name / f"{p['name']}-{p['version']}.crate"
                if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
                    raise ValueError("Corresponding source checksum mismatch")
                (output / "sources").mkdir(exist_ok=True)
                shutil.copyfile(archive, output / "sources" / archive.name)
        else:
            texts = {"LICENSE": (ROOT / "LICENSE").read_bytes()}
        copied = []
        for relative, data in texts.items():
            destination = license_root / identifier / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            copied.append(destination.relative_to(output).as_posix())
        report.append({"name": p["name"], "version": p["version"], "source": p["source"] or "KnightBus",
                       "declared_license": p.get("license"), "texts": copied})
        entries.append(item)
    document = dict(spdxVersion="SPDX-2.3", dataLicense="CC0-1.0", SPDXID="SPDXRef-DOCUMENT",
                    name=f"KnightBus {'+'.join(roots)} {target} build dependencies",
                    documentNamespace=f"https://github.com/marcosmmb/knightbus/sbom/{commit}/{target}/{'-'.join(roots)}",
                    creationInfo={"creators": ["Tool: knightbus-release"],
                                  "created": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
                    packages=entries,
                    relationships=[{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                                    "relatedSpdxElement": identifiers[p["id"]]} for p in packages if p["name"] in roots]
                    + [{"spdxElementId": identifiers[a], "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": identifiers[b]} for a, b in edges])
    json_write(output / "sbom.spdx.json", document)
    json_write(output / "dependency-licenses.json", report)
    # Rust's standard library is linked into the artifacts but is not a Cargo
    # package. Retain the toolchain's full runtime copyright/license inventory.
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    rust_docs = sysroot / "share/doc/rust"
    shutil.copytree(rust_docs / "licenses", license_root / "rust-runtime")
    shutil.copyfile(rust_docs / "COPYRIGHT-library.html", license_root / "rust-runtime/COPYRIGHT-library.html")
    (output / "THIRD-PARTY-NOTICES.txt").write_text(
        "Target-filtered Cargo build inventory, including build dependencies.\n"
        "Original license and notice texts are in licenses/. See dependency-licenses.json.\n"
        "Rust runtime notices are in licenses/rust-runtime/COPYRIGHT-library.html.\n"
        "Operating system frameworks and separately installed drivers are external\n"
        "prerequisites, not included Cargo dependencies.\n\n" +
        "\n".join(f"{p['name']} {p['version']}: {p.get('license') or 'see license file'}" for p in packages) + "\n",
        encoding="utf-8")
