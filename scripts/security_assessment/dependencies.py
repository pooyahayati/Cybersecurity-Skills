"""Exact, bounded npm lock inventory. No reachability or installed-state claim."""

import re
from urllib.parse import quote

from security_runtime.common import canonical, digest, parse, require, sha256, text

NUMBER=r'(?:0|[1-9][0-9]*)'
PRERELEASE=r'(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
SEMVER=re.compile(NUMBER+r'\.'+NUMBER+r'\.'+NUMBER+r'(?:-'+PRERELEASE+r'(?:\.'+PRERELEASE+r')*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')

PACKAGE=r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+'
LOCATION=re.compile(r'(?:node_modules/'+PACKAGE+r'/)*node_modules/('+PACKAGE+r')')


def npm_name(location, item):
    """Keep the installation path as evidence, never as an override of a declared name."""
    match=LOCATION.fullmatch(location)
    if not match or item.get("link"):
        return None
    name=item.get("name",match[1])
    if not isinstance(name,str) or len(name)>214 or not re.fullmatch(PACKAGE,name):
        return None
    if any(part in (".","..") for part in name.split("/") + location.split("/")):
        return None
    return name


def inventory(raw, path="package-lock.json"):
    lock = parse(raw, 4 * 1024**2)
    require(type(lock.get("lockfileVersion")) is int and lock['lockfileVersion'] in (2, 3) and isinstance(lock.get("packages"), dict), "unsupported npm lock format")
    require(len(lock["packages"]) <= 10000, "inventory exceeds limit")
    components, gaps = [], []
    for location, item in lock["packages"].items():
        if location == "": continue
        require(isinstance(item, dict), "invalid package entry")
        name = npm_name(location,item)
        if name is None:
            gaps.append({"path": location, "reason": "unresolved package identity, link or unsupported location"})
            continue
        version = item.get("version")
        if not isinstance(version, str) or len(version)>128 or not SEMVER.fullmatch(version):
            gaps.append({"path": location, "reason": "unresolved, linked or unsupported exact version"})
            continue
        identity = {"lockfile": path, "location": location, "name": name, "version": version}
        components.append({**identity, "id": digest(identity), "purl": "pkg:npm/" + quote(name, safe="/") + "@" + quote(version, safe="")})
    require(components or gaps, "empty dependency inventory does not establish coverage")
    return {"profile": "npm-lock-v2-v3", "boundary": "lockfile-declared-not-installed", "input_sha256": sha256(raw),
            "components": components, "gaps": gaps, "completeness": "partial" if gaps else "selected-lockfile-entries"}


def normalize(report, selected, tool_version, metadata):
    require(report.get("SchemaVersion") == 2 and isinstance(report.get("Results"), list), "unsupported scanner output")
    by_identity = {}
    for component in selected["components"]:
        by_identity.setdefault((component["name"],component["version"]),[]).append(component)
    expected = set(by_identity)
    finding_bytes = 0
    observed, findings = set(), []
    require(len(report["Results"]) <= 16, "unexpected scan scope")
    for row in report["Results"]:
        require(row.get("Type") == "npm" and row.get("Target") == "package-lock.json", "scanner target differs from selected lockfile")
        packages = row.get("Packages")
        require(isinstance(packages, list) and len(packages) <= 10000, "scanner inventory unavailable")
        for package in packages:
            pair = (package.get("Name"), package.get("Version"))
            require(pair in expected, "scanner component differs from exact inventory")
            observed.add(pair)
        for finding in row.get("Vulnerabilities") or []:
            pair = (finding.get("PkgName"), finding.get("InstalledVersion"))
            require(pair in expected, "vulnerability lacks an exact selected component")
            for c in by_identity[pair]:
                row_finding={"component_id": c["id"], "location": c["location"], "name": c["name"], "version": c["version"],
                    "advisory": text(finding.get("VulnerabilityID"), 256), "severity": text(finding.get("Severity"), 32),
                    "fixed_versions": str(finding.get("FixedVersion", ""))[:512]}
                finding_bytes += len(canonical(row_finding)) + 1
                require(finding_bytes<=8*1024**2, "expanded dependency findings exceed output limit")
                findings.append(row_finding)
    require(observed == expected, "scanner did not account for every selected component")
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [{"name": "cybersecurity-skills:boundary", "value": selected["boundary"]},
            {"name": "cybersecurity-skills:completeness", "value": selected["completeness"]}]},
        "components": [{"type": "library", "bom-ref": c["id"], "name": c["name"], "version": c["version"], "purl": c["purl"],
            "properties": [{"name": "cybersecurity-skills:lock-location", "value": c["location"]}]} for c in selected["components"]]}
    return {"schema_version": 1, "adapter": "c2-trivy-npm", "tool_version": text(tool_version, 128), "data_metadata": metadata,
            "inventory": selected, "sbom": sbom, "findings": findings,
            "outcome": "unverified" if selected["gaps"] else "failed" if findings else "satisfied",
            "claim": "Selected known-advisory lookup only; installed identity, reachability, malware and other ecosystems are unverified."}
