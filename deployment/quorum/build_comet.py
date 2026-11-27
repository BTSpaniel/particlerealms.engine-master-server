# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in isolated build of the exact CometBFT tag; no system toolchain install.

The existing canonical project coordinator acquires its producer lock and runs
storage preflight for the absolute root plus conservative 4,000,000,000-byte peak.
All downloaded, expanded, source, cache, temporary and binary files stay here.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import socket
import stat
import sys
import tarfile
import threading
import time
from urllib.parse import urljoin, urlsplit
import zipfile

SOURCE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SOURCE))
from deployment.quorum.owned_job import Supervisor, admission_arguments, admitted_run

TAG = "v0.38.26"
# Verified against the upstream signed release, not just its movable tag name.
PINNED_COMMIT = "94d77f9f51a72e2b7d832798859f6222f08028f8"
PEAK_BYTES = 4000000000
HOSTS = {"go.dev", "dl.google.com", "api.github.com"}


def go_version(value):
    match = re.fullmatch(r"go(\d+)(?:\.(\d+))?(?:\.(\d+))?", value)
    ensure(match is not None, "Unexpected stable Go version syntax")
    return tuple(int(part or "0") for part in match.groups())


def ensure(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while data := source.read(1048576):
            digest.update(data)
    return digest.hexdigest()


def https_fetch(url, maximum, supervisor, destination=None):
    for _ in range(5):
        parsed = urlsplit(url)
        ensure(parsed.scheme == "https" and parsed.hostname in HOSTS and not parsed.username and not parsed.password and parsed.port in (None, 443), "Download host is not approved")
        connection = http.client.HTTPSConnection(parsed.hostname, timeout=15)
        connection.auto_open = 0
        active = [None]
        expired = threading.Event()
        deadline = time.monotonic() + (300 if destination else 30)
        def abort():
            expired.set()
            target = active[0] or connection.sock
            if target is not None:
                try:
                    target.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                target.close()
        timer = threading.Timer(300 if destination else 30, abort)
        timer.daemon = True
        timer.start()
        output = response = None
        try:
            connection.connect()
            active[0] = connection.sock
            # A timer that fired during DNS/TLS setup must not be followed by
            # an implicit reconnect or an unbounded slow-progress header read.
            ensure(not expired.is_set() and time.monotonic() < deadline, "Download absolute deadline exceeded")
            connection.request("GET", parsed.path + ("?" + parsed.query if parsed.query else ""), headers={"User-Agent": "Particle-Quorum-Build/1", "Accept": "application/json" if destination is None else "application/octet-stream"})
            response = connection.getresponse()
            ensure(not expired.is_set() and time.monotonic() < deadline, "Download absolute deadline exceeded")
            if response.status in (301, 302, 303, 307, 308):
                url = urljoin(url, response.getheader("Location", ""))
                continue
            ensure(response.status == 200, f"Approved download returned HTTP {response.status}")
            declared = response.getheader("Content-Length")
            ensure(declared is None or declared.isdecimal() and int(declared) <= maximum, "Download exceeds admitted size")
            if destination:
                output = destination.open("xb")
            collected, size, digest = bytearray(), 0, hashlib.sha256()
            while True:
                supervisor.check()
                ensure(not expired.is_set() and time.monotonic() < deadline, "Download absolute deadline exceeded")
                data = response.read1(min(65536, maximum + 1 - size))
                if not data:
                    break
                size += len(data)
                ensure(size <= maximum, "Download exceeds admitted size")
                digest.update(data)
                output.write(data) if output else collected.extend(data)
            ensure(not expired.is_set() and time.monotonic() < deadline, "Download absolute deadline exceeded")
            ensure(declared is None or size == int(declared), "Download was truncated")
            return {"size": size, "sha256": digest.hexdigest()} if destination else json.loads(collected)
        finally:
            if output:
                output.close()
            if response:
                response.close()
            timer.cancel()
            connection.close()
            timer.join(timeout=0.1)
            if active[0] is not None:
                active[0].close()
    raise RuntimeError("Download redirect limit exceeded")


def source_commit(supervisor):
    value = https_fetch(f"https://api.github.com/repos/cometbft/cometbft/git/ref/tags/{TAG}", 65536, supervisor)["object"]
    for _ in range(3):
        ensure(re.fullmatch(r"[0-9a-f]{40}", value.get("sha", "")), "GitHub returned an invalid Git object ID")
        if value["type"] == "commit":
            ensure(value["sha"] == PINNED_COMMIT, "Comet tag no longer matches the reviewed immutable commit")
            return value["sha"]
        ensure(value["type"] == "tag", "Unexpected tag object type")
        value = https_fetch("https://api.github.com/repos/cometbft/cometbft/git/tags/" + value["sha"], 65536, supervisor)["object"]
    raise RuntimeError("Annotated tag nesting exceeds limit")


def tree_digest(root, supervisor):
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        supervisor.check()
        ensure(not path.is_symlink() and not getattr(path.lstat(), "st_file_attributes", 0) & 0x400, "Toolchain links are forbidden")
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0" + bytes.fromhex(digest_file(path)))
    return digest.hexdigest()


def extract_toolchain(archive, destination, supervisor):
    ensure(not destination.exists(), "Partial toolchain exists; preserve and inspect it before retry")
    total, count = 0, 0
    def admit(entries, size):
        growth = sum(size(entry) for entry in entries)
        ensure(len(entries) <= 50000 and growth <= 450000000, "Expanded toolchain exceeds admission")
        ensure(supervisor.measure() + growth + 65536 < supervisor.ceiling, "Toolchain expansion has insufficient admitted remaining capacity")
        destination.mkdir()
    def target(name, size):
        nonlocal total, count
        parts = PurePosixPath(name)
        ensure(not parts.is_absolute() and parts.parts and parts.parts[0] == "go" and ".." not in parts.parts and "\\" not in name, "Archive path escape rejected")
        total += size
        count += 1
        ensure(total <= 450000000 and count <= 50000, "Expanded toolchain exceeds admission")
        path = destination.joinpath(*parts.parts)
        ensure(path.resolve().is_relative_to(destination.resolve()), "Archive path escape rejected")
        supervisor.check()
        return path
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            entries = bundle.infolist()
            admit(entries, lambda entry: entry.file_size)
            for entry in entries:
                ensure(not stat.S_ISLNK(entry.external_attr >> 16), "Archive links are forbidden")
                path = target(entry.filename, entry.file_size)
                if entry.is_dir():
                    path.mkdir(parents=True, exist_ok=True)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.open(entry) as source, path.open("xb") as output:
                        shutil.copyfileobj(source, output, 1048576)
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            entries, expanded = [], 0
            for entry in bundle:
                expanded += entry.size
                entries.append(entry)
                ensure(len(entries) <= 50000 and expanded <= 450000000, "Expanded toolchain exceeds admission")
            admit(entries, lambda entry: entry.size)
            for entry in entries:
                ensure(entry.isdir() or entry.isfile(), "Archive links or devices are forbidden")
                path = target(entry.name, entry.size)
                if entry.isdir():
                    path.mkdir(parents=True, exist_ok=True)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.extractfile(entry) as source, path.open("xb") as output:
                        shutil.copyfileobj(source, output, 1048576)
                    path.chmod(entry.mode & 0o755)


def run(supervisor, arguments, environment, stage, timeout=3600):
    print(json.dumps({"stage": stage}), flush=True)
    process = supervisor.spawn(arguments, environment=environment)
    deadline, next_report = time.monotonic() + timeout, time.monotonic() + 20
    while process.poll() is None:
        supervisor.check()
        ensure(time.monotonic() < deadline, f"{stage} deadline exceeded")
        if time.monotonic() >= next_report:
            print(json.dumps({"stage": stage, "ownedBytes": supervisor.measure(), "ceilingBytes": supervisor.ceiling}), flush=True)
            next_report = time.monotonic() + 20
        time.sleep(0.2)
    process.qualification_reader.join(timeout=1)
    output = b"".join(supervisor.logs[process.pid]).decode(errors="replace").strip()
    ensure(process.returncode == 0, f"{stage} failed ({process.returncode}): {output[-3000:]}")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--go-version")
    parser.add_argument("--commit", help="Optional independently reviewed immutable 40-digit Comet commit")
    parser.add_argument("--budget-bytes", type=int, default=PEAK_BYTES)
    parser.add_argument("--seconds", type=int, default=5400)
    admission_arguments(parser)
    args = parser.parse_args()
    ensure(args.root.is_absolute() and args.project.is_absolute() and 1000000000 <= args.budget_bytes <= PEAK_BYTES and 60 <= args.seconds <= 7200, "Invalid explicit build admission")
    admitted = admitted_run(args, Path(__file__).resolve(), "masterserver-quorum-source-build")
    if admitted is not None:
        return admitted
    marker = args.root / "build-owner.json"
    if args.root.exists():
        ensure(marker.is_file() and marker.stat().st_size <= 16384, "Existing build root has no ownership marker")
        owner = json.loads(marker.read_text())
        ensure(owner.get("format") == "particle-quorum-build-v1" and owner.get("canonicalProject") == str(args.project.resolve()), "Build root belongs to another project")
    else:
        args.root.mkdir(parents=True)
        marker.write_text(json.dumps({"format": "particle-quorum-build-v1", "canonicalProject": str(args.project.resolve()), "disposable": True}))
    supervisor = Supervisor(args.root, args.budget_bytes, args.seconds)
    lock_path, manifest = args.root / "build-lock.json", {}
    if lock_path.exists():
        ensure(lock_path.stat().st_size <= 16384, "Build lock is oversized")
        manifest = json.loads(lock_path.read_text())
    def record():
        lock_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")))
    try:
        host_os = {"Windows": "windows", "Linux": "linux"}.get(platform.system())
        arch = {"AMD64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
        ensure(host_os and arch, "Host platform is unsupported")
        commit = source_commit(supervisor)
        ensure((not args.commit or args.commit == commit) and (not manifest.get("commit") or manifest["commit"] == commit), "Pinned tag no longer matches the approved commit")
        releases = https_fetch("https://go.dev/dl/?mode=json&include=all", 8000000, supervisor)
        selected = args.go_version or manifest.get("goVersion")
        stable = [release for release in releases if release.get("stable") and (selected is None or release["version"] == selected)]
        ensure(stable, "Requested stable Go toolchain is unavailable in official metadata")
        release = max(stable, key=lambda item: go_version(item["version"]))
        ensure(go_version(release["version"]) >= (1, 22, 11), "Go toolchain is older than the pinned module requirement")
        files = [item for item in release["files"] if item["kind"] == "archive" and item["os"] == host_os and item["arch"] == arch]
        ensure(len(files) == 1, "Official toolchain archive is ambiguous")
        archive_info = files[0]
        ensure(re.fullmatch(r"go[0-9.]+\.(?:windows|linux|darwin)-(?:amd64|arm64)\.(?:zip|tar\.gz)", archive_info["filename"])
            and re.fullmatch(r"[0-9a-f]{64}", archive_info["sha256"]) and archive_info["size"] <= 150000000, "Official archive metadata exceeds bounds")
        ensure(not manifest.get("goVersion") or manifest["goVersion"] == release["version"], "Changing an installed toolchain requires explicit retained-artifact planning")
        manifest.update(tag=TAG, commit=commit, goVersion=release["version"], goArchiveSha256=archive_info["sha256"], platform=host_os + "-" + arch, status="preparing")
        record()
        for directory in ("downloads", "tmp", "gopath", "modcache", "buildcache", "bin", "userconfig", "localappdata", "empty-hooks"):
            (args.root / directory).mkdir(exist_ok=True)
        toolchain, archive = args.root / "toolchain", args.root / "downloads" / archive_info["filename"]
        if toolchain.exists():
            ensure(manifest.get("goTreeSha256") and tree_digest(toolchain, supervisor) == manifest["goTreeSha256"], "Expanded toolchain integrity check failed")
        else:
            if not archive.exists():
                ensure(supervisor.measure() + archive_info["size"] + 65536 < supervisor.ceiling, "Toolchain download has insufficient admitted remaining capacity")
                https_fetch("https://go.dev/dl/" + archive_info["filename"], archive_info["size"], supervisor, archive)
            ensure(archive.stat().st_size == archive_info["size"] and digest_file(archive) == archive_info["sha256"], "Official Go archive checksum mismatch; archive retained")
            extract_toolchain(archive, toolchain, supervisor)
            manifest["goTreeSha256"] = tree_digest(toolchain, supervisor)
            record()
        go = toolchain / "go" / "bin" / ("go.exe" if host_os == "windows" else "go")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        environment.update(GOENV="off", GOTOOLCHAIN="local", GOROOT=str(toolchain / "go"), GOPATH=str(args.root / "gopath"),
            GOMODCACHE=str(args.root / "modcache"), GOCACHE=str(args.root / "buildcache"), TMP=str(args.root / "tmp"), TEMP=str(args.root / "tmp"), TMPDIR=str(args.root / "tmp"),
            GOFLAGS="", GOWORK="off", GO111MODULE="on", GOEXPERIMENT="", GOOS=host_os, GOARCH=arch, CGO_ENABLED="0", GOMAXPROCS="1",
            APPDATA=str(args.root / "userconfig"), LOCALAPPDATA=str(args.root / "localappdata"), XDG_CONFIG_HOME=str(args.root / "userconfig"),
            XDG_CACHE_HOME=str(args.root / "localappdata"), GOAUTH="off",
            GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org", GOPRIVATE="", GONOSUMDB="", GONOPROXY="",
            GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, PYTHONDONTWRITEBYTECODE="1")
        if go_version(release["version"]) >= (1, 23, 0):
            run(supervisor, [str(go), "telemetry", "off"], environment, "disable-isolated-go-telemetry", 10)
        version = run(supervisor, [str(go), "version"], environment, "verify-go", 10)
        ensure(release["version"] in version, "Expanded Go toolchain version mismatch")
        if archive.exists():
            ensure(archive.resolve().is_relative_to((args.root / "downloads").resolve()) and not archive.is_symlink(), "Archive ownership check failed")
            archive.unlink()  # Verified new disposable archive; expanded toolchain is authoritative.
        git = shutil.which("git")
        ensure(git, "Existing Git executable is required; no system installation is attempted")
        ensure(not any((args.root / "empty-hooks").iterdir()), "Isolated Git hook directory is not empty")
        git_command = [git, "-c", "core.hooksPath=" + str(args.root / "empty-hooks"), "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
        checkout = args.root / "source"
        if not checkout.exists():
            run(supervisor, git_command + ["init", str(checkout)], environment, "init-source", 30)
            run(supervisor, git_command + ["-C", str(checkout), "remote", "add", "origin", "https://github.com/cometbft/cometbft.git"], environment, "pin-source-origin", 30)
        origin = run(supervisor, git_command + ["-C", str(checkout), "remote", "get-url", "origin"], environment, "verify-source-origin", 30)
        ensure(origin == "https://github.com/cometbft/cometbft.git", "Source origin is not the approved repository")
        run(supervisor, git_command + ["-C", str(checkout), "-c", "core.autocrlf=false", "fetch", "--depth=1", "origin", commit], environment, "fetch-exact-source", 300)
        dirty = run(supervisor, git_command + ["-C", str(checkout), "status", "--porcelain"], environment, "check-source-integrity", 30)
        ensure(not dirty, "Source checkout has local changes; preserving them")
        run(supervisor, git_command + ["-C", str(checkout), "-c", "core.autocrlf=false", "checkout", "--detach", commit], environment, "checkout-exact-commit", 60)
        ensure(run(supervisor, git_command + ["-C", str(checkout), "rev-parse", "HEAD"], environment, "verify-source-commit", 30) == commit, "Checked-out commit mismatch")
        manifest.update(status="building", goModSha256=digest_file(checkout / "go.mod"), goSumSha256=digest_file(checkout / "go.sum"))
        record()
        binary = args.root / "bin" / ("cometbft.exe" if host_os == "windows" else "cometbft")
        candidate = args.root / "bin" / ("candidate.exe" if host_os == "windows" else "candidate")
        run(supervisor, [str(go), "-C", str(checkout), "build", "-p=1", "-mod=readonly", "-trimpath", "-o", str(candidate), "./cmd/cometbft"], environment, "build-comet-single-worker", 3600)
        run(supervisor, [str(go), "-C", str(checkout), "mod", "verify"], environment, "verify-module-checksums", 300)
        ensure(digest_file(checkout / "go.mod") == manifest["goModSha256"] and digest_file(checkout / "go.sum") == manifest["goSumSha256"], "Pinned dependency manifests changed")
        ensure(run(supervisor, [str(candidate), "version"], environment, "verify-comet-version", 10) == TAG[1:], "Built binary version mismatch")
        checksum = digest_file(candidate)
        if binary.exists():
            ensure(manifest.get("binarySha256") == digest_file(binary), "Existing binary has unknown ownership; preserving it")
            os.replace(binary, binary.with_name(binary.name + ".previous"))
        os.replace(candidate, binary)
        manifest.update(status="verified", binaryPath=str(binary), binarySha256=checksum, ownedBytes=supervisor.measure(), peakBytes=supervisor.peak)
        record()
    except BaseException as error:
        manifest.update(status="failed", error=str(error)[:2000], peakBytes=supervisor.peak)
        record()
        raise
    finally:
        try:
            retained = supervisor.finish()
        except BaseException as error:
            manifest.update(status="failed", error=str(error)[:2000], peakBytes=supervisor.peak)
            record()
            raise
        print(json.dumps({"retainedBytes": retained, "remainingRunAllowance": args.budget_bytes - retained, "root": str(args.root)}), flush=True)
    print(json.dumps({"result": "PASS", **manifest, "remainingRunAllowance": args.budget_bytes - retained}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
