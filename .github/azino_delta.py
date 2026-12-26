"""Azino-only incremental publishing for Python >= 3.11.

prepare OLD/Azino NEW/Azino UPDATE.azd  -- compare and verify two launcher packages locally
send UPDATE.azd REVISION                -- upload a draft and queue verification only (GH_TOKEN)
run                                     -- GitHub Actions only

Release owners can explicitly re-run the workflow from the Actions page with
the same draft, digest and revision and 'PUBLISH <revision>' to promote it.
Never run executables or extract paths from a downloaded package.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = "HesheRok777/SURV-RUN-Releases"
TAG = "win64-azino"
ZIP = "SURV-RUN-Windows-x64.zip"
PART = 1_500_000_000
MAX_PARTS = 4
INDEX = "LastCordon/Content/Channel07.index"
MARKER = "LastCordon/Content/Cordon/Azino/AzinoMode.txt"
MAX_PATCH = 2_000_000_000
API = "https://api.github.com/repos/" + REPO
LIVE = "/releases/tags/" + TAG


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def part_names(size):
    require(PART < size <= MAX_PARTS * PART, "Invalid Azino archive size")
    return tuple(f"{ZIP}.{i:03d}" for i in range(1, (size + PART - 1) // PART + 1))


def header(path):
    with path.open("rb") as src:
        magic, base_hash, new_hash, size = struct.unpack("<4s32s32sQ", src.read(76))
    require(magic == b"AZD1" and base_hash != new_hash, "Expected a new Azino package")
    part_names(size)
    require(76 < path.stat().st_size < min(size, MAX_PATCH), "Patch is empty or too large")
    return magic + base_hash + new_hash + struct.pack("<Q", size), base_hash.hex(), new_hash.hex(), size


def metadata(info):
    require(info["tag_name"] == TAG and not info["draft"] and not info["prerelease"], "Wrong release")
    lines = info["body"].splitlines()
    a = re.fullmatch(r"<!-- SURV-RUN-MODE-1 azino ([a-f0-9]{12}) ([0-9]{10}) -->", lines[0])
    b = re.fullmatch(r"<!-- SURV-RUN-PARTS-1 ([0-9]+) ([0-9]+) ([0-9a-f]{64}) -->", lines[1])
    require(a and b and lines[2].startswith("<!-- SURV-RUN-RANGES-1 "), "Unexpected release metadata")
    size = int(b[2])
    names = part_names(size)
    candidates = [x for x in info["assets"] if x["name"].startswith(ZIP)]
    assets = {x["name"]: x for x in candidates}
    require(int(b[1]) == len(candidates) == len(names) and set(assets) == set(names),
            "Unexpected Azino part count or names")
    parts = [assets[n] for n in names]
    require(all(
        x["state"] == "uploaded" and x["size"] == min(PART, size - i * PART) and
        re.fullmatch(r"sha256:[0-9a-f]{64}", x.get("digest") or "") for i, x in enumerate(parts)),
        "Invalid release parts")
    return a[1], int(a[2]), b[3], parts


def _azd_index(folder, archive):
    """Read the range index whose offsets refer to this exact portable ZIP."""
    body = (folder / "Release/ReleaseBody.md").read_text(encoding="utf-8-sig").splitlines()
    if len(body) < 3:
        raise ValueError("Missing release metadata")
    mode = re.fullmatch(r"<!-- SURV-RUN-MODE-1 azino ([0-9a-f]{12}) ([0-9]{10}) -->", body[0])
    parts = re.fullmatch(r"<!-- SURV-RUN-PARTS-1 (\d+) (\d+) ([0-9a-f]{64}) -->", body[1])
    ptr = re.fullmatch(r"<!-- SURV-RUN-RANGES-1 (\d+) (\d+) ([0-9a-f]{64}) -->", body[2])
    if not (mode and parts and ptr):
        raise ValueError("Expected an Azino package with a range index")
    size = archive.seek(0, 2)
    digest = bytes.fromhex(parts[3])
    start, length = int(ptr[1]), int(ptr[2])
    if (size != int(parts[2]) or not 0 < length <= 2 << 20 or start + length > size or
            bytes.fromhex((folder / "ZIP.sha256").read_text().strip()) != digest):
        raise ValueError("Invalid ZIP metadata")
    archive.seek(start)
    index = archive.read(length)
    if (hashlib.sha256(index).hexdigest() != ptr[3] or
            index != (folder / "Game/LastCordon/Content/Channel07.index").read_bytes()):
        raise ValueError("ZIP index mismatch")
    lines = index.decode("utf-8").splitlines()
    if not lines or lines[0] != f"SURV1 {mode[1]} {mode[2]}":
        raise ValueError("Index version mismatch")
    entries = []
    end = 0
    for line in lines[1:]:
        row = line.split("\t")
        if row[0] == "F" and len(row) == 7:
            offset, packed, raw, method = map(int, row[1:5])
            if (offset < end or packed < 0 or raw < 0 or offset + packed > start or
                    method not in (0, 8) or (method == 0 and packed != raw) or
                    not re.fullmatch(r"[0-9a-f]{64}", row[5])):
                raise ValueError("Invalid ZIP payload range")
            end = offset + packed
            blocks = []
            entries.append((offset, (row[5], packed, method), blocks))
        elif row[0] == "B" and len(row) == 3 and entries and method == 0:
            count = int(row[1])
            if not 0 < count <= 2 << 20 or not re.fullmatch(r"[0-9a-f]{64}", row[2]):
                raise ValueError("Invalid content block")
            blocks.append((row[2], count))
        else:
            raise ValueError("Unexpected index record")
    if not entries or any(b and sum(n for _, n in b) != k[1] for _, k, b in entries):
        raise ValueError("Incomplete ZIP range coverage")
    archive.seek(0)
    if hashlib.file_digest(archive, "sha256").digest() != digest:
        raise ValueError(f"Corrupt source archive: {folder}")
    return digest, size, entries


def _azd_stream(source, offset, length):
    source.seek(offset)
    while length:
        data = source.read(min(length, 1 << 20))
        if not data:
            raise ValueError("Truncated ZIP or patch")
        length -= len(data)
        yield data


def _azd_verify(old, patch, header, size, digest, output=None):
    patch.seek(0)
    if patch.read(len(header)) != header:
        raise ValueError("Damaged patch header")
    check = hashlib.sha256()
    old_size = old.seek(0, 2)
    commands = 0
    while op := patch.read(1):
        commands += 1
        require(commands <= 100000, 'Too many patch operations')
        if op == b"\x00":
            src = old
            pos, length = struct.unpack("<QQ", patch.read(16))
            if pos + length > old_size:
                raise ValueError("Invalid base range")
        elif op == b"\x01":
            src = patch
            length, = struct.unpack("<Q", patch.read(8))
            pos = patch.tell()
        else:
            raise ValueError("Invalid patch command")
        if not 0 < length <= size:
            raise ValueError("Invalid patch length")
        for data in _azd_stream(src, pos, length):
            check.update(data)
            if output is not None:
                output.write(data)
        size -= length
    if size or check.digest() != digest:
        raise ValueError("Patch did not reproduce the target ZIP")


def make_patch(old_dir: Path, new_dir: Path, dest: Path) -> None:
    """Build a verified AZD1 patch without changing either source package."""
    name = "SURV-RUN-Windows-x64.zip"
    with (old_dir / name).open("rb") as old, (new_dir / name).open("rb") as new:
        previous, _, sources = _azd_index(old_dir, old)
        target, size, entries = _azd_index(new_dir, new)
        files, chunks = {}, {}
        for pos, key, blocks in sources:
            files[key] = pos
            for block in blocks:
                chunks[block] = pos
                pos += block[1]
        header = b"AZD1" + previous + target + struct.pack("<Q", size)
        with dest.open("x+b") as patch:
            patch.write(header)
            cursor = 0

            def literal(end):
                nonlocal cursor
                if end > cursor:
                    patch.write(struct.pack("<BQ", 1, end - cursor))
                    for data in _azd_stream(new, cursor, end - cursor):
                        patch.write(data)
                    cursor = end

            def reuse(offset, source, length):
                nonlocal cursor
                literal(offset)
                patch.write(struct.pack("<BQQ", 0, source, length))
                cursor += length

            for offset, key, blocks in entries:
                _, length, method = key
                if key in files and length:
                    # A compressor change can produce a different byte stream of equal size.
                    if method == 0 or all(a == b for a, b in zip(
                            _azd_stream(old, files[key], length), _azd_stream(new, offset, length))):
                        reuse(offset, files[key], length)
                        continue
                for block in blocks:
                    if block in chunks:
                        reuse(offset, chunks[block], block[1])
                    offset += block[1]
            literal(size)  # Include the new index, version, central directory and end record.
            _azd_verify(old, patch, header, size, target)



def request(path, *, method="GET", payload=None, file=None, binary=False):
    url = API + path
    headers = {"User-Agent": "Azino-delta", "X-GitHub-Api-Version": "2022-11-28",
               "Accept": "application/octet-stream" if binary else "application/vnd.github+json"}
    data = None
    if file is not None:
        url = url.replace("https://api.github.com/", "https://uploads.github.com/", 1)
        headers.update({"Content-Type": "application/octet-stream",
                        "Content-Length": str(os.fstat(file.fileno()).st_size)})
        data = file
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    # Signed release download redirects must not receive the API credential.
    req.add_unredirected_header("Authorization", "Bearer " + os.environ["GH_TOKEN"])
    try:
        resp = urllib.request.urlopen(req, timeout=600)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"GitHub HTTP {e.code} on {method} {path.split('?')[0]}") from None
    if binary:
        return resp
    with resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


def download(asset, output):
    sha = hashlib.sha256()
    remain = asset["size"]
    with request(f"/releases/assets/{int(asset['id'])}", binary=True) as stream:
        while remain:
            data = stream.read(min(remain, 2**20))
            require(data, "Truncated release asset")
            output.write(data)
            sha.update(data)
            remain -= len(data)
        require(not stream.read(1), "Excess release asset data")
    require("sha256:" + sha.hexdigest() == asset["digest"], "Release asset digest mismatch")


def upload(release_id, name, path):
    suffix = urllib.parse.urlencode({"name": name})
    with path.open("rb") as src:
        obj = request(f"/releases/{int(release_id)}/assets?{suffix}", method="POST", file=src)
    require(obj["name"] == name and obj["state"] == "uploaded" and obj["size"] == path.stat().st_size
            and obj["digest"] == "sha256:" + digest(path), "Uploaded asset mismatch")
    return obj


def revision(value):
    require(re.fullmatch("[a-f0-9]{12}", value), "Invalid revision")
    return value


def send(patch, target):
    revision(target)
    _, base, _, _ = header(patch)
    current, _, actual, _ = metadata(request(LIVE))
    require(actual == base and target != current, "Build a fresh patch from the exact published base")
    sha = digest(patch)
    tag = f"azino-patch-{target}-{sha[:12]}"
    draft = next((r for r in request("/releases?per_page=100")
                  if r["draft"] and r["tag_name"] == tag), None)
    if draft is None:
        draft = request("/releases", method="POST", payload={
            "tag_name": tag, "draft": True, "prerelease": True,
            "name": f"[DO NOT PUBLISH] Azino patch {current} to {target}",
            "body": f"Private staging for Azino patch verification. Never publish this draft.\nSHA-256 {sha}"})
    require(draft["draft"] and draft["tag_name"] == tag, "Not a staging draft")
    did = str(int(draft["id"]))
    print(f"Draft {did} | target {target} | patch SHA-256 {sha}", flush=True)
    name = f"azino-{target}.azd"
    if not draft["assets"]:
        upload(did, name, patch)
    else:
        require(len(draft["assets"]) == 1 and draft["assets"][0]["name"] == name and
                draft["assets"][0]["digest"] == "sha256:" + sha, "Inspect incomplete draft before retry")
    print(f"Verified draft upload: {patch.stat().st_size} bytes", flush=True)
    result = request("/actions/workflows/azino-delta.yml/dispatches", method="POST", payload={
        "ref": "main", "inputs": {"draft": did, "sha256": sha, "target": target, "confirm": "verify"}})
    print((result or {}).get("html_url", f"https://github.com/{REPO}/actions/workflows/azino-delta.yml"))


def offset(handle, info):
    handle.seek(info.header_offset)
    block = handle.read(30)
    require(block[:4] == b"PK\x03\x04", "Invalid ZIP local header")
    name, extra = struct.unpack_from("<HH", block, 26)
    return info.header_offset + 30 + name + extra


def inspect_package(path, target, timestamp):
    """Match the launcher's version, content hash list and HTTP range index."""
    with zipfile.ZipFile(path) as z, path.open("rb") as src:
        names = z.namelist()
        require(len(names) <= 10000 and len(set(s.lower() for s in names)) == len(names),
                "Invalid ZIP entry count")
        require(all(n in names for n in (INDEX, MARKER, "LastCordon.exe", "SURV-RUN.version",
                "LastCordon/Binaries/Win64/LastCordon-Win64-Shipping.exe",
                "LastCordon/Content/Paks/LastCordon-Windows.pak",
                "LastCordon/Content/Paks/LastCordon-Windows.ucas",
                "LastCordon/Content/Paks/LastCordon-Windows.utoc")), "Incomplete Azino build")
        require(sum(f.file_size for f in z.infolist()) <= 10 << 30 and
                max(f.file_size for f in z.infolist()) <= 8 << 30, "Excessive uncompressed size")
        idx = z.getinfo(INDEX)
        require(idx.compress_type == 0 and 0 < idx.file_size <= 2 << 20 and
                z.getinfo("SURV-RUN.version").file_size <= 4 << 20, "Bad metadata sizes")
        data = z.read(idx)
        lines = data.decode("utf8").splitlines()
        head = re.fullmatch(r"SURV1 ([0-9a-f]{12}) ([0-9]{10})", lines[0])
        require(head and head[1] == target and int(head[2]) > timestamp, "Wrong or stale target")
        records = [lines[0]]
        entries = []
        for line in lines[1:]:
            fields = line.split("\t")
            if len(fields) == 7 and fields[0] == "F":
                entries.append((fields, []))
            elif len(fields) == 3 and fields[0] == "B" and entries:
                entries[-1][1].append((int(fields[1]), fields[2]))
            else:
                raise ValueError("Malformed block index")
        indexed = [row[6].replace("\\", "/") for row, _ in entries]
        require(sorted(names) == sorted(indexed + [INDEX, "SURV-RUN.version"]), "Unexpected files")
        end = 0
        for name, (row, blocks) in zip(indexed, entries):
            require((name.startswith(("LastCordon/", "Engine/")) or name == "LastCordon.exe")
                    and not re.search(r"(^|/)(\.{0,2}|Saved|SaveGames|Source|Logs|Intermediate)(/|$)|:|\.(sav|log|pdb|key|pem|env|uproject)$",
                                      name, re.I), "Unsafe package member")
            item = z.getinfo(name)
            position = offset(src, item)
            require(position >= end and item.compress_type in (0, 8) and
                    list(map(int, row[1:5])) == [position, item.compress_size, item.file_size, item.compress_type],
                    "Range metadata mismatch")
            end = position + item.compress_size
            h = hashlib.sha256()
            with z.open(item) as f:
                if blocks:
                    require(item.compress_type == 0 and sum(n for n, _ in blocks) == item.file_size,
                            "Invalid block coverage")
                    for size, wanted in blocks:
                        require(0 < size <= 2 << 20, "Invalid block length")
                        chunk = f.read(size)
                        require(hashlib.sha256(chunk).hexdigest() == wanted, "Corrupt block")
                        h.update(chunk)
                else:
                    for buf in iter(lambda: f.read(2**20), b""):
                        h.update(buf)
            require(h.hexdigest() == row[5], "Wrong file hash")
            records.append(row[5].upper() + "  " + row[6])
        index_hash = hashlib.sha256(data).hexdigest()
        index_offset = offset(src, idx)
        require(end <= index_offset, "Overlapping file ranges")
        records.append(index_hash.upper() + "  " + INDEX.replace("/", "\\"))
        require(z.read("SURV-RUN.version") == ("\r\n".join(records) + "\r\n").encode(), "Bad version file")
        return int(head[2]), f"<!-- SURV-RUN-RANGES-1 {index_offset} {len(data)} {index_hash} -->"


def split_zip(archive):
    parts = []
    with archive.open("rb") as f:
        for name in part_names(archive.stat().st_size):
            path = archive.parent / name
            with path.open("xb") as out:
                for piece in _azd_stream(f, f.tell(), min(PART, archive.stat().st_size - f.tell())):
                    out.write(piece)
            parts.append(path)
            print(f"{name}  {path.stat().st_size} bytes  {digest(path)}")
        require(not f.read(1), "Unexpected trailing ZIP data")
    return parts


def title_and_body(info, target, stamp, size, checksum, ranges):
    lines = info["body"].splitlines()
    text = "\n".join(lines[3:])
    caption = f"{size / 1e9:.2f}".replace(".", ",")
    text = re.sub(r"(Размер загрузки )[\d.,]+ ГБ", lambda m: m[1] + caption + " ГБ", text)
    return {
        "name": (info.get("name") or "Азино").replace(metadata(info)[0], target),
        "body": f"<!-- SURV-RUN-MODE-1 azino {target} {stamp} -->\n"
                f"<!-- SURV-RUN-PARTS-1 {len(part_names(size))} {size} {checksum} -->\n{ranges}\n{text}",
        "make_latest": "false",
    }


def promote(info, paths, body, expected):
    """An explicit manual promotion. Never operate on any other release or tag."""
    old_rev, _, _, old = metadata(info)
    names = tuple(x["name"] for x in old)
    require(tuple(p.name for p in paths) == names, "Cannot switch part layouts during promotion")
    rid = int(info["id"])
    endpoint = f"/releases/{rid}"
    require(not info.get("immutable"), "Release is immutable")
    require(request(LIVE)["id"] == rid, "Unexpected live release")

    def rename(asset, name):
        response = request(f"/releases/assets/{int(asset['id'])}", method="PATCH", payload={"name": name})
        require(response["name"] == name and response["digest"] == asset["digest"], "Asset rename failed")

    def unchanged():
        live = request(LIVE)
        require(live["id"] == rid and live["body"] == info["body"] and
                [a["id"] for a in metadata(live)[3]] == [a["id"] for a in old], "Live release changed")

    unchanged()
    key = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    stage_names = [f"staging-azino-{key}-{n[-3:]}" for n in names]
    backups = [f"backup-azino-{old_rev}-{key}-{n[-3:]}" for n in names]
    # The launcher ignores nonstandard names outside the SURV-RUN-Windows-x64.zip prefix.
    staged = [upload(rid, name, part) for name, part in zip(stage_names, paths)]
    unchanged()
    try:
        for i, name in enumerate(names):
            rename(old[i], backups[i])
            rename(staged[i], name)
        request(endpoint, method="PATCH", payload=body)
        after = request(LIVE)
        _, _, sha, active = metadata(after)
        require(after["id"] == rid and sha == expected and after["body"].splitlines()[:3] ==
                body["body"].splitlines()[:3] and [x["id"] for x in active] == [x["id"] for x in staged],
                "Cannot confirm new live release")
    except Exception:
        # Re-read IDs even if a request timed out after GitHub accepted the rename.
        observed = request(LIVE)
        require(observed["id"] == rid, "Release identity changed, inspect manually")
        by_id = {a["id"]: a["name"] for a in observed["assets"]}
        for i in reversed(range(len(old))):
            if by_id.get(staged[i]["id"]) == names[i]:
                rename(staged[i], stage_names[i])
            if by_id.get(old[i]["id"]) == backups[i]:
                rename(old[i], names[i])
        if observed["body"] != info["body"]:
            request(endpoint, method="PATCH", payload={"name": info["name"], "body": info["body"],
                                                       "make_latest": "false"})
        raise
    # Only retire the superseded, renamed asset IDs after confirming the replacement.
    for asset, name in zip(old, backups):
        if any(a["id"] == asset["id"] and a["name"] == name for a in after["assets"]):
            request(f"/releases/assets/{int(asset['id'])}", method="DELETE")


def run():
    require(os.getenv("GITHUB_REPOSITORY") == REPO and os.getenv("GITHUB_REF") == "refs/heads/main"
            and os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch", "Manual release workflow only")
    target = revision(os.environ["PATCH_TARGET"])
    did = str(int(os.environ["PATCH_DRAFT"]))
    sha = os.environ["PATCH_SHA"]
    confirm = os.environ["PATCH_CONFIRM"]
    require(re.fullmatch("[0-9a-f]{64}", sha) and confirm in ("verify", "PUBLISH " + target),
            "Invalid patch digest or confirmation")
    draft = request("/releases/" + did)
    require(draft["draft"] and draft["tag_name"] == f"azino-patch-{target}-{sha[:12]}"
            and len(draft["assets"]) == 1, "Expected an unpublished patch draft")
    asset = draft["assets"][0]
    require(asset["name"] == f"azino-{target}.azd" and asset["digest"] == "sha256:" + sha
            and asset["state"] == "uploaded" and 76 < asset["size"] < MAX_PATCH, "Wrong draft asset")
    live = request(LIVE)
    current, timestamp, checksum, parts = metadata(live)
    require(current != target, "This revision is already live")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        patch, base, new = tmp / "update.azd", tmp / "previous.zip", tmp / "reconstructed.zip"
        with patch.open("xb") as f:
            download(asset, f)
        raw, source, expected, size = header(patch)
        require(source == checksum, "Stale patch. Prepare against the current live Azino archive.")
        require(len(part_names(size)) == len(parts), "Expected matching base and target part counts")
        print(f"Azino {current} -> {target}, mode {confirm}, patch {asset['size']} bytes")
        with base.open("xb") as f:
            for part in parts:
                download(part, f)
        require(digest(base) == checksum, "Base ZIP hash mismatch")
        with base.open("rb") as old, patch.open("rb") as delta, new.open("xb") as result:
            _azd_verify(old, delta, raw, size, bytes.fromhex(expected), result)
        require(new.stat().st_size == size and digest(new) == expected, "Rebuild failed")
        base.unlink()  # Release temporary runner space before splitting a multi-GB ZIP.
        stamp, ranges = inspect_package(new, target, timestamp)
        paths = split_zip(new)
        print(f"PASS reconstructed {size} bytes, SHA-256 {expected}")
        if confirm == "verify":
            require(metadata(request(LIVE))[2] == checksum, "Live revision changed while testing")
            status = "Verified only. Live release unchanged."
        else:
            text = title_and_body(live, target, stamp, size, expected, ranges)
            promote(live, paths, text, expected)
            status = "Published win64-azino."
        print(status)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            print(f"### Azino {current} → {target}\n\n{status}\n\n"
                  f"Patch {asset['size']:,} B · ZIP {size:,} B · saved {1 - asset['size']/size:.1%}\n\n"
                  f"ZIP SHA-256 `{expected}`\n\nDraft {did} · patch SHA-256 `{sha}`", file=f)


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cmd = cli.add_subparsers(dest="command", required=True)
    local = cmd.add_parser("prepare", help="Build and test a local patch")
    for arg in ("old", "new", "patch"):
        local.add_argument(arg, type=Path)
    upload_cmd = cmd.add_parser("send", help="Send patch to a draft and run verification only")
    upload_cmd.add_argument("patch", type=Path)
    upload_cmd.add_argument("target")
    cmd.add_parser("run", help="Rebuild on Actions")
    args = cli.parse_args()
    if args.command == "prepare":
        make_patch(args.old, args.new, args.patch)
        print(f"Verified {args.patch.stat().st_size} bytes, SHA-256 {digest(args.patch)}")
    elif args.command == "send":
        send(args.patch, args.target)
    else:
        run()


if __name__ == "__main__":
    main()
