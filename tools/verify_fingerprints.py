"""Verify the daily hash log: the script an outsider runs. Self-contained (Python standard library + opentimestamps).

    python verify_fingerprints.py --public signal-log --archive FP1 --chain FP1 [--from 2026-12-07] [--to ...]
                                  [--online]

--public   a clone of the public log repository
--archive  the owner's private archive of the chain: one folder per session (<session>/record.json, nonce.hex,
           files/..., and <session>.r1/ for a session issued twice)
--online   also check the OpenTimestamps proofs against Bitcoin (block headers from blockstream.info) and the
           freetsa.org proofs with openssl and the freetsa certificates in the public repo (tsa/)

For every line of <chain>.log it checks: the line's own hash, that it names the line before it (so no day was
changed, dropped, inserted or reordered), and the proof files. For every session in the range that is in the archive:
the record's exact bytes and the nonce give the public commitment, the record names the previous line, and every
archived file has the size and SHA-256 the record lists. It reports gaps (sessions without issued files, named by
the next record) and stamps made more than 24 hours after the issue time. Exit 0 = all checks passed.

Needs Python 3.10+; --online and the .ots checks need the package opentimestamps (pip install opentimestamps).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ZERO = "0" * 64


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def safe(name: str) -> str:
    return name.replace("/", "__").replace("#", "_row_")


def parse_log(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        if raw.strip() and not raw.startswith("#"):
            s, c, prev, h = raw.split()
            out.append({"session": s, "c": c, "prev": prev, "h": h, "text": raw})
    return out


def tags(entries: list[dict]) -> list[str]:
    seen, out = {}, []
    for e in entries:
        rev = seen.get(e["session"], 0)
        seen[e["session"]] = rev + 1
        out.append(e["session"] if rev == 0 else f"{e['session']}.r{rev}")
    return out


def ots_info(path: Path, data: bytes, online: bool) -> tuple[list[str], datetime | None]:
    """(problems, the earliest Bitcoin block time) of an OpenTimestamps proof of data."""
    try:
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
        from opentimestamps.core.serialize import BytesDeserializationContext
        from opentimestamps.core.timestamp import DetachedTimestampFile
    except ImportError:
        return ["opentimestamps not installed: .ots not checked"], None
    try:
        f = DetachedTimestampFile.deserialize(BytesDeserializationContext(path.read_bytes()))
    except Exception as e:                                             # noqa: BLE001
        return [f"{path.name}: not a valid OpenTimestamps proof ({type(e).__name__})"], None
    if f.file_digest != hashlib.sha256(data).digest():
        return [f"{path.name}: the proof is for other data"], None
    atts = list(f.timestamp.all_attestations())
    btc = [(msg, a) for msg, a in atts if isinstance(a, BitcoinBlockHeaderAttestation)]
    if not btc:
        pend = sum(isinstance(a, PendingAttestation) for _, a in atts)
        return [f"{path.name}: pending ({pend} calendar(s)), not yet in Bitcoin"], None
    if not online:
        return [], None
    best = None
    for msg, a in btc:
        try:
            h = urllib.request.urlopen(f"https://blockstream.info/api/block-height/{a.height}", timeout=30).read()
            blk = json.loads(urllib.request.urlopen(f"https://blockstream.info/api/block/{h.decode().strip()}",
                                                    timeout=30).read())
        except Exception as e:                                         # noqa: BLE001
            return [f"{path.name}: block {a.height} not fetched ({type(e).__name__})"], None
        if msg[::-1].hex() != blk["merkle_root"]:
            return [f"{path.name}: does NOT match Bitcoin block {a.height}"], None
        t = datetime.fromtimestamp(blk["timestamp"], timezone.utc)
        best = t if best is None or t < best else best
    return [], best


def tsr_info(line_file: Path, tsr: Path, public: Path, online: bool) -> tuple[list[str], datetime | None]:
    if not online:
        return [], None
    if not shutil.which("openssl"):
        return ["openssl not found: .tsr not checked"], None
    ca, crt = public / "tsa" / "freetsa_cacert.pem", public / "tsa" / "freetsa_tsa.crt"
    if not (ca.exists() and crt.exists()):
        return ["freetsa certificates missing in tsa/: .tsr not checked"], None
    r = subprocess.run(["openssl", "ts", "-verify", "-data", str(line_file), "-in", str(tsr), "-CAfile", str(ca),
                        "-untrusted", str(crt)], capture_output=True, text=True)
    if "OK" not in r.stdout:
        return [f"{tsr.name}: freetsa proof does NOT verify ({(r.stderr or r.stdout).strip()[-120:]})"], None
    r = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr), "-text"], capture_output=True, text=True)
    for ln in r.stdout.splitlines():
        if ln.startswith("Time stamp:"):
            try:
                return [], datetime.strptime(ln.split(":", 1)[1].strip().replace(" GMT", ""),
                                             "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return [], None


def verify(public: Path, archive: Path | None, chain: str, lo: str = "", hi: str = "9999",
           online: bool = False) -> tuple[list[str], list[str]]:
    """(failures, notes)."""
    fails, notes = [], []
    log = public / f"{chain}.log"
    if not log.exists():
        return [f"{chain}.log not found in {public}"], notes
    entries = parse_log(log.read_text(encoding="utf-8"))
    prev = ZERO
    for e, t in zip(entries, tags(entries)):
        if sha(f"{chain} {e['session']} {e['c']} {e['prev']}".encode()) != e["h"]:
            fails.append(f"{t}: the line's hash is wrong (the line was changed)")
        if e["prev"] != prev:
            fails.append(f"{t}: does not follow the line before it (a day was changed, dropped, inserted or moved)")
        prev = e["h"]
    for a, b in zip(entries, entries[1:]):
        if b["session"] < a["session"]:
            fails.append(f"{b['session']} comes after {a['session']}: out of order")
    checked = 0
    for e, t in zip(entries, tags(entries)):
        if not (lo <= e["session"] <= hi):
            continue
        lf = public / "proofs" / chain / f"{t}.line"
        if not lf.exists() or lf.read_bytes() != (e["text"] + "\n").encode():
            fails.append(f"{t}: proofs/{chain}/{t}.line missing or not equal to the log line")
            continue
        times = {}
        ots = lf.with_name(lf.name + ".ots")
        if ots.exists():
            p, times["bitcoin"] = ots_info(ots, lf.read_bytes(), online)
            (fails if any("NOT" in x or "other data" in x or "not a valid" in x for x in p) else notes).extend(p)
        else:
            fails.append(f"{t}: no OpenTimestamps proof")
        tsr = lf.with_name(lf.name + ".tsr")
        if tsr.exists():
            p, times["freetsa"] = tsr_info(lf, tsr, public, online)
            (fails if any("NOT" in x for x in p) else notes).extend(p)
        else:
            notes.append(f"{t}: no freetsa proof (OpenTimestamps only)")
        if archive is None:
            continue
        d = archive / t
        if not d.exists():
            notes.append(f"{t}: not in the archive given (only the public chain is checked)")
            continue
        rb = (d / "record.json").read_bytes()
        nonce = bytes.fromhex((d / "nonce.hex").read_text().strip())
        rec = json.loads(rb)
        if canonical(rec) != rb:
            fails.append(f"{t}: record.json is not in canonical form")
        if sha(nonce + rb) != e["c"]:
            fails.append(f"{t}: record + nonce do NOT give the public commitment (the record was changed)")
        if rec.get("prev") != e["prev"] or rec.get("session") != e["session"] or rec.get("chain") != chain:
            fails.append(f"{t}: the record's chain, session or prev differ from the log")
        for f in rec.get("files", []):
            p = d / "files" / safe(f["name"])
            if not p.exists():
                fails.append(f"{t}: archived file {f['name']} missing")
            elif sha(p.read_bytes()) != f["sha256"] or p.stat().st_size != f["size"]:
                fails.append(f"{t}: archived file {f['name']} was changed")
        if rec.get("sessions_without_files"):
            notes.append(f"{t}: sessions with no issued files before it: {', '.join(rec['sessions_without_files'])}")
        when = rec.get("issued_at_utc")
        if when:
            issued = datetime.fromisoformat(when)
            for k, v in times.items():
                if v and v - issued > timedelta(hours=24):
                    notes.append(f"{t}: {k} stamp {v:%Y-%m-%d %H:%M} UTC is more than 24 h after the issue ({when})")
        checked += 1
    notes.insert(0, f"{chain}: {len(entries)} line(s) in the chain; {checked} session(s) checked against the archive")
    return fails, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--public", required=True, type=Path)
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--chain", default="FP1")
    ap.add_argument("--from", dest="lo", default="")
    ap.add_argument("--to", dest="hi", default="9999")
    ap.add_argument("--online", action="store_true")
    a = ap.parse_args(argv)
    fails, notes = verify(a.public, a.archive, a.chain, a.lo, a.hi, a.online)
    for n in notes:
        print("note:", n)
    for f in fails:
        print("FAIL:", f)
    print("PASSED" if not fails else f"FAILED ({len(fails)} problem(s))")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
