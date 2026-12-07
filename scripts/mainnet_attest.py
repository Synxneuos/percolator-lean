#!/usr/bin/env python3
"""Mainnet attestation for percolator-lean.

Checks, straight from chain, whether the programs listed in
Percolator/Verify/MainnetFacts.lean are the ones the proofs talk about:

  1. the ELF bytes in each ProgramData account hash to the certified
     V2_*_ELF_SHA256 pinned in MainnetFacts.lean, and
  2. the BPF Upgradeable Loader upgrade authority is burned (None),
     which is the W4 `mainnetAllProgramsFrozen` hypothesis in PROOFS.md.

Only the Python standard library is used. Read-only: it never signs or sends a transaction.

  python3 scripts/mainnet_attest.py [--rpc URL] [--facts PATH] [--json]

Exit code 0 = every program matches its certified hash AND is frozen; 1 otherwise.
"""
import argparse, base64, hashlib, json, re, struct, sys, urllib.request

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big"); out = ""
    while n: n, r = divmod(n, 58); out = ALPHABET[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out

# MainnetFacts.lean program constant -> the V2_*_ELF_SHA256 constant certified for it
PROGRAMS = [
    ("MAINNET_PERCOLATOR_PROG", "V2_PERCOLATOR_ELF_SHA256", "percolator.so"),
    ("MAINNET_ORACLE_ADAPTER_PROG", "V2_ORACLE_ADAPTER_ELF_SHA256", "oracle_adapter.so"),
    ("MAINNET_AMM_MATCHER_PROG", "V2_AMM_MATCHER_ELF_SHA256", "oracle_amm_matcher.so"),
    ("MAINNET_REWARD_MODULE_PROG", "V2_REWARD_MODULE_ELF_SHA256", "reward_module.so"),
]

def read_facts(path):
    src = open(path, encoding="utf-8").read()
    facts = {}
    for prog, sha_name, so in PROGRAMS:
        m = re.search(r"/--\s*`([1-9A-HJ-NP-Za-km-z]{32,44})`[^\n]*-/\s*def\s+" + prog + r"\b", src)
        h = re.search(r"def\s+" + sha_name + r"\s*:\s*String\s*:=\s*\"([0-9a-f]{64})\"", src)
        if not m or not h:
            sys.exit(f"could not find {prog} / {sha_name} in {path}")
        facts[so] = (m.group(1), h.group(1))
    return facts

def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=60))
    if "error" in r: raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]

def elf_len(elf: bytes) -> int:
    """Exact ELF64 size: end of the section header table (ProgramData is zero-padded past it)."""
    if elf[:4] != b"\x7fELF": raise ValueError("ProgramData does not start with an ELF header")
    shoff, = struct.unpack_from("<Q", elf, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", elf, 0x3A)
    return shoff + shentsize * shnum

def check(url, so, program_id, pinned):
    acct = rpc(url, "getAccountInfo", [program_id, {"encoding": "jsonParsed"}])["value"]
    if not acct: return {"program": so, "id": program_id, "ok": False, "error": "program account not found"}
    pd = acct["data"]["parsed"]["info"]["programData"]
    raw = base64.b64decode(rpc(url, "getAccountInfo", [pd, {"encoding": "base64"}])["value"]["data"][0])
    # ProgramData: u32 tag (=3) | u64 last-deploy slot | Option<Pubkey> upgrade authority | ELF
    tag, = struct.unpack_from("<I", raw, 0)
    if tag != 3: raise ValueError(f"{pd} is not a ProgramData account")
    slot, = struct.unpack_from("<Q", raw, 4)
    authority = b58encode(raw[13:45]) if raw[12] else None
    elf = raw[45:]
    n = elf_len(elf)
    sha = hashlib.sha256(elf[:n]).hexdigest()
    return {"program": so, "id": program_id, "programData": pd, "lastDeploySlot": slot, "elfBytes": n,
            "sha256": sha, "pinnedSha256": pinned, "hashMatches": sha == pinned,
            "upgradeAuthority": authority, "frozen": authority is None,
            "ok": sha == pinned and authority is None}

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", default="https://api.mainnet-beta.solana.com")
    ap.add_argument("--facts", default="Percolator/Verify/MainnetFacts.lean")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = [check(a.rpc, so, pid, sha) for so, (pid, sha) in read_facts(a.facts).items()]
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            if "error" in r: print(f"FAIL {r['program']}: {r['error']}"); continue
            print(f"{'OK  ' if r['ok'] else 'FAIL'} {r['program']:<22} {r['id']}")
            print(f"     bytecode : {'matches' if r['hashMatches'] else 'DIFFERS from'} certified ELF "
                  f"(chain {r['sha256'][:16]}… {r['elfBytes']} B, last deploy slot {r['lastDeploySlot']}; pinned {r['pinnedSha256'][:16]}…)")
            print(f"     authority: {'burned (frozen, W4 holds)' if r['frozen'] else 'LIVE ' + r['upgradeAuthority'] + ' (W4 does not hold)'}")
        good = all(r["ok"] for r in rows)
        print("\nRESULT:", "mainnet runs the certified, frozen programs: Mainnet/W4 lifts apply"
              if good else "mainnet is NOT the certified, frozen deployment: Mainnet/W4 lifts do not apply to it yet")
    sys.exit(0 if all(r["ok"] for r in rows) else 1)

if __name__ == "__main__":
    main()
