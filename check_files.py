#!/usr/bin/env python3
"""2BSecret 0.8.1 - fájlellenőrző.

Használat (a projekt gyökeréből, ahol a Cargo.toml van):
    python3 check_files.py            # fájlok ellenőrzése
    python3 check_files.py --build    # + `cargo check --locked`
    python3 check_files.py /út/a/projekthez

Ellenőrzi, hogy a kapott fájlok a helyükön vannak-e és sértetlenek-e (SHA-256,
a sorvég-különbség Windows/Linux között nem számít), hogy nincs-e elcserélve vagy
rossz helyre másolva valami, és hogy nincsenek-e felesleges másolatok a src/ alatt.
"""
import hashlib, os, subprocess, sys

EXPECTED = {
    "src/lib.rs": [
        "0d5b47722019cc8297389b363dd3a123921edb862accfb340815e4bbfdc2578a",
        114929
    ],
    "src/mailbox.rs": [
        "83c59be9d6f584d3535b5783ffe40cee71a69afa238ef7fcf4aaad70ac1ebdc0",
        82442
    ],
    "src/proto.rs": [
        "5fcb49f75e29f03dc809cc7b38c60897abfcf214133362544ed366b068729a0a",
        29417
    ],
    "src/server.rs": [
        "afa8570dec47b82c0b1ae2883af4da531bab07697a5697d9de33f81902eb48fa",
        52978
    ],
    "src/server_ui.rs": [
        "b4fc1b4709e1d0b2793d2589f5a0189e899b4a013ee210de5cf85dde0a889d15",
        36401
    ],
    "src/sharing.rs": [
        "9073df7649e6e76aeedbc4fbb0c6760dd0bdab7e66395bd4937b7a25b70b3b04",
        112182
    ],
    "src/sharing_ui.rs": [
        "bbee3514998c846cb0ed6e4138f4e7133bf65796e65132075e0f00141cf804cc",
        21685
    ],
    "src/ui.rs": [
        "de9bc25f6d7e37d543414171fe600122c1ff99ac3cd875fdc9083fb10b72949a",
        58077
    ],
    "src/update.rs": [
        "ce400a75fb500ebec2fdccb847788c5ddff81cd913a52ca44c2419a1e2918626",
        40431
    ],
    "src/update_ui.rs": [
        "3f415d0e3721e3dff137e47ca9463bc5a2852cf96f3c05565b20fc1688aa915f",
        26701
    ],
    "src/bin/twobsecret-release.rs": [
        "ef21a2ace68354aa64b807554fbc73e8b48651c9386481856f4eb75ea2465818",
        7967
    ],
    "Cargo.lock": [
        "90047a0320471d1c24b412e07cbbc11e945b93b39623fe479f7c6129d336b22c",
        145544
    ],
    "SHARING-DESIGN.md": [
        "1e83712da0da0071f11980575bee15f2a59467bcbedb17b40e693f7bd572cfd5",
        41571
    ],
    "fuzz/Cargo.toml": [
        "f5c69df31f7e598cc27639957987f51b504048e1654b34a4b7fa3b98d5d41fa8",
        688
    ],
    "fuzz/README.md": [
        "7aeccc5efa7f518fc7c83dc921d511ffed2237015e3f4192e60edd79b367fb4c",
        1232
    ],
    "fuzz/fuzz_targets/request_frame.rs": [
        "a209172beddf7390c919db75c71509feb32a49675d22f9d7dde495e9d5ab5e40",
        552
    ],
    "fuzz/fuzz_targets/v6_header.rs": [
        "91f157837899ac4aebf5bd019455b03e224c55888a145cb403d9e7a6a6260e74",
        254
    ],
    "fuzz/fuzz_targets/json_types.rs": [
        "3d4255dfebb401e0351241c602b17c9625bbf403ddedd3de2ba4cdc4c563014c",
        799
    ],
    "fuzz/fuzz_targets/invite_file.rs": [
        "58d0d194601d24b5c2a07ec9961c09ca57d973c7a768cd9cd7b85ea541957809",
        338
    ]
}

# Fájlok, amelyeknek a pontos hash-e nem ismert; csak tartalmi jeleket nézünk.
MARKERS = {
    "src/prekey.rs": ["pub fn generate_prekeys", "fn consume_prekey", "mod phase3_tests"],
    "Cargo.toml": ['version = "0.8.1"', "rustls", "ureq"],
    "README.md": ["0.8.1"],
    "src/update_keys.rs": ["UPDATE_KEYS", "DEFAULT_UPDATE_URL"],
    "src/main.rs": ["use twobsecret::App", "with_inner_size"],
    "src/bin/twobsecret-server.rs": ["fn main"],
}
OPTIONAL = {p for p in EXPECTED if p.startswith("fuzz/")}


def sha(path):
    data = open(path, "rb").read().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else ".")
    problems = 0
    warns = 0
    print(f"Projekt: {root}\n")
    if not os.path.isfile(os.path.join(root, "Cargo.toml")):
        print("HIBA: itt nincs Cargo.toml - a projekt gyökeréből futtasd, vagy add meg az útját.")
        return 2

    by_hash = {v[0]: k for k, v in EXPECTED.items()}

    for rel, (digest, size) in sorted(EXPECTED.items()):
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            if rel in OPTIONAL:
                print(f"  --  {rel}  (opcionális, nincs meg)")
            else:
                print(f"HIÁNYZIK  {rel}")
                problems += 1
            continue
        got = sha(p)
        if got == digest:
            print(f"  OK  {rel}")
        else:
            other = by_hash.get(got)
            if other:
                print(f"ROSSZ HELY  {rel}: ennek a tartalma valójában a(z) {other} fájl")
            else:
                print(f"ELTÉR  {rel}: nem a legutóbbi kiadott változat (régebbi, módosított vagy hiányos másolás)")
            problems += 1

    print()
    for rel, needles in sorted(MARKERS.items()):
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            print(f"HIÁNYZIK  {rel}")
            problems += 1
            continue
        text = open(p, encoding="utf-8", errors="replace").read()
        missing = [n for n in needles if n not in text]
        if missing:
            print(f"ELTÉR  {rel}: hiányzó jelek: {missing}")
            problems += 1
        else:
            print(f"  OK  {rel}  (tartalmi ellenőrzés)")

    # felesleges / gyanús fájlok a src/ alatt, és a fuzz-Cargo.toml elcserélése
    print()
    src_dir = os.path.join(root, "src")
    known_src = {os.path.relpath(k, "src") for k in list(EXPECTED) + list(MARKERS) if k.startswith("src/")}
    for dp, _, files in os.walk(src_dir):
        for f in files:
            rel = os.path.relpath(os.path.join(dp, f), src_dir)
            if rel not in known_src and (
                not f.endswith(".rs") or " (" in f or f.endswith((".orig", ".bak", "~"))
                or f.rsplit(".", 1)[0].endswith(("_old", "_copy"))
            ):
                print(f"GYANÚS  src/{rel}: felesleges másolat? Töröld vagy vidd ki a src/-ből")
                warns += 1
    ct = os.path.join(root, "Cargo.toml")
    if sha(ct) == EXPECTED["fuzz/Cargo.toml"][0]:
        print("ROSSZ HELY  Cargo.toml: ez a fuzz/Cargo.toml tartalma! A főprojekt Cargo.toml-ját felülírtad.")
        problems += 1

    if "--build" in sys.argv:
        print("\n$ cargo check --locked --all-targets")
        r = subprocess.run(["cargo", "check", "--locked", "--all-targets"], cwd=root)
        if r.returncode != 0:
            print("HIBA: a cargo check elbukott (lásd fent).")
            problems += 1

    print()
    if problems:
        print(f"{problems} hiba, {warns} figyelmeztetés. Másold be újra a jelzett fájlokat.")
        return 1
    print(f"Minden rendben ({warns} figyelmeztetés).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
