# dzpbo

Fast PBO packer, signer and verifier for DayZ mods. One small command line program that does the job of `AddonBuilder -packonly` and `DSSignFile` in a mod build, and also checks the result.

> **Beta.** It is tested on a real modpack, but mods come in many shapes. Keep your current build at hand and please [open an issue](https://github.com/KOPYk4T/dzpbo/issues) if a PBO behaves differently.

## Why

- **Fast.** 69 PBOs (about 1 GB) packed and signed in 3 seconds. Every core is used, and a PBO whose content did not change is not written again.
- **Same signatures.** The `.bisign` files are byte for byte the ones `DSSignFile` writes for the same PBO and key.
- **Catches mistakes before the game does.** A model that was never binarized, a missing prefix or a missing `config.cpp` stops the build with a clear message.
- **Repeatable.** The same content always gives the same PBO, whatever the file dates are.
- **Easy to automate.** Meaningful exit codes, `--json` output, no dialog windows, and no DayZ Tools needed to pack or sign.

## Install

Download `dzpbo.exe` from [Releases](https://github.com/KOPYk4T/dzpbo/releases) and put it in a folder of your `PATH`. The program is not code signed, so Windows may ask for confirmation the first time.

Or build it with [Rust](https://rustup.rs):

```
cargo install --git https://github.com/KOPYk4T/dzpbo
```

## Quick start

Your mod folder needs a `$PBOPREFIX$` file with its prefix, for example `MyMod\Scripts`, or you can pass `--prefix`.

```powershell
# Pack one folder and sign it
dzpbo pack P:\MyMod\Scripts P:\@MyMod\addons\mymod_scripts.pbo --key P:\keys\MyKey.biprivatekey

# Pack a whole mod in parallel; name=folder sets the name of the PBO
dzpbo build P:\@MyMod\addons mymod_scripts=P:\MyMod\Scripts mymod_data=P:\MyMod\Data --key P:\keys\MyKey.biprivatekey

# Check PBOs and their signatures
dzpbo verify P:\@MyMod\addons\mymod_scripts.pbo --key P:\keys\MyKey.bikey
```

Create a key pair with `DSCreateKey` from DayZ Tools. Servers get the `.bikey`; the `.biprivatekey` stays with you.

## Commands

| Command | What it does |
|---|---|
| `pack <folder> <out.pbo>` | Packs one folder |
| `build <out folder> [<name>=]<folder>...` | Packs several folders in parallel |
| `sign <pbo...> --key <file.biprivatekey>` | Writes the version 3 `.bisign` next to each PBO |
| `verify <pbo...> --key <file.bikey>` | Checks the SHA1 of the PBO and its signature |

| Option | Applies to | Meaning |
|---|---|---|
| `--key <file>` | all | Key to sign or verify with; optional in `pack` and `build` |
| `--prefix <text>` | `pack` | Prefix to use instead of the `$PBOPREFIX$` file |
| `--allow <list>` | `pack`, `build` | Extensions that go in, replaces the default list |
| `--skip <list>` | `pack`, `build` | Folder names that stay out, such as `docs,tools` |
| `--json` | all | Prints the result for other programs |

Exit codes: `0` all good, `1` some PBO failed, `2` wrong use.

## What goes into the PBO

- Only extensions the game uses. `dzpbo --help` prints the list and `--allow` replaces it, so add yours to that list if you need another one. Everything left out by extension or by `--skip` is reported.
- Files and folders whose name starts with `_` or `.` always stay out, which is handy for sources and `.git`.
- `config.cpp` goes in as text, which DayZ reads without problems. `config.bin` stays out unless `bin` is in `--allow`.

These stop the build:

- a `.p3d` model that is not binarized (ODOL)
- a `config.bin` that would be left out with no `config.cpp` next to it
- a binarized file named `config.cpp`
- a private key that would end up in the PBO

If packing fails, the previous PBO is left as it was.

## JSON output

```json
{
  "ok": true,
  "results": [
    { "pbo": "addons\\mymod_scripts.pbo", "status": "packed", "files": 42, "bytes": 183500, "left_out": ["README.md"], "error": null }
  ]
}
```

`status` is `packed`, `signed`, `unchanged`, `valid` or `failed`. With wrong arguments the object also has a top level `error`.

## Limits

- It does not binarize models, build terrain or convert textures. Do that first with DayZ Tools and pack the result.
- Entries are stored without compression, and obfuscation is not supported.
- Only version 3 signatures, the ones DayZ uses.
- An unchanged PBO is recognized by its size and stored SHA1. Use `verify` to check a whole file.
- PBOs with the same file name twice, a trick some obfuscators use, are refused by `sign` and `verify`.
- Tested on Windows only.

## How it was checked

- The 154 PBOs of a live server, and 107 picked at random from Workshop mods and the game, signed by both `dzpbo` and `DSSignFile` with a throwaway key: every `.bisign` identical.
- 291 Workshop PBOs checked against the `.bisign` and `.bikey` of their own authors: 285 valid, and the other 6 refused because they repeat a file name (see Limits).
- 69 PBOs of a live modpack accepted by `DSCheckSignatures` and loaded by a DayZ server and client.
- Unit tests for the format, the signatures, damaged files and interrupted writes: `cargo test`.

<details>
<summary>File format notes</summary>

**PBO**

- Header properties `product=dayz ugc` and `prefix`. Entries are sorted by lowercase path, not compressed, with timestamp 0.
- A UTF-8 BOM at the start of `config.cpp` is removed.
- The file ends with a zero byte and the SHA1 of everything before it.

**Version 3 `.bisign`**

It holds the authority, the public key and three RSA signatures (PKCS#1 v1.5, SHA1), little endian:

1. the SHA1 at the end of the PBO
2. SHA1(that SHA1 + `names` + prefix + `\`)
3. SHA1(`code` + `names` + prefix + `\`)

- `names` is the SHA1 of the lowercase paths of non-empty files, sorted by byte, with `\` as separator.
- `code` is the SHA1 of the `c`, `h`, `hpp`, `ext`, `inc`, `bikb` and `cfg` files as stored, in header order, or of the text `gnihton` when there are none.

These rules were measured by signing small PBOs with `DSSignFile` and a throwaway key.

</details>

## License

[MIT](LICENSE). Not affiliated with or endorsed by Bohemia Interactive. DayZ is a trademark of Bohemia Interactive a.s.
