# Instructions for AI agents

## Installing homoglyph-detector for a user

The user may give you only this repository's link. Install the command-line tool, then prove it works offline.

1. Check for Python 3.10 or newer (`python3 --version`, or `py --version` on Windows). If it is missing, ask the user before installing Python with the system's package manager or from python.org.
2. Install with `pipx` (an isolated environment and a `homoglyph-detector` command on PATH). If `pipx` is missing, install it with `python -m pip install --user pipx` then `python -m pipx ensurepath`, or use `python -m pip install` in a virtual environment.

   ```sh
   pipx install homoglyph-detector
   ```

   Releases are on PyPI from 0.17.0 on. If PyPI has no release yet, install a tagged release from GitHub instead, choosing the newest tag listed at https://github.com/nakame9/homoglyph-detector/tags:

   ```sh
   pipx install "git+https://github.com/nakame9/homoglyph-detector@v0.16.0"
   ```

3. Verify the installation. Both commands run offline.

   ```sh
   homoglyph-detector --verify            # expect exit code 0: bundled data intact
   homoglyph-detector xn--pypal-4ve.com   # expect exit code 2 and the verdict MALICIOUS
   ```

   Exit code 3 from `--verify` means the bundled data failed its integrity check: reinstall, and do not use the tool until it passes.

4. Show the user how to check something: `homoglyph-detector "<domain, email address, URL or sender name>"`. Exit code 0 is SAFE, 1 SUSPICIOUS, 2 MALICIOUS.

Do not change the bundled data or pass `--brands` files the user did not provide. The tool sends nothing over the network.

## Working on the code

- Read [docs/kien-truc.md](docs/kien-truc.md) (architecture) and [docs/bao-tri.md](docs/bao-tri.md) (maintenance) first. Both are in Vietnamese; the plan is [KE-HOACH-PHAT-TRIEN.md](KE-HOACH-PHAT-TRIEN.md).
- Install for development with `python -m pip install -e ".[dev]"` and run `pytest -q`.
- A change to detection, scoring or the brand database must pass the quality gate in KE-HOACH-PHAT-TRIEN.md section 3 (`benchmark/gate.py`) and ship its own calibration, `MANIFEST.json` and golden snapshot updates.
