# AGENTS.md

Detailed technical reference and working rules for AI coding agents inspecting, extending, or debugging `Tachikoma`.

## 1. Project Identity

| Field | Value |
| :--- | :--- |
| Repository | `RapliVx/Tachikoma` (`https://github.com/RapliVx/Tachikoma`) |
| Primary entrypoint | `patch_lk_fastboot.py` (Python 3 stdlib only, zero third-party dependencies) |
| Purpose | Patch Fenrir-injected Transsion MediaTek AArch64 `lk` (Little Kernel) bootloader images so holding **Power + Volume Down** enters Fastboot Mode (`boot_mode = 0x63` / `99`) |
| Supported profiles | `kj7` (Tecno Spark 20 Pro+, `MT6789` / `kj7_h895`); `x6873` (Infinix GT 30 Pro, `MT6897` / Dimensity 8350 Ultimate); other Transsion models are left to contributors via `DEVICES` |

## 2. Upstream Dependency: Fenrir (Mandatory Precondition)

`Tachikoma` must never be used on a stock OEM `lk` image directly, and agents must never disable or relax `verify_and_locate_fenrir()` to force-patch a stock image.

Upstream repository: `https://github.com/RapliVx/fenrir.git`

Relevant files inside `RapliVx/fenrir` to inspect if `lk` is still unpatched:
- `injector/inject.py`: Main CLI (`./inject.py <device> <image> [-o output]`).
- `injector/devices.py`: `DEVICES` registry (`KJ7`, `LH7n`, `LG8n`, `LG7n`, `Pacman`, `PacmanPro`, `Tetris`) defining byte-pattern `PatchStage` entries and `CertBypass` mode (`CertBypass.OVERRIDE` vs `CertBypass.WRAP`).
- `injector/cert_bypass.py`: Implements `build_bypass_cert2_override` (prepends `[0]` `0xa0` hash-override block before stock X.509 `cert2`) and `build_bypass_cert2_wrap` (wraps stock `cert2` in ASN.1 `BitString` `0x03` plus forged hashes).

### Why Stock `lk` Fails Without Fenrir

The `MT6789` boot chain verifies each stage before handing off execution:

`BootROM -> Preloader -> bl2_ext -> TEE / GZ -> lk -> Linux`

1. On retail units (`ro.boot.efusemode=hw`, `ro.boot.flash.locked=1`), `bl2_ext` enforces `sec_get_vfy_policy` and verifies `lk`'s X.509 `cert1`/`cert2` RSA chain (`[SEC] %s Cert Chain Verify Fail`).
2. Modifying bytes inside stock `lk` invalidates its stock RSA `cert2` (`0x30 0x82 ...`), causing `bl2_ext` to reject `lk` at boot.
3. Fenrir patches `sec_get_vfy_policy` in both `bl2_ext` and `lk` (`00 01 00 b4 fd 7b bf a9` -> `00 00 80 52 c0 03 5f d6`, i.e., `mov w0, #0; ret`), spoofs boot/lock state to `green`/`LKS_LOCK`, disables security/relock checks, and updates `cert2` with SHA256 hashes.

### What an AI Agent Must Do When Given an Unpatched `lk` Image

1. Run `patch_lk_fastboot.py`: it will abort with `exit 1` (`Error: Fenrir patch not found in 'lk'...`) and write no output.
2. Inspect `https://github.com/RapliVx/fenrir.git` (`injector/devices.py`, `injector/inject.py`, `injector/cert_bypass.py`) to understand or apply Fenrir for that device model, or ask the user to supply an `lk` image already patched with Fenrir (e.g., via `./inject.py <DEVICE> <stock_lk.img> -o <fenrir_lk.img>`, or pulled from a rooted device via `adb pull /dev/block/by-name/lk_b`).
3. Only run `patch_lk_fastboot.py` after Fenrir patches and Fenrir's `cert2` wrapper are verified present.

### Verified Fenrir Patches on `KJ7` (`lk_b_fenrir.img` vs Stock `lk.img`)

- `lk` payload (`0x000200..0x0c71e8`, `dsize = 0xc6fe8`):
  - `lk+0x00546c` (`file 0x00566c`): `21010054` (`b.ne #0x5490`) -> `1f2003d5` (`nop`, `bypass_security_control`)
  - `lk+0x054c78` (`file 0x054e78`): `str w0, [x8, #0x3f8]` (`00`) -> `str wzr, [x8, #0x3f8]` (`1f`, `force_green_state`)
  - `lk+0x06f924` (`file 0x06fb24`): `000100b4fd7bbfa9` -> `00008052c0035fd6` (`sec_get_vfy_policy`)
  - `lk+0x07b564` (`file 0x07b764`): `spoof_sboot_state`
  - `lk+0x07f100` (`file 0x07f300`): `spoof_lock_state`
  - `lk+0x07f4a8` (`file 0x07f6a8`): `dont_relock_seccfg`
- `bl2_ext` payload (`0x0c82f0..`, `dsize = 0x95920`):
  - `bl2+0x04f818`: `sec_get_vfy_policy` (`000100b4fd7bbfa9` -> `00008052c0035fd6`)
  - `bl2+0x05b334`: `spoof_sboot_state`
  - `bl2+0x05ed50`: `spoof_lock_state`
- `lk` `cert2` (`0x0c7ac0`, payload `0x0c7cc0..0x0c80f0`, `dsize = 0x430` on Fenrir vs `0x3d6` on stock):
  - `0x0c7cc0..0x0c7d19` (`90` bytes): Fenrir `CertBypass.OVERRIDE` block (`a0 58 ...`), containing `060760867693160204032100` + `sha256(raw[0x000000:0x000200])` at `0x0c7cce` (`cert2+0x0e`) and `060760867693160201032100` (`FENRIR_OID`) + `sha256(raw[0x000200:0x0c71f0])` at `0x0c7cfa` (`cert2+0x3a`).
  - `0x0c7d1a..0x0c80ef` (`982` bytes): Untouched stock X.509 `cert2` (`30 82 03 d2 ...`).

### Verified Fenrir Patches on `X6873` (Infinix GT 30 Pro, `MT6897`)

Fenrir has no native `X6873` entry yet. The GitHub workflow applies the full 6/6 patch set from `.github/fenrir/x6873.json`:

- `sec_get_vfy_policy`: `00 01 00 b4 fd 7b bf a9` -> `00 00 80 52 c0 03 5f d6`, `match_mode=all`, 3 hits (`lk`, `bl2_ext`, `aee`).
- `bypass_security_control`: `e8 0b 40 b9 1f 0d 00 71 21 01 00 54` -> `e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5`, `match_mode=all`, 2 hits (`lk`, `aee`).
- `spoof_lock_state`: `20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91` -> `88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6`, `match_mode=all`, 3 hits (`lk`, `bl2_ext`, `aee`).
- `force_green_state`: two slot-specific patterns, each `match_mode=all`, 1 hit in its slot:
  - `lk_b`: `08 05 00 d0 00 01 02 b9 c0 03 5f d6` -> `08 05 00 d0 1f 01 02 b9 c0 03 5f d6`.
  - `lk_a`: `08 05 00 b0 00 c1 01 b9 c0 03 5f d6` -> `08 05 00 b0 1f c1 01 b9 c0 03 5f d6`.
- `spoof_sboot_state`: `fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52` -> `48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5`, `match_mode=all`, 3 hits (`lk`, `bl2_ext`, `aee`).
- `dont_relock_seccfg`: `fd 7b be a9 f3 0b 00 f9 fd 03 00 91 28 00 80 52 f3 03 00 2a` -> `00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5`, `match_mode=all`, 2 hits (`lk`, `aee`).

Verified locally on both slots: 6/6 patches apply, the output trims to `8,388,608` bytes, and Tachikoma still patches `boot_mode_check` (`lk_b` file `0x00c38c`, `lk_a` file `0x00c1bc`).

The stock `lk` partition is exactly `8388608` bytes. Fenrir's `CertBypass.OVERRIDE` output grows by `240` bytes; the workflow trims only trailing zero bytes back to `partition_size`.

## 3. Reverse-Engineering Findings (`KJ7` / `MT6789`)

### Container Layout (`lk_b_fenrir.img`, `4,194,304` bytes)

Sequential 512-byte (`0x200`) MediaTek sub-image headers (`magic = 0x58881688`), each payload padded to a 16-byte boundary:

| Header Offset | Name | `dsize` | Notes |
| :--- | :--- | :--- | :--- |
| `0x000000` | `lk` | `0x0c6fe8` | AArch64 Little Kernel (`0x000200..0x0c71e8`, padded end `0x0c71f0`) |
| `0x0c71f0` | `cert1` | `0x6c5` | Identical to stock |
| `0x0c7ac0` | `cert2` | `0x430` | Fenrir `OVERRIDE` (`0x3d6` on stock) |
| `0x0c80f0` | `bl2_ext` | `0x95920` | Followed by `cert1` (`0x15dc10`) and `cert2` (`0x15e4e0`) |
| `0x15eb10` | `aee` | `0xc0960` | Followed by `cert1` (`0x21f670`) and `cert2` (`0x21ff40`) |
| `0x220570` | `lk_main_dtb` | `0x32177` | Followed by `cert1` (`0x2528f0`) and `cert2` (`0x2531c0`) |

### Keypad & DTB Mapping

1. `platform_load_device_tree()` (`lk+0x003484`) loads `lk_main_dtb` and merges `dtbo.img` (`bl #0x6aa0c`) before calling `keypad_init(fdt)` (`lk+0x0026a8` -> `get_kpd_dts_info()` at `lk+0x019354`).
2. `dtbo` (`/fragment@59/__overlay__`, verified on both stock `dtbo.img` and live device `dtbo_b`):
   - `mediatek,sw-pwrkey = 116` (`0x74`), `mediatek,hw-pwrkey = 8`
   - `mediatek,hw-init-map`: index `0 = 115` (`0x73`, `KEY_VOLUMEUP`), index `1 = 114` (`0x72`, `KEY_VOLUMEDOWN`)
   - `mediatek,hw-recovery-key = 0` (Volume Up), `mediatek,hw-factory-key = 1` (Volume Down)
3. `detect_key(index)` (`lk+0x019798`) reads `keymap[index]` (`lk+0xba9c4`):
   - `index = 0`: Volume Up via `0x10010004` (`KP_MEM1`)
   - `index = 1`: Volume Down via `0x10010004` (`KP_MEM1`)
   - `index = 2`: PMIC Power key via `lk+0x026e74(0)`

### `boot_mode_check()` & `mt_boot_init()` Flow

- `boot_mode_check()` (`lk+0x00a55c`, called from `mt_boot_init()` at `lk+0x00cf68`):
  - `lk+0x00a5ac`: `detect_key(9)` (`MEMTEST_KEY`) -> `boot_mode = 2`
  - `lk+0x00a5d4`: `detect_key(10)` (`FLASHTEST_KEY`) -> `boot_mode = 2`
  - `lk+0x00a634`: `detect_key(0)` (`RECOVERY_KEY`, Vol Up) -> `boot_mode = 2` (Recovery Mode)
  - `lk+0x00a658`: `bl #0x41028` (RTC flag): `2` -> Recovery (`2`); `3` (`reboot bootloader`) -> `lk+0x00a678` (`mov w8, #0x63; b #0xa5fc`, stores `g_boot_mode = 0x63` at `0xf31f0`)
  - `lk+0x00a680..0x00a690` (`file 0x00a880..0x00a893`):
    - Original: `mov w0, #1; bl #0x19798; tbz w0, #0, #0xa694; bl #0x6e3ac; tbz w0, #0, #0xa774`
    - `lk+0x06e3ac` reads `proinfo` offset `0x332` (`enable_factory`); on retail devices this byte is `0`, so `enable_factory` returns `1` (`tbz` not taken) and execution falls through to `kpoc_check()` / normal Android boot.
    - Patched (`Tachikoma`): `lk+0x00a68c` (`488f0194`, `bl #0x6e3ac`) becomes `fbffff17` (`b #0xa678`), and `lk+0x00a690` (`20070036`, `tbz w0, #0, #0xa774`) becomes `1f2003d5` (`nop`).
  - `lk+0x00a694`: `mov w0, #6; bl #0x19798` (`detect_key(6)` return value is unused)
- `mt_boot_init()` (`lk+0x00cf50..0x00d030`):
  - `lk+0x00cfc8..0x00cfd8`: calls `get_boot_mode()` (`#0xa4c8`), compares `w8 == 0x63`, and calls `notify_enter_fastboot()` (`#0x572c`), skipping `notify_boot_linux()` (`0x00cfe0`).
  - Because Fastboot runs inside `lk` before any Linux kernel/ramdisk loads, **Power + Volume Down** still enters Fastboot when `boot`, `vendor_boot`, `recovery`, `super`, or `vbmeta` is broken (provided `preloader`, `lk`, and `dtbo` remain intact).
  - Trade-off: `detect_key(1)` runs before `kpoc_check()` and does not check the Power key (`detect_key(2)`), mirroring `RECOVERY_KEY` (`detect_key(0)`). Avoid pinching Volume Down when plugging in a charger while powered off.

## 4. `patch_lk_fastboot.py` Internals & Universal Device Porting Guide

CLI interface accepts `python3 patch_lk_fastboot.py [device] <image> [-o output]`. Passing only `<image>` defaults `device` to `kj7` and output to `<stem>-fastboot.<ext>` in the input directory; passing `<device> <image>` selects `DEVICES[device.lower()]`.

Never drop the `c2[:1] in (b"\xa0", b"\x03")` check in `verify_and_locate_fenrir()`. Stock X.509 `cert2` (`0x30 0x82 ...`) also contains `FENRIR_OID + sha256(lk)` inside its signed TBS certificate (`0x0c7eb3` on stock `KJ7`), so checking the outer tag byte (`0xa0` or `0x03`) is essential to distinguish Fenrir from stock.

### Playbook for AI Agents Adding a New Device

Any AI agent asked to add support for another Transsion / MediaTek AArch64 model (for example `lh7n`, `lg8n`, `lg7n`) should follow these four steps instead of guessing offsets:

1. **Confirm Fenrir Support and `CertBypass` Mode:**
   - Check `https://github.com/RapliVx/fenrir.git` (`injector/devices.py` and `injector/cert_bypass.py`) for the target model.
   - Verify whether Fenrir uses `CertBypass.OVERRIDE` (`0xa0` prefix) or `CertBypass.WRAP` (`0x03` prefix) on that model, and confirm `SEC_VFY_STOCK` (`000100b4fd7bbfa9`) / `SEC_VFY_FENRIR` (`00008052c0035fd6`) apply to its `lk` and `bl2_ext`.
   - Ensure the user's input image already has Fenrir applied before testing `patch_lk_fastboot.py`.

2. **Resolve the Volume Down Key Index from DTB / `dtbo`:**
   - Do not assume Volume Down is always `key_index = 1`.
   - Inspect `dtbo.img` (or `lk_main_dtb` inside `lk.img`) for `mediatek,hw-init-map` (`0x72` = `114` = `KEY_VOLUMEDOWN`, `0x73` = `115` = `KEY_VOLUMEUP`, `0x74` = `116` = `KEY_POWER`), `mediatek,hw-recovery-key`, and `mediatek,hw-factory-key`.
   - Map `detect_key(index)` argument `w0`: `0` = `kpd_hw_recovery_key`, `1` = `kpd_hw_factory_key`, `2` = `kpd_hw_pwrkey` (PMIC power), `3` or `6` = `kpd_hw_rstkey` (PMIC home), `8` = `gpio_key_index`.
   - Cross-check against the bootloader unlock confirmation strings in `lk` (`"Press the Volume UP/Down buttons to select Yes or No"`) to confirm which indices check Volume Up and Volume Down on that board.

3. **Locate `boot_mode_check()` and the Fastboot Stub (`0x63`):**
   - Search `lk` strings for `"boot_mode_check"`, `"recovery_check"`, `"detect RECOVERY_KEY"`, and `"enable_factory"` / `"proinfo"`.
   - Disassemble `boot_mode_check()` around those xrefs and locate:
     - The RTC Fastboot stub (`mov wX, #0x63; b <store_g_boot_mode>`).
     - The Volume Down check (`mov w0, #<vol_down_idx>; bl <detect_key>; tbz/cbz w0, ...`).
     - The `proinfo` `enable_factory` gate (`bl <enable_factory>; tbz/cbz w0, ...`).
   - Note that `find_auto_patch()` only matches the exact `key_index = 1` (`mov w0, #1`) and adjacent `mov wX, #0x63` layout; if the target board uses another key index or different instruction ordering, compute an explicit `pattern` and `replacement` (replacing `bl <enable_factory>; tbz/cbz ...` with `b <fastboot_stub>; nop`).

4. **Register in `DEVICES` and Validate:**
   - Add the new lowercase key to `DEVICES` in `patch_lk_fastboot.py`:
     ```python
     "<codename>": {
         "name": "<Marketing Name> (<CODENAME>)",
         "pattern": "<hex bytes>",       # or None to use find_auto_patch
         "replacement": "<hex bytes>",   # or None to use find_auto_patch
     },
     ```
   - Verify all of the following before completing the task:
     - `bytes.fromhex(pattern)` matches **once** (`lk.count(pat) == 1`) in the target `lk` payload and has the exact same byte length as `bytes.fromhex(replacement)`.
     - Disassembly (`capstone` or `llvm-objdump`) confirms the patched branch lands on `mov wX, #0x63` and `nop` replaces the factory branch.
     - Running on a stock `lk` still aborts with `exit 1` and writes no file.
     - Running on the Fenrir-patched `lk` updates `cert2` SHA256 cleanly and passes `python3 -m py_compile patch_lk_fastboot.py`.

## 5. Repository Conventions & Verification

Tracked files in the repository are `patch_lk_fastboot.py`, `README.md`, `AGENTS.md`, `LICENSE` (GNU GPLv3), and `.gitignore`.

`.gitignore` excludes `*.img`, `*.bin`, `__pycache__/`, and `*.pyc`. Never commit firmware dumps or patched binaries to Git, and never overwrite source firmware files outside this repository. Keep prose compliant with `antislop` (no em dashes, no marketing buzzwords, no inline-header bullet lists).

Run these checks after editing `patch_lk_fastboot.py`:

```bash
python3 -m py_compile patch_lk_fastboot.py
# Must abort with exit code 1 and write no file on stock lk:
python3 patch_lk_fastboot.py kj7 /path/to/stock_lk.img -o /tmp/should_not_exist.img
# Must succeed on Fenrir-patched lk and update cert2 SHA256:
python3 patch_lk_fastboot.py lk_b_fenrir.img -o /tmp/test_fastboot.img
```
