# Tachikoma

Binary patcher for Fenrir-patched Transsion MediaTek AArch64 `lk` bootloader images so holding **Power + Volume Down** enters Fastboot Mode directly.

Currently supported targets:

| Device key | Marketing name | Platform |
| :--- | :--- | :--- |
| `kj7` | Tecno Spark 20 Pro+ | `MT6789` |
| `x6873` | Infinix GT 30 Pro | `MT6897` / Dimensity 8350 Ultimate |

Additional Transsion models can be added by contributors in `DEVICES`.

> [!WARNING]
> **DWYOR (Do With Your Own Risk).** Modifying and flashing bootloader (`lk`) partitions can brick your device if flashed to the wrong slot or used on an incompatible build. Always keep a verified backup of `lk_a` and `lk_b` ready before flashing.
>
> You must patch your `lk` image with [Fenrir](https://github.com/RapliVx/fenrir.git) first before using this tool. Stock `lk` images will be rejected and aborted automatically.

## Why Fenrir Is Required

On MediaTek `MT6789` devices like the Tecno Spark 20 Pro+ (`KJ7`), the boot chain verifies each stage before loading the next:

`BootROM -> Preloader -> bl2_ext -> TEE / GZ -> lk -> Linux`

Modifying stock `lk.img` alone breaks its X.509 `cert2` RSA signature, causing stock `bl2_ext` to reject the modified `lk` image at boot. A Fenrir-patched image already disables `sec_get_vfy_policy` enforcement in `bl2_ext` and `lk` and includes Fenrir's `cert2` hash wrapper (`0xa0` or `0x03`). Because of that, `patch_lk_fastboot.py` checks for Fenrir patches and Fenrir's `cert2` block first, and aborts without writing an output file if a stock image is supplied.

## Workflow Overview

| Input on Cold Boot | Before Patching | After Patching | If `boot` or `recovery` Is Broken |
| :--- | :--- | :--- | :--- |
| **Power + Volume Down** | Checks `proinfo` `enable_factory` (`0` on retail), boots Android | Jumps to `lk+0x00a678` (`0x63`), enters Fastboot Mode | Still enters Fastboot Mode inside `lk` |
| **Power + Volume Up** | Enters Recovery Mode (`boot_mode = 2`) | Enters Recovery Mode (`boot_mode = 2`) | Fails to boot Recovery kernel |
| **Power alone / Charger** | Normal boot or KPOC offline charging | Normal boot or KPOC offline charging | Bootloops at Linux stage |

---

## Workflow Before Patching

On retail Transsion `KJ7` firmware (`dtbo` maps Volume Up to `hw-recovery-key = 0` and Volume Down to `hw-factory-key = 1`), holding **Power + Volume Down** triggers `detect_key(1)` and checks `proinfo` offset `0x332` (`enable_factory` via `bl #0x6e3ac`). Since `enable_factory` is `0` on retail units, the phone ignores the key press and continues to normal Android boot.

If `boot.img`, `vendor_boot.img`, or `recovery` is corrupted, **Power + Volume Up** also fails because Recovery Mode depends on the Linux kernel and ramdisk, leaving no physical button path to Fastboot Mode and forcing BROM or `mtkclient` recovery.

```mermaid
flowchart LR
    PWR["Cold boot"] --> INIT["mt_boot_init()"]
    INIT --> CHK["boot_mode_check()"]
    CHK -- "Vol Up: detect_key(0)" --> REC["boot_mode = 2 (Recovery)"]
    REC --> LINUX1["Loads boot/recovery kernel"]
    CHK -- "Vol Down: detect_key(1)" --> FAC{"proinfo enable_factory (0x6e3ac)"}
    FAC -- "0 (retail)" --> NORM["Normal Android boot"]
    FAC -- "1 (factory)" --> FACT["boot_mode = 4 (Factory Mode)"]
    CHK -- "No key / Charger" --> KPOC["Normal boot or KPOC"]
```

---

## Workflow After Patching

After `patch_lk_fastboot.py` patches `lk`, `detect_key(1)` (Volume Down) skips the `proinfo` check at `lk+0x00a68c` and branches directly to `lk+0x00a678` (`b #0xa678`), setting `g_boot_mode = 0x63` (`99`). In `mt_boot_init()`, `lk+0x00cfd0` matches `0x63` and calls `notify_enter_fastboot()` (`lk+0x00572c`), skipping `notify_boot_linux()` (`lk+0x00cfe0`).

Because Fastboot runs entirely inside `lk` before loading any Linux kernel or ramdisk, **Power + Volume Down** still enters Fastboot Mode even when `boot.img`, `vendor_boot.img`, `recovery`, `super`, or `vbmeta` is corrupted or stuck in a bootloop, allowing you to reflash working images over `fastboot flash`.

```mermaid
flowchart LR
    PWR["Cold boot"] --> INIT["mt_boot_init()"]
    INIT --> CHK["boot_mode_check()"]
    CHK -- "Vol Up: detect_key(0)" --> REC["boot_mode = 2 (Recovery)"]
    CHK -- "Vol Down: detect_key(1)" --> FB["b #0xa678 -> g_boot_mode = 0x63"]
    FB --> ENTER["notify_enter_fastboot()"]
    ENTER --> MODE["Fastboot Mode inside lk (no Linux kernel needed)"]
    CHK -- "No key / Charger" --> KPOC["Normal boot or KPOC"]
```

> [!NOTE]
> Two hardware constraints still apply after patching:
> - If `preloader`, `lk` (`lk_a`/`lk_b`), or `dtbo` itself is damaged during flashing, Fastboot in `lk` cannot recover the device and BROM recovery is required.
> - Because `detect_key(1)` runs before `kpoc_check()` and does not require the Power key to remain held, avoid holding or pinching Volume Down when plugging in a charger while powered off.

### Binary Changes (`KJ7`)

Out of `4,194,304` bytes in `lk_b_fenrir.img`, the patcher modifies `40` bytes and leaves all Fenrir bypass patches (`sec_get_vfy_policy`, `force_green_state`, `spoof_sboot_state`, `spoof_lock_state`, `dont_relock_seccfg`, `bypass_security_control`) intact:

| File Offset | `lk` Offset | Before | After | Effect |
| :--- | :--- | :--- | :--- | :--- |
| `0x00a88c` | `0x00a68c` | `48 8f 01 94` (`bl #0x6e3ac`) | `fb ff ff 17` (`b #0xa678`) | Skips `proinfo` factory check and jumps to `mov w8, #0x63` (`FASTBOOT`) |
| `0x00a890` | `0x00a690` | `20 07 00 36` (`tbz w0, #0, #0xa774`) | `1f 20 03 d5` (`nop`) | Clears the unreachable Factory Mode branch |
| `0x0c7cfa` | `cert2+0x3a` | Original `lk` payload SHA256 | Updated `lk` payload SHA256 | Keeps Fenrir's `cert2` digest consistent (`32` bytes) |

---

## Usage

### Step 1: Prepare a Fenrir-patched `lk` image

Either patch your stock `lk` with [Fenrir](https://github.com/RapliVx/fenrir.git) first, or pull the active `lk` partition from a rooted device running Fenrir:

```bash
adb shell "getprop ro.boot.slot_suffix"
adb pull /dev/block/by-name/lk_b lk_b_fenrir.img
```

### Step 2: Patch the image

Pass either the `.img`/`.bin` path directly (defaults to `kj7`) or specify `<device> <image>`:

```bash
python3 patch_lk_fastboot.py lk_b_fenrir.img
python3 patch_lk_fastboot.py kj7 lk_b_fenrir.img -o lk_b_fenrir_fastboot.img
python3 patch_lk_fastboot.py x6873 lk_b_fenrir.img -o lk_b_fenrir_fastboot.img
```

If `-o` is omitted, the output defaults to `<input_name>-fastboot.<ext>` in the same directory as the input file.

Example output on `lk_b_fenrir.img`:

```text
[KJ7] Patched exact pattern @ file 0x00a88c
Updated Fenrir cert2 SHA256 @ 0x0c7cfa
Saved: lk_b_fenrir_fastboot.img (4194304 bytes, sha256=3f07c60a37c94fc20eebec3555024c445f93e2a74e6ac7f6c3b0116510215bee)
```

If you pass a stock (non-Fenrir) image, the script aborts with:

```text
Error: Fenrir patch not found in 'lk'. Patch lk with https://github.com/RapliVx/fenrir.git first. Aborting.
```

### Step 3: Flash and verify on device

1. Keep your unmodified backup (`lk_b_fenrir.img`) before flashing.
2. Flash `lk_b_fenrir_fastboot.img` to `lk_b` and `lk_a` using your preferred method (ADB root `dd`, fastboot, or BROM).
3. Test from a powered-off state:
   - Hold Power + Volume Down to boot into Fastboot Mode (`fastboot devices`).
   - Hold Power + Volume Up to confirm Recovery Mode still opens.
   - Press Power alone to confirm Android boots normally.

## GitHub Actions

The repository includes `.github/workflows/patch-lk.yml` for patching an `lk` image on GitHub's Ubuntu runner.

1. Open **Actions** > **Patch LK for Fastboot** > **Run workflow**.
2. Set `lk_url` to a direct download URL for a stock or Fenrir-patched `lk` image.
3. Leave `run_fenrir` enabled when the input is stock. The workflow applies the `x6873` Fenrir patch set from `.github/fenrir/x6873.json`, fits the result back to the partition size, then runs Tachikoma.
4. Download the `lk-fastboot-<run_id>` artifact when the job finishes.

For the Infinix GT 30 Pro (`x6873`), the workflow defaults to the `8388608` byte `lk` partition size. Override `partition_size` only when patching a different device or a different partition dump size.

## Contributing New Devices

To add support for another Fenrir-supported Transsion device, add an entry to `DEVICES` in `patch_lk_fastboot.py`:

```python
DEVICES = {
    "kj7": {
        "name": "Tecno Spark 20 Pro+ (KJ7)",
        "pattern": "68 0c 80 52 e0 ff ff 17 20 00 80 52 45 3c 00 94 60 00 00 36 48 8f 01 94 20 07 00 36",
        "replacement": "68 0c 80 52 e0 ff ff 17 20 00 80 52 45 3c 00 94 60 00 00 36 fb ff ff 17 1f 20 03 d5",
    },
    "x6873": {
        "name": "Infinix GT 30 Pro (X6873)",
        "pattern": "73 0c 80 52 e2 ff ff 17 20 00 80 52 56 58 00 94 60 00 00 36 a4 8f 01 94 40 01 00 36",
        "replacement": "73 0c 80 52 e2 ff ff 17 20 00 80 52 56 58 00 94 60 00 00 36 fb ff ff 17 1f 20 03 d5",
    },
    "your_model": {
        "name": "Device Name (CODENAME)",
        "pattern": None,
        "replacement": None,
    },
}
```

Setting `pattern` and `replacement` to `None` enables `find_auto_patch()`, which scans AArch64 `lk` for the `boot_mode_check()` sequence (`mov wX, #0x63; b; mov w0, #1; bl; tbz/cbz w0; bl; tbz/cbz w0`). Always test new entries with a safe backup ready to restore.

## Repository Files

- `patch_lk_fastboot.py`: CLI patcher and Fenrir integrity validator.
- `lk_b_fenrir.img`, `lk_a_device.img`: Pulled device backups (git-ignored or local working files).
- `lk_b_fenrir_fastboot.img`: Generated patched image for `KJ7`.
