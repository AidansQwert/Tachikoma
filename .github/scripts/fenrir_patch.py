#!/usr/bin/env python3

import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


FAILURE_MARKERS = (
    "Pattern not found for patch",
    "unparseable cert2",
)


def main() -> int:
    if len(sys.argv) not in (4, 5):
        print(
            "usage: fenrir_patch.py <input> <output> <config.json> [partition_size]",
            file=sys.stderr,
        )
        return 2

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])
    config_path = Path(sys.argv[3])
    partition_size = int(sys.argv[4], 0) if len(sys.argv) == 5 and sys.argv[4] else 0

    injector_dir = Path("fenrir/injector")
    if not injector_dir.is_dir():
        print("error: fenrir/injector not found; clone Fenrir first", file=sys.stderr)
        return 2

    sys.path.insert(0, str(injector_dir.resolve()))

    from cert_bypass import CertBypass
    from injector import BootloaderInjector

    injector = BootloaderInjector(
        str(input_path),
        payload_dir="fenrir/payload/build",
        device_name="X6873",
    )
    injector.load_config(str(config_path))

    # Fenrir can emit warnings and still return success/write an output. Treat
    # known patch/configuration mismatches as failures so CI cannot publish an
    # image that only appears to have been patched.
    diagnostics = io.StringIO()
    with redirect_stdout(diagnostics), redirect_stderr(diagnostics):
        patches_applied = injector.inject_all_stages()
        if patches_applied:
            injector.apply_cert_bypass(CertBypass.OVERRIDE)

    output = diagnostics.getvalue()
    print(output, end="")

    if any(marker in output for marker in FAILURE_MARKERS):
        print(
            "error: Fenrir reported missing patch patterns or an unparseable cert2; "
            "refusing to use this output. Check that the input image, device, "
            "Fenrir revision, and config match.",
            file=sys.stderr,
        )
        return 1

    if not patches_applied:
        print("error: Fenrir did not apply any patch", file=sys.stderr)
        return 1

    injector.save_patched_bootloader(str(output_path))

    data = output_path.read_bytes()
    original_size = input_path.stat().st_size
    target_size = partition_size or original_size

    if len(data) > target_size:
        overflow = data[target_size:]
        if overflow.strip(b"\x00"):
            print(
                "error: Fenrir output exceeds %d bytes and the overflow is not zero padding"
                % target_size,
                file=sys.stderr,
            )
            return 1
        output_path.write_bytes(data[:target_size])
        print("Trimmed %d zero bytes to %d bytes" % (len(data) - target_size, target_size))
    elif len(data) < target_size:
        print(
            "note: output is %d bytes, smaller than target %d bytes"
            % (len(data), target_size)
        )

    print("Wrote %s (%d bytes)" % (output_path, output_path.stat().st_size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
