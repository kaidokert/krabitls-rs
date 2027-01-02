#!/usr/bin/env python3
"""Build + run the krabitls footprint examples on QEMU for every supported
target, emit one combined `.text` / stack table.

For each (target, row) pair the suite builds two binaries — a `baseline`
build (crypto + protocol path replaced by a do-nothing stub touching the
same rodata) and a real build — and reports the real-minus-baseline delta.
The wire-data scratch buffers live in `.bss` via
`footprint_handshakes::with_buffers`, so the stack column is the honest
crypto + protocol cost (no fictional discount).

Must be run from the `footprint/` directory.
"""

import re
import subprocess
import sys

# (suite label, sig label, example, no_default_features, cargo --features list)
# Every row pins features explicitly: no defaults, exactly one cipher,
# exactly one sig algorithm. `tlv_cert` (the `not(cert-der)` fallback)
# is picked over the heavier `der`-crate parser. Order is
# smallest-to-largest footprint.
ROWS = [
    ("ChaCha20-Poly1305", "Ed25519",      "krabitls_chacha", True, ["chacha20", "canned-replay"]),
    ("AES-128-GCM",       "Ed25519",      "krabitls",        True, ["cipher-aes", "canned-replay"]),
    ("AES-128-GCM",       "RSA-2048-PSS", "krabitls_rsa",    True, ["cipher-aes", "rsa", "canned-replay"]),
    ("AES-128-GCM",       "ECDSA-P256",   "krabitls_ecdsa",  True, ["cipher-aes", "ecdsa", "canned-replay"]),
    # ECDSA-P256 with a deep intermediate chain (leaf + 8 intermediates, root
    # omitted) validated by the PinnedRoots strategy against a
    # stored anchor. The walk is iterative, so this tracks the shallow ECDSA row.
    ("AES-128-GCM (10-deep chain)", "ECDSA-P256 chain", "krabitls_chain", True, ["cipher-aes", "ecdsa", "canned-replay"]),
    # P-256 ECDHE key exchange (secp256r1) rather than X25519, ECDSA-P256 server
    # cert — a fully coherent all-P-256 handshake.
    ("AES-128-GCM (P-256 ECDHE)", "ECDSA-P256", "krabitls_p256", True, ["cipher-aes", "p256-kx", "ecdsa", "canned-replay"]),
    # Mutual TLS: server cert + a client certificate (adds the client-auth sign).
    ("AES-128-GCM", "Ed25519 + client cert",    "krabitls_ed25519_mtls", True, ["cipher-aes", "client-auth", "canned-replay"]),
    # P-256 ECDHE mutual TLS: all-P-256 — P-256 KEX, ECDSA-P256 server + client cert.
    ("AES-128-GCM (P-256 ECDHE)", "ECDSA-P256 + client cert", "krabitls_p256_mtls", True, ["cipher-aes", "p256-kx", "ecdsa", "client-auth", "canned-replay"]),
    ("AES-128-GCM", "ECDSA-P256 + client cert", "krabitls_ecdsa_mtls",   True, ["cipher-aes", "ecdsa", "client-auth", "canned-replay"]),
    ("AES-128-GCM", "RSA-2048-PSS + client cert","krabitls_rsa_mtls",    True, ["cipher-aes", "rsa", "client-auth", "canned-replay"]),
    # All-RSA mutual TLS: RSA-2048 server leaf AND RSA-2048-PSS client cert.
    ("AES-128-GCM", "RSA-2048 srv + RSA client", "krabitls_rsa_mtls_srv", True, ["cipher-aes", "rsa", "client-auth", "canned-replay"]),
    # ChaCha20-Poly1305 mutual TLS: Ed25519 server cert + Ed25519 client cert.
    ("ChaCha20-Poly1305", "Ed25519 + client cert", "krabitls_chacha_mtls", True, ["chacha20", "client-auth", "canned-replay"]),
    ("AES-128-GCM",       "X25519MLKEM768",   "krabitls_mlkem",       True, ["cipher-aes", "mlkem", "canned-replay"]),
    ("AES-128-GCM",       "ML-DSA-44",        "krabitls_mldsa",       True, ["cipher-aes", "mldsa", "canned-replay"]),
    ("AES-128-GCM",       "MLKEM768+MLDSA44", "krabitls_mlkem_mldsa", True, ["cipher-aes", "mlkem", "mldsa", "canned-replay"]),
    ("ChaCha20-Poly1305", "MLKEM768+MLDSA44", "krabitls_chacha_mlkem_mldsa", True, ["chacha20", "mlkem", "mldsa", "canned-replay"]),
]

# (label, directory, cargo --target)
TARGETS = [
    ("M3",         "cortex-m", "thumbv7m-none-eabi"),
    ("RV32IMAC",   "risc-v",   "riscv32imac-unknown-none-elf"),
]

TIMEOUT_RUN = 60
TIMEOUT_BUILD = 600


def find_llvm_size():
    """Locate `llvm-size` shipped with the active rustc — works for any
    target ELF, so we don't need per-target binutils on the host."""
    sysroot = subprocess.check_output(
        ["rustc", "--print", "sysroot"], text=True
    ).strip()
    import os
    for entry in os.listdir(os.path.join(sysroot, "lib", "rustlib")):
        path = os.path.join(sysroot, "lib", "rustlib", entry, "bin", "llvm-size")
        if os.path.isfile(path):
            return path
    raise RuntimeError(
        "llvm-size not found; install with `rustup component add llvm-tools`"
    )


SIZE_TOOL = find_llvm_size()


def run_cmd(args, cwd=None, timeout=TIMEOUT_RUN):
    try:
        return subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, cwd=cwd
        )
    except subprocess.TimeoutExpired as e:
        # Mark the row as failed instead of crashing the whole suite — one
        # hung example shouldn't take out every measurement after it.
        return subprocess.CompletedProcess(
            args=args,
            returncode=124,
            stdout=e.stdout.decode("utf-8", errors="replace") if e.stdout else "",
            stderr=(e.stderr.decode("utf-8", errors="replace") if e.stderr else "")
            + f"\nTIMEOUT after {timeout}s: {' '.join(args)}",
        )


def cargo_features_arg(features, no_default):
    args = []
    if no_default:
        args.append("--no-default-features")
    if features:
        args += ["--features", ",".join(features)]
    return args


def build(target_dir, target_triple, example, no_default, features):
    args = (
        ["cargo", "build", "--target", target_triple, "--release", "--example", example]
        + cargo_features_arg(features, no_default)
    )
    r = run_cmd(args, cwd=target_dir, timeout=TIMEOUT_BUILD)
    if r.returncode != 0:
        print(
            f"BUILD FAILED: dir={target_dir} example={example} features={features}\n{r.stderr}",
            file=sys.stderr,
        )
        return False
    return True


def text_size(target_dir, target_triple, example):
    """`.text` section size in bytes via `llvm-size` (target-agnostic)."""
    binary = f"{target_dir}/target/{target_triple}/release/examples/{example}"
    r = run_cmd([SIZE_TOOL, binary], timeout=60)
    if r.returncode != 0:
        print(f"llvm-size failed: {r.stderr}", file=sys.stderr)
        return None
    # Output: "   text   data    bss    dec    hex    filename"
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    try:
        return int(lines[1].split()[0])
    except (ValueError, IndexError):
        return None


def qemu_run(target_dir, target_triple, example, no_default, features):
    """Run the example under QEMU; return stdout+stderr."""
    args = (
        ["cargo", "run", "--target", target_triple, "--release", "--example", example]
        + cargo_features_arg(features, no_default)
    )
    r = run_cmd(args, cwd=target_dir)
    return r.stdout + r.stderr


STACK_RE = re.compile(
    r"EM_STACK schema:\d+ benchmark:(\S+) used:(\d+).* architecture:(\S+)"
)
OUTCOME_RE = re.compile(r"EM_OUTCOME schema:\d+ benchmark:(\S+) status:PASS(?: |$)")


def parse_metric(output, example=None):
    # Scope to the requested benchmark so a stray/stale EM_STACK record can't
    # attribute the wrong stack value — matching the example-scoped outcome gate.
    for m in STACK_RE.finditer(output):
        if example is None or m.group(1) == example:
            return {"stack": int(m.group(2)), "target": m.group(3), "name": m.group(1)}
    return None


def measure(target_dir, target_triple, example, no_default, features):
    """Build + size + run + parse METRIC. Returns (text_size, stack) or (None, None)."""
    if not build(target_dir, target_triple, example, no_default, features):
        return None, None
    ts = text_size(target_dir, target_triple, example)
    out = qemu_run(target_dir, target_triple, example, no_default, features)
    if not any(match.group(1) == example for match in OUTCOME_RE.finditer(out)):
        print(
            f"NOT ACCEPTED: dir={target_dir} example={example} features={features}",
            file=sys.stderr,
        )
        return ts, None
    metric = parse_metric(out, example)
    return ts, metric["stack"] if metric else None


def hal_features(features):
    """The row's features with its asymmetric crypto on `krabi-crypto-hal`
    software machines (`footprint_handshakes::hal`)."""
    return features + (["hal-rsa"] if "rsa" in features else ["hal"])


def delta(value, base):
    return value - base if None not in (value, base) else None


def cell(value, scale=1, fmt="{}"):
    return "-" if value is None else fmt.format(value / scale if scale != 1 else value)


def main():
    failures = []
    rendered_rows = []
    for label, target_dir, target_triple in TARGETS:
        for suite, sig, example, no_default, features in ROWS:
            baseline_text, baseline_stack = measure(
                target_dir, target_triple, example, no_default, features + ["baseline"]
            )
            real_text, real_stack = measure(
                target_dir, target_triple, example, no_default, features
            )
            hal_text, hal_stack = measure(
                target_dir, target_triple, example, no_default, hal_features(features)
            )
            if None in (baseline_text, baseline_stack):
                failures.append(f"{label}/{example}: incomplete baseline")
            if None in (real_text, real_stack):
                failures.append(f"{label}/{example}: incomplete measurement")
            if None in (hal_text, hal_stack):
                failures.append(f"{label}/{example} (hal): incomplete measurement")
            rendered_rows.append((
                label, suite, sig,
                delta(real_text, baseline_text), delta(hal_text, baseline_text),
                delta(real_stack, baseline_stack), delta(hal_stack, baseline_stack),
            ))

    print()
    print("Values are real-minus-baseline deltas: the incremental flash and stack")
    print("cost of krabitls + the AEAD + the sig-verify path over the harness floor.")
    print("`hal` runs the row's verification, key exchange and client signature on")
    print("`krabi-crypto-hal` software machines; `built-in` on krabitls's backends.")
    print()
    print("| Target   | Suite             | Sig          | .text built-in (KiB) | .text hal (KiB) | Δ .text (B) | Stack built-in (B) | Stack hal (B) | Δ stack (B) |")
    print("|----------|-------------------|--------------|---------------------:|----------------:|------------:|-------------------:|--------------:|------------:|")
    for label, suite, sig, text, hal_text, stack, hal_stack in rendered_rows:
        print(
            f"| {label:<8} | {suite:<17} | {sig:<12} "
            f"| {cell(text, 1024, '{:.1f}'):>20} | {cell(hal_text, 1024, '{:.1f}'):>15} "
            f"| {cell(delta(hal_text, text)):>11} "
            f"| {cell(stack):>18} | {cell(hal_stack):>13} | {cell(delta(hal_stack, stack)):>11} |"
        )

    if failures:
        print(f"\nFailures: {len(failures)}", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
