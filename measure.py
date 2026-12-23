"""Run from Alpine root on macOS after cargo build --release --example bench."""
import re
import statistics
import subprocess

print("| TCP | KiB/方向 | 回显 MiB/s | 峰值 RSS MiB | drop 后 RSS MiB |")
print("|---:|---:|---:|---:|---:|")
for n, k in [(1,8),(100,8),(500,8),(1000,8),(1000,4),(1000,16)]:
    rows = []
    for _ in range(5):
        out = subprocess.check_output(
            ["/usr/bin/time","-l","target/release/examples/bench",str(n),str(k),"128"],
            stderr=subprocess.STDOUT, text=True)
        def field(pattern):
            return float(re.search(pattern,out)[1])
        rows.append((field(r"echo_MiBs=([\d.]+)"),
                     field(r"(\d+)\s+maximum resident set size")/1048576,
                     field(r"after_drop_RSS_MiB=([\d.]+)")))
    print(f"| {n} | {k} | " + " | ".join(f"{statistics.median(v):.2f}" for v in zip(*rows)) + " |",flush=True)
