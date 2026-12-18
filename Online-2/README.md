# Online 2: Stack Buffer Overflow with Canary Bypass

Exploits a stack buffer overflow in a vulnerable C program (`target.c`). The program reads a payload from `badfile` into a fixed-size stack buffer with an unbounded `strcpy`, guarded by a stack canary. The exploit overflows the buffer, rewrites the canary with its correct value so the check passes, and overwrites the return address to jump into injected shellcode that spawns a shell.

## Files

| File | What it does |
|---|---|
| `exploit_template.py` | Builds `badfile`: padding + the recovered canary + padding to the return address + shellcode |
| `target.c` | The vulnerable program (buffer size and canary seed depend on the student ID) |

## How it works

The buffer size is `80 + STUDENT_ID` and the canary is seeded from the student ID, so the layout is per-student. The values in `exploit_template.py` (canary `0x6bffc533`, buffer address `0xffffd2da`, canary offset `194`, return-address offset computed from the saved EBP) come from analysing the binary in GDB. The payload is:

```
[ 'A' x (canary_offset - 4) ][ canary ][ 'B' x (ret_offset - canary_offset - 4) ][ shellcode ]
```

## How to run

```bash
# 32-bit build, no stack protector or PIE, executable stack
gcc -m32 -fno-stack-protector -z execstack -no-pie target.c -o target

python3 exploit_template.py   # writes badfile
./target                      # runs with badfile -> spawns a shell
```

> The offsets and canary value are specific to one compiled binary and environment (ASLR off). They need to be re-derived in GDB if the binary or machine changes. The provided compiled `target` binary is not included here; rebuild it from `target.c` with the command above.
