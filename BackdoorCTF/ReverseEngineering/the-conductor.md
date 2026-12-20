# The Conductor: Reverse Engineering Write-up

**Category:** Reverse Engineering
**File:** `dist/BOOTX64.EFI` (+ `README`)
**Flag:** `FLAG{CANVAS}`

---

## 1. The challenge

```
The conductor's instructions are short. Follow the path: go row by row left to right,
column by column down to up, and then a spiral inward with the clock from the start.
Play every movement in order and then you will see the art.

Flag format: FLAG{...}
```

```console
$ file BOOTX64.EFI
BOOTX64.EFI: PE32+ executable (DLL) (EFI application) x86-64 (stripped to external PDB), for MS Windows, 12 sections
```

It is a UEFI application built with MinGW GCC. There are no useful strings, and the section table stands out:

| Section   | RVA      | VSize   | Flags                 | Notes                          |
|-----------|----------|---------|-----------------------|--------------------------------|
| `.text`   | `0x1000` | `0x1a00`| code                  | loader, crypto, state machine  |
| `sysconf` | `0x3000` | `0x360` | code                  | **encrypted**                  |
| `appinit` | `0x4000` | `0x9b0` | code + data           | **encrypted**                  |
| `corelib` | `0x5000` | `0x4b0` | code + data           | **encrypted**                  |
| `.rdata`  | `0x7000` | `0x3f0` | data                  | AES S-box, Rcon, jump tables   |
| `appmeta` | `0x8000` | `0x5c0` | data                  | the "canvas" (0x5b0 bytes used)|
| `.bss`    | `0xb000` | `0x4f00`| bss                   | work buffers                   |

ImageBase is `0x3b6eb0000` and the entry point RVA is `0x1dc0`.

---

## 2. Reading `.text`

### 2.1 Crypto primitives

All of them use the AES S-box at `0x71c0` and Rcon at `0x71a8`:

| Address  | Role |
|----------|------|
| `0x1000` | AES-128 single-block encrypt (`rk, in, out`) |
| `0x1290` | Hash **update**: Davies–Meyer with AES. Each 16-byte message block is the *key*: `state = AES_block(state) ⊕ state` |
| `0x15a0` | Hash **final**: zero-pad, then a block holding the 64-bit length in bits |
| `0x1840` | **KDF** `(key, tag_byte, opt_16_bytes, out)`: hashes the tag, the optional data and the constant `"KDF"` under the key |
| `0x1400` | **AES-128-CTR** `(buf, len, key)`: counter starts at 0, big-endian increment. Used for both encryption and decryption |

### 2.2 The state machine

The entry point is a flattened control-flow loop on `state = [rsp+0x7c]`, starting at `0x5a`. There are two jump tables, at `0x701c` (states 8–0x2e) and `0x70b8` (states 0x4d–0x71):

| State  | What it does |
|--------|--------------|
| `0x5a` | Derives the master key, decrypts `sysconf` (tag `0xa1`) and calls its init |
| `0x13` | Anti-debug: two `rdtsc` readings; a delta above `0x4000000` triggers a busy loop |
| `0x2e` | Gets `EFI_LOADED_IMAGE_PROTOCOL` (the GUID is XOR-obfuscated) |
| `0x3c` | Reads the printable characters of `LoadOptions` (the command line) into `0xdde0` |
| `0x08` | Without options: reads the keyboard instead (echo and backspace supported) |
| `0x4d` | Copies `appmeta` (0x5b0 bytes) into `.bss` at `0xb000`, the **grid** |
| `0x64` | Decrypts `appinit` (tag `0xc3`) and runs it on the input; it emits a program into `0xb5c0`. Then hashes the *decrypted* `appinit` and encrypts it again |
| `0x19` | Decrypts `corelib` (tag `0xd4`, extra data = hash of `appinit`), runs the program on the grid, encrypts it again |
| `0x57` | Prints a closing message |

### 2.3 Master key

```
H_text = H( .text section bytes )                  # every executable section except the 3 encrypted ones
master = H( le64(ST->Hdr.Signature)                # "IBI SYST"  0x5453595320494249
          || le64(BS->Hdr.Signature)               # "BOOTSERV"  0x56524553544f4f42
          || le64(RT->Hdr.Signature)               # "RUNTSERV"  0x56524553544e5552
          || H_text )
```

The key depends on the bytes of `.text`, so any software breakpoint or patch breaks decryption. The three UEFI signatures are fixed constants, so the key can be computed offline:

```
master = 04079d7441a92d8b0aeb14b6a30fab4c
```

---

## 3. Decrypting the sections (Unicorn)

Rather than reimplement the hash, I mapped the PE into **Unicorn** and called the binary's own functions with the Windows x64 calling convention.

> ⚠️ **Pitfall:** the AES key-expansion loops test `test dl, 0xf` on the *pointer* into the stack buffer, so they assume a 16-byte-aligned stack.
> When a function is entered, `rsp` must be `≡ 8 (mod 16)`. My first attempt used an aligned `rsp`, which gave a wrong key and garbage output.

```python
import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *

pe = pefile.PE(sys.argv[1]); IB = pe.OPTIONAL_HEADER.ImageBase
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(IB, 0x20000); mu.mem_write(IB, pe.get_memory_mapped_image()[:0x20000])
secs = {s.Name.rstrip(b'\0').decode(): s for s in pe.sections}
STK, BUF, RET = 0x10000000, 0x20000000, 0x30000000
for a in (STK, BUF): mu.mem_map(a, 0x100000)
mu.mem_map(RET, 0x1000); mu.mem_write(RET, b'\xf4')

def call(addr, *args):
    sp = STK + 0x80000 - 8                      # rsp ≡ 8 mod 16 on entry
    for r, a in zip([UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9], args):
        mu.reg_write(r, a)
    mu.mem_write(sp, struct.pack('<Q', RET)); mu.reg_write(UC_X86_REG_RSP, sp)
    mu.emu_start(addr, RET)

A = lambda rva: IB + rva
H_UPD, H_FIN, KDF, CTR = A(0x1290), A(0x15a0), A(0x1840), A(0x1400)

def H(chunks, out):
    ctx = BUF + 0x800; mu.mem_write(ctx, b'\0' * 0x30)
    for p, n in chunks: call(H_UPD, ctx, p, n)
    call(H_FIN, ctx, out)

t = secs['.text']; H([(A(t.VirtualAddress), t.Misc_VirtualSize)], BUF + 0x100)
for i, sig in enumerate((0x5453595320494249, 0x56524553544f4f42, 0x56524553544e5552)):
    mu.mem_write(BUF + 0x300 + 8*i, struct.pack('<Q', sig))
MK = BUF + 0x400
H([(BUF+0x300, 8), (BUF+0x308, 8), (BUF+0x310, 8), (BUF+0x100, 16)], MK)

def dec(name, tag, extra=0):
    s = secs[name]; call(KDF, MK, tag, extra, BUF + 0x500)
    call(CTR, A(s.VirtualAddress), s.Misc_VirtualSize, BUF + 0x500)

dec('sysconf', 0xa1); dec('appinit', 0xc3)
s = secs['appinit']; H([(A(s.VirtualAddress), s.Misc_VirtualSize)], BUF + 0x700)
dec('corelib', 0xd4, BUF + 0x700)
open('img.bin', 'wb').write(bytes(mu.mem_read(IB, 0x20000)))
```

What the three sections contain:

- **`sysconf`**: obfuscated UEFI service thunks (OutputString, ReadKeyStroke, HandleProtocol, ...). Each one is a `jmp` through a table indexed by masked, multiplied pointers. Nothing interesting.
- **`appinit`**: the **conductor**, a parser plus a small VM.
- **`corelib`**: the **orchestra**, which applies moves to the grid.

---

## 4. `corelib`: the orchestra

The grid is **91 rows × 16 columns** (`0x5b0` bytes, a copy of `appmeta`).

The basic step, `play(col, row)` at `0x5000`:

```
grid[row][col] ^= (left + right + up + down) & 0xff      # neighbours outside the grid count as 0
```

The program is a list of 4-byte instructions `(op, a, b, c)`, dispatched through the table at `0x5480`:

| op | Meaning |
|----|---------|
| 0 | Row path: `play(x, row=a)` for `x = b → c` (either direction, inclusive) |
| 1 | Column path: `play(col=a, y)` for `y = b → c` |
| 2 | Row run: `play(x, a)` for `x = b .. b+c-1` |
| 3 | Column run: `play(a, y)` for `y = b .. b+c-1` |
| 4 | Row `a%91` += `c + [0..15]` |
| 5 | Reverse row `a%91` |
| 6 | Column `a&15` ^= `i ^ b` |

`appinit` only ever emits ops **0–3**. Ops 4–6 are decoys.

---

## 5. `appinit`: the conductor

### 5.1 Input format

1. **Base64** decode of the input (`0x4700`), up to 0x1000 bytes into `0xee00`.
2. **Tokenizer** (`0x4490`): opcode letters from `kqwzxvnpmbgh}`, with argument counts `[2,2,2,3,3,3,3,1,2,3,3,3,0]`. Each argument is one printable character (`0x21..0x7e`) that encodes a value. The result is a list of 4-byte instructions at `0xfe00`.
3. **Validator** (`0x42d0`):
   - at most **64** instructions
   - every jump target in range
   - **every instruction reachable** (DFS over the control flow)

### 5.2 VM (`0x4000`)

The VM has 8 byte registers `r[0..7]`, a 100 000-step limit and at most 0x200 emitted moves.

| Char | op | Semantics |
|------|----|-----------|
| `k` | 0 | `r[a] = b` |
| `q` | 1 | `r[a] += b` |
| `w` | 2 | `r[a] -= b` |
| `z` | 3 | **emit** op0 (row path) `(r[a], r[b], r[c])` |
| `x` | 4 | **emit** op2 (row run) |
| `v` | 5 | **emit** op1 (column path) `(r[a], r[b], r[c])` |
| `n` | 6 | **emit** op3 (column run) |
| `p` | 7 | `jmp a` |
| `m` | 8 | `if (--r[a]) jmp b` (loop) |
| `b` | 9 | `if (r[b] < r[a]) jmp c` |
| `g` | 10 | `grid[r[b]][r[a]] ^= r[c]` |
| `h` | 11 | `grid[r[b]][r[a]] += r[c]` |
| `}` | 12 | halt |

### 5.3 The key detail

Every **emit** also stamps the grid before `corelib` runs:

```
grid[start_row][start_col] ^= emit_index        # emit_index = 0, 1, 2, ...
```

So the final picture depends on the **exact sequence of movements**: how each path is split into moves and in what order. That is what *"Play every movement in order, in the purest form"* refers to:

- **one move per movement** (a whole row, a whole column, a whole spiral side);
- using the **pure from→to path ops** (`z`/`v` → op0/op1), which can also run backwards, as the "down to up" columns and the spiral need;
- no `g`/`h` edits to the grid.

---

## 6. Solving

The 64-instruction limit only forces the score to use loops. The emitted sequence is all that matters, so I simulated it directly:

1. **Rows:** 91 × `op0(r, 0 → 15)`
2. **Columns:** 16 × `op1(c, 90 → 0)` (bottom to top)
3. **Spiral:** clockwise and inward from (0,0). Each lap covers the top row L→R, the right column going down, the bottom row R→L and the left column going up. Corners are not repeated.

That gives 139 moves.

```python
d = open('img.bin', 'rb').read()

def run(ops):
    g = bytearray(d[0x8000:0x8000 + 0x5b0])
    for i, (op, a, b, c) in enumerate(ops):            # emit-time stamp
        r, cc = (a, b) if op in (0, 2) else (b, a)
        if r <= 90 and cc <= 15: g[r*16 + cc] ^= i & 0xff
    def play(c, r):
        s  = g[r*16+c-1] if c > 0  else 0
        s += g[r*16+c+1] if c < 15 else 0
        s += g[(r-1)*16+c] if r > 0  else 0
        s += g[(r+1)*16+c] if r < 90 else 0
        g[r*16+c] ^= s & 0xff
    for op, a, b, c in ops:
        st = 1 if c >= b else -1
        for x in range(b, c + st, st):
            play(x, a) if op == 0 else play(a, x)
    return g

ops  = [(0, r, 0, 15) for r in range(91)]            # rows, left → right
ops += [(1, c, 90, 0) for c in range(16)]            # columns, down → up
top, bot, left, right = 0, 90, 0, 15                 # clockwise spiral inward
while top <= bot and left <= right:
    ops.append((0, top, left, right))
    if top < bot:                     ops.append((1, right, top + 1, bot))
    if top < bot and left < right:    ops.append((0, bot, right - 1, left))
    if left < right and bot - 1 > top: ops.append((1, left, bot - 1, top + 1))
    top, bot, left, right = top + 1, bot - 1, left + 1, right - 1

g = run(ops)
for r in range(91):
    print(''.join('#' if chr(x) in '@BMW$&' else '.' for x in g[r*16:r*16+16]))
```

### 6.1 The art

The grid becomes ASCII art (dense `@BMW$&` against light ``.,'"`-``). Reading top to bottom:

```
##############..   F
##..............
##########......
##..............
##..............
................
##..............   L
##..............
##############..
................
..##########....   A
.####......####.
.##############.
.####......####.
................
..############..   G
.##.............
.##......#######
..############..
................
......######....   {
....###.........
..###...........
.###............
..###...........
....###.........
......######....
................
..############..   C
.##.............
..############..
................
   ... A ...
######......####   N
####.####...####
####....########
................
####........####   V
.####.......####
..####....####..
....########....
................
   ... A ...
..############..   S
..############..
.............##.
..############..
................
....######......   }
...........###..
............###.
...........###..
....######......
```

---

## 7. Flag

```
FLAG{CANVAS}
```

---

## Notes

- I didn't build the base64 "score" itself. The flag follows from simulating the moves it must emit, and it comes out as clean, readable art, which confirms the path reading.
- Main lessons:
  - Key derivation tied to the code bytes defeats patching and breakpoints, but emulating the binary's own routines gets around it.
  - Emulated calls must respect the ABI's stack alignment.
  - Decoy features (ops 4–6, `g`/`h`) and the hint "purest form" point to the one intended move sequence.
