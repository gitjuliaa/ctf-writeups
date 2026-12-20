# Orbital Tetris — Reverse Engineering Write-up

**Category:** Reverse Engineering
**Flag:** `flag{vmception!}`

## 1. Recon

```
$ file t.elf
ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
```

- Libraries: `libSDL2` (GUI), `libcrypto` (`EVP_aes_256_ctr`, so the flag is probably encrypted).
- Interesting symbol names survive in the RTTI strings:
  `tetris::VmcHost::initialize_obf_impl(CheckpointData, FlagData, ..., VmImage)`,
  `tetris::VmbHost`, `QueueVmbService`, `tetris::Engine`. So the checks run inside
  **two custom bytecode VMs**, which is where the flag name ("vmception") comes from.
- `--help` explains the challenge:

```
usage: ./t.elf [--replay FILE] [--gui]
Replay format (exactly 30 actions, one per line):
  piece_index rotation x
Objective: reconstruct one designated 850-point run. A different
sequence scoring 850 points is not sufficient. See README.txt for
the public target score/board milestones and constraints.
```

We don't get `README.txt`, so we have to recover the "milestones" ourselves. Any
wrong replay just prints `Replay rejected: the run does not match the target.`

## 2. Approach: don't reverse the VMs

Reversing two obfuscated VMs is the slow way. It's faster to:

1. pull the target data (config, piece sequence, shapes) out of memory,
2. find a per-step check we can use as an oracle,
3. rewrite the game logic and **search** for the run, using the binary to confirm candidates.

## 3. Main flow (headless replay)

From the cross-references to the `--help` / `flag=%s` strings:

| Address (file offset) | Purpose |
|---|---|
| `0x457e` | `mov [rsp+0x238], 0x5eed1234`: RNG seed |
| `0x4601` → `call 0xe660` | builds the game config / checkpoints / VM images |
| `0x4815` → `call 0x9c70` | parses the replay file |
| `0x4865` → `call 0x14b21` | starts the engine and its VM threads |
| `0x4927` → `call 0x14150` | runs the replay, returns success or failure |
| `0x4bb8` | `printf("flag=%s")` |

`0x14150` loops 30 times. Each time it sends one action (`call 0x10840`), then waits
for a **0x144-byte status record** at `rsp+0x50` (`call 0x11070`). Layout:

| Offset | Field |
|---|---|
| `+0x00` u32 | pieces placed |
| `+0x04` u32 | score |
| `+0x08` u16 | lines total |
| `+0x0a` i16 | combo |
| `+0x0c` u16[20] | board rows, top to bottom; bit *c* = column *c* |
| `+0x34` u8 | type of the next piece |
| `+0x35` u8 | **checkpoint failed** |
| `+0x36` u8 | game over / invalid placement |
| `+0x38` u16 | target score (0x352 = 850) |
| `+0x40` u32, `+0x44` | flag length + flag string (only filled on success) |

A breakpoint at **`base+0x14389`** (right after each status record comes back) gives
us the board, score and checkpoint result **after every piece**.

## 4. Dumping the config

Breaking at `base+0x4606` (after `0xe660` returns) and dumping the stack gives:

**Header (`rsp+0x230`)**
```
02 00 00 00          version 2
da 00 eb 1c          magic 0x1ceb00da
34 12 ed 5e          seed  0x5eed1234
52 03 00 00          target score 850
1e 00 00 00          30 pieces
03 00 00 00          3 checkpoints
+0x18  3 x 32-byte hashes (one per checkpoint)
+0x78  3 x 20-row boards (u16 rows)
+0xf0  scores 350, 550, 850
+0xfc  lines  3, 5, 8
```

The checkpoints fall after pieces **10, 20, 30**. The target boards:

```
After piece 10 (350 pts, 3 lines)   After 20 (550, 5)    After 30 (850, 8)
                                                          #.........
                                                          #.........
                                    ......#...            ##.#......
...#......                          ......##..            ####......
.#.#....##                          #########.            ####....##
.###...#.#                          ##.#######            .###..####
                                    ########.#            ##.#######
                                                          ########.#
```
(In the printout, bit 0 is the leftmost column.)

**Piece sequence (`rsp+0xce0`)**
```
0 1 5 3 4 6 2 3 0 6 | 2 5 4 1 6 2 5 4 0 3 | 1 5 2 4 3 1 6 0 3 0
```

**Shape table (`rsp+0x470+0xc0`)**: 7 types × 4 rotations × 4 u16 rows:
```
0 I  [f] [1,1,1,1]        4 Z  [3,6] [2,3,1]
1 O  [3,3]                5 J  [1,7] [3,1,1] [7,4] [2,2,3]
2 T  [2,7] [1,3,1] [7,2] [2,3,2]
3 S  [6,3] [1,3,2]        6 L  [4,7] [1,1,3] [7,1] [3,2,2]
```
`x` is the column where the trimmed mask's leftmost column lands. The piece is
hard-dropped from row 0.

## 5. Re-implementing the engine

`solve/eng.py` (about 25 lines): place the shifted mask, drop it while it doesn't
collide, OR it into the board, then remove full rows (`0x3ff`). I checked it against
the binary's board after every piece on random replays, and it matched exactly.

The oracle check: a replay that stacks pieces randomly stops at piece 10 with status
byte `+0x35 = 1`. So **each checkpoint is checked as soon as it is reached**.

## 6. Searching each segment

Each 10-piece segment goes from one known board to the next, so the three segments can
be searched separately (`solve/search2.py`):

- breadth-first search over (board, lines) states, removing duplicates at each layer;
- **pruning**: list the current rows from the bottom up. Each one must either be cleared
  later (we can't use more than the remaining line budget) or stay as a **subset** of the
  next unused target row. On top of that, the cells still needed must equal
  `4 × pieces_remaining` exactly. Without this pruning the search blows up past 450k
  states by depth 5.

Results, after merging rotations that give the same shape (I/S/Z r0=r2, O any):

| Segment | Paths | Distinct placements |
|---|---|---|
| 1 (pieces 0–9) | 768 | 6 |
| 2 (10–19) | 192 | 3 |
| 3 (20–29) | 1024 | 2 |

## 7. Picking the designated run

Several candidates reach the right boards, but the score and the hashes pick out one:

- Segment 1: three of the six candidates score only 300 at piece 10. Two more reach 350
  with a different line-clear order, but the binary still flags them at piece 10 because
  the checkpoint hash doesn't match. Only candidate #0 passes.
- Segments 2 and 3: I ran all 3 × 2 combinations through the binary (`solve/t1.py`).
  Exactly one passes all checkpoints and makes the program print the flag.

I never reversed the hash itself. Using the binary as the oracle made that unnecessary.

## 8. Solution

`solution_replay.txt`:
```
0 0 0     10 0 4    20 0 4
1 0 0     11 1 0    21 0 0
2 2 2     12 0 5    22 3 8
3 1 1     13 0 0    23 0 6
4 0 5     14 3 3    24 1 2
5 0 7     15 0 7    25 0 8
6 2 4     16 1 2    26 3 0
7 1 7     17 0 4    27 1 0
8 1 3     18 0 6    28 1 1
9 3 8     19 1 6    29 1 3
```

```
$ ./t.elf --replay solution_replay.txt
TETRIS headless replay
pieces=30 score=850 lines_total=8 combo=0
...
flag=flag{vmception!}
```

## Takeaways

- The answer is computed from data, not code: the "public milestones" the README would
  have given are sitting in memory once the config loader returns.
- A check that runs after every step gives you an oracle; you don't need to understand
  the VM's logic.
- With rows-as-subset pruning, a search that looked too big (~34^10 per segment)
  finishes in minutes in plain Python.
