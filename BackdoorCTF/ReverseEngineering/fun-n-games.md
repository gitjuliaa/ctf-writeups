# fun-n-games (rev) write-up

So this one's a reverse engineering challenge called fun-n-games, and honestly it almost got me a couple of times. Didn't give up though!

**Flag:** `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

## First look

We get one file, and `file` says:

```
ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped
```

So it's ARM64, static, stripped, and about 8 MB. Running `strings` shows a ton of OpenSSL stuff, plus `EVP_PKEY_CTX_new_id(HKDF)` sitting right next to a big blob of random-looking bytes. That smells like an encrypted payload.

## Getting it to run

I'm on x86, so I installed qemu-user. First try: it exits with code 1 and prints nothing. Even `-strace` shows nothing. Turns out the file just wasn't executable lol. One `chmod +x` later:

```
ptrace unavailable: run on a native or full-system aarch64 host (qemu-user does not implement ptrace)
```

Ok so now we're getting somewhere. Running with `-strace` shows what it's actually doing:

```
memfd_create(...) = 3
write(3, ..., 4082304)
clone(...)                       -> child
ptrace(PTRACE_TRACEME) = -ENOSYS -> exit(126)
```

So the parent decrypts a ~4 MB inner program into a memfd, forks a child, and the child does `PTRACE_TRACEME`. The parent is going to be a debugger for the child. qemu-user can't do ptrace, so that's where it dies.

## Dumping the inner binary

The parent writes the decrypted program into fd 3 and keeps it open until the child exits. So I used host strace to slow down `wait4` and copied the fd out while the process was still alive:

```bash
strace -f -o /dev/null -e inject=wait4:delay_enter=8000000 qemu-aarch64 ./bin &
cp /proc/<pid>/fd/3 payload
```

```
payload: ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped
```

Got it 🎉

## The decoy

Running the payload by itself:

```
guess 1/10> 0123
not_the_flag{untraced_fallback_path}
  exact 0  partial 3
```

It's Mastermind: 4 digits, each 0-6, 10 guesses. That flag is fake of course, it literally tells you so. When nothing is tracing it, the game takes a fallback path. The real logic only runs when the parent is attached.

## How the child talks to the parent

I disassembled both binaries with capstone. In the payload there are only two interesting `brk #0` instructions, at `0x4027c0` and `0x4027f0`. The send function goes like this:

```
str  "6202PART" magic -> [x0]
brk  #0
ldr  x1, [x0, #0x58]
cmp  x1, "PAPLIE3D"     ; did the tracer answer?
```

So the child puts a 0x60-byte message somewhere, points x0 at it, and hits a breakpoint. The parent's loop at `0x402950` in the outer binary does this:

- `wait4` until it sees a SIGTRAP stop
- `PTRACE_GETREGSET` to read x0
- `PTRACE_PEEKDATA` to read the message and check the magic
- handle the command, which is a number from 1 to 6
- `POKEDATA` a reply at offset +0x38, with `PAPLIE3D` at +0x58
- `SETREGSET` with pc += 4, then continue

All the secrets and all the game state live in the parent. The child is basically just the screen and keyboard.

## Emulating both processes

Reversing every command by hand seemed painful, so I emulated it instead. I wrote a Unicorn harness that runs both binaries from `_start`:

- a minimal Linux syscall layer: brk, mmap, read/write, openat→ENOENT, getrandom, and so on
- for the parent, clone just returns a fake pid
- wait4 in the parent switches over and runs the child until it hits a brk, then hands back a stopped status for SIGTRAP
- ptrace PEEK/POKE/GETREGSET/SETREGSET read and write the child's Unicorn memory and registers directly

Each run took about 2 seconds, and the decoy disappeared. I was now playing against the real referee.

## Stage 1: Mastermind

Command 1 sends the guess, and the parent scores it. The secret is set up right at the start of the tracer loop:

```
mac    = HMAC-SHA256(key @ 0x693fc0, bytes([7, 0]))
secret = bytes @ 0x694010 [0..3]  XOR  mac[0..3]
```

```python
>>> [a^b for a,b in zip(v(0x694010,4), m)]
[5, 2, 4, 5]
```

The code is 5245. Solved in 1 guess 😎

```
  exact 4  partial 0
  solved in 1
table 0d309bfaca3562de67440a8409425136
6 tiles, face down
end (l/r)>
```

…and then dominoes?? 😭

## Stage 2: dominoes

The game turns into dominoes with a face-down hand: you pick an end, then a tile, then a "call". I went back to the parent's handlers:

| cmd | what it does |
|---|---|
| 2 | deals a hand (max 3 hands). Each hand comes from a fixed HMAC seed, so it's the same every run |
| 3 | turn counter. It has to match the turn number, and it chains the transcript HMAC. After 18 turns the game moves to the final phase |
| 4 / 0x1c | plays a tile. The parent checks it's in your hand and not already used, then `total += a + b` |
| 4 / 0x1d | your call. It's correct if `total % 5 == 0`, `total > 4`, and `call == total / 5`, and then `good++` |
| 5 | finish. If `played == 18` and `good == 9`, it uses HMAC label 10 (win), otherwise label 8 (lose) |

So the win condition is: play all 3 hands completely (18 tiles) and get exactly 9 correct scoring calls.

Since the hand is "face down", I added a hook at the end of the deal code (`0x4031a8`) and read the hand straight out of the parent's state struct.
