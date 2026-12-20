# Grandpa's Teletext: write-up

**Name:** couch potato
**Category:** forensics / signals
**Flag:** `flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}`

**Desc:** Last night Grandpa was watching Avengers: Doomsday on TV. During the ad break he got bored, grabbed the remote and went poking around Teletext, and he swears he saw the flag on "that page with the hidden bit". Now he can't remember which page.
Luckily his paranoid grandson had a logic analyser on the IR receiver and the HDMI cable, and a capture card recording Teletext the whole evening. He even dug out the TV's service manual.
Find what Grandpa was looking at while Doom took a commercial break.

## The challenge

> Last night Grandpa was watching Avengers: Doomsday on TV. During the ad break he got bored, grabbed the remote and went poking around Teletext, and he swears he saw the flag on "that page with the hidden bit". Now he can't remember which page.
> ... a logic analyser on the IR receiver and the HDMI cable, and a capture card recording Teletext ...

`public.zip` contains three files:

| File | What it is |
|---|---|
| `living_room.sr` | sigrok session file: 100 kHz, 2 channels (`IR`, `CEC`), 120 s |
| `teletext.t42` | raw teletext packets, 42 bytes each (7774 packets, 21:04:00 to 21:07:26) |
| `remote_codes.txt` | the "service manual" page: RC-5 command table for the remote |

Key points from the manual:

- The remote speaks **RC-5**. TV keys use system address **0** and Teletext keys (HOLD 41, SIZE 43, REVEAL 44, ...) use system address **2**.
- TEXT = 60. Fastext keys: RED 55, GREEN 54, YELLOW 50, CYAN 52.
- PROGRAMME and Fastext keys are **also forwarded to the HDMI source over CEC** (`<User Control Pressed>`).

The plan:

1. Work out which keys Grandpa pressed (IR).
2. Line the button presses up with the teletext clock (CEC).
3. Rebuild what the TV showed at that moment (teletext).

---

## 1. Decoding the IR channel (RC-5)

A `.sr` file is a zip. The `logic-1-*` chunks hold one byte per sample, and bit 0 is IR, bit 1 is CEC. The IR line idles high: the demodulated receiver output is active-low.

RC-5 is Manchester-coded at 1.778 ms per bit, or 889 µs per half-bit, which is about 89 samples at 100 kHz. A frame is 14 bits: `S1 S2 T A4..A0 C5..C0`. Turning every run of samples into a count of half-bits, adding the missing leading space half, and pairing the halves gives the bits:

```python
halves = [0]
for level, dur in frame:            # level: 1 = idle/space, 0 = mark
    halves += [1 - level] * round(dur / 88.9)
bits = [1 if (a, b) == (0, 1) else 0 for a, b in zip(halves[::2], halves[1::2])]
toggle, addr, cmd = bits[2], int(bits[3:8]), int(bits[8:])   # cmd += 64 if S2 == 0
```

Decoded timeline. Repeated frames with the same toggle bit are one held key.

| t (s) | sys | cmd | key | note |
|---|---|---|---|---|
| 3.0, 5.2 | 0 | 16 | VOL+ | two presses |
| 8.0 | 0 | 32 | PROG+ | |
| 10.4 | | | | truncated frame, ignore |
| 12.0 | 0 | 60 | **TEXT** | |
| 13.0 | 0 | 54 | **GREEN** | |
| 14.1 | 0 | 5 | **5** | held, T=1 |
| 15.3 | 5 | 5 | | system 5 is not the TV, ignore. Same toggle anyway. |
| 16.0 | 0 | 5 | **5** | T=0, a new press |
| 17.2 | 0 | 2 | **2** | |
| 19.0 | 0 | 55 | **RED** | |
| 31.5 | 2 | 41 | **HOLD** on | |
| 37.5 | 2 | 44 | **REVEAL** on | |
| 45.5 | 2 | 44 | REVEAL off | |
| 46.5 | 2 | 41 | HOLD off | |
| 50.0, 55.0 | 2 | 43 | SIZE | 52.7 is another truncated frame |
| 73.0 | 2 | 41 | **HOLD** on | |
| 79.0 | 2 | 44 | **REVEAL** on | |
| 87.0 | 2 | 44 | REVEAL off | |
| 88.0 | 2 | 41 | HOLD off | |
| 100.0 | 0 | 17 | VOL- | |

So Grandpa opened Teletext, typed page **552**, pressed **RED**, and then **twice** froze the page and revealed the concealed text.

## 2. Decoding CEC and syncing the clock

CEC bits: the start bit is about 3.7 ms low. Each data bit lasts 2.4 ms: a short low (0.6 ms) is `1` and a long low (1.5 ms) is `0`. Each byte is 8 data bits plus EOM and ACK. On a directly addressed message, the follower pulls the ACK bit low. So **ACK=0 means the message was received**, and ACK=1 means NACK, which makes the sender retry.

| t (s) | frame | meaning | ACK |
|---|---|---|---|
| 0.5 to 1.06 | polling, vendor ID, power status | bus housekeeping | |
| 9.0 | `03 44 30` | User Control Pressed: Channel Up | |
| 13.06 | `03 44 73` | User Control Pressed: F3 (green) | |
| 19.06 | `03 44 72` | User Control Pressed: F2 (red) | |
| **20.000** | `30 64 00 "#1 21:05:00"` | Set OSD String, STB to TV | **ACK** |
| 21.0 (x3) | `"#1 21:05:47"` | | NACK, decoy |
| 22.6 (x3) | `"#2 PGCRC8 12"` | | NACK, decoy |
| 23.69 | `"#2 PGCRC8 07"` | | ACK |
| 25.0 (x3) | `"#3 21:04:29"` | | NACK, decoy |
| 26.06 | `"#3 HIDDEN ROW"` | | ACK |

The forwarded GREEN and RED keys confirm the IR decode. The received OSD string `#1 21:05:00` at t = 20.000 s fixes the clock:

> **capture t = 0 is 21:04:40** (on the broadcast clock).

The NACKed strings are decoys: they give a different time offset and lead to the wrong subpages. I couldn't confirm what `PGCRC8 07` is meant to check, and the solve didn't need it.

Key events in wall-clock time:

| Event | t | Clock |
|---|---|---|
| TEXT | 12.0 | 21:04:52 |
| 552 entered | 17.2 | 21:04:57 |
| RED | 19.0 | 21:04:59 |
| HOLD #1 / REVEAL | 31.5 / 37.5 | **21:05:11.5** / 21:05:17.5 |
| HOLD #2 / REVEAL | 73.0 / 79.0 | **21:05:53** / 21:05:59 |

## 3. Parsing the teletext

Each `.t42` packet is 42 bytes:

- 2 Hamming 8/4 bytes for magazine and row. The data bits are at positions 1, 3, 5, 7.
- For row 0 (the page header): 8 Hamming bytes for page units and tens, the subcode, and control bits. Then 32 odd-parity display bytes, ending with the clock (`21:04/59`).
- Rows 1 to 24 are 40 odd-parity display bytes.
- **Packet 27/0** holds the Fastext links: 6 links × 6 Hamming bytes. The magazine bits are XORed with the current magazine.

Every packet passes its Hamming and parity checks, so there's no error correction to worry about.

Pages broadcast: `100-106, 200, 300, 470, 552, 555, 600`, plus the hex pages **`3C9, 4F0, 5A1, 6B2, 7E1`**. Hex pages can't be typed on a remote, so they're "hidden" pages.

```
P100  GRANDTEXT - THE LATE SERVICE     links: R=101 G=3C9 Y=300 C=600
P552  LATE NIGHT QUIZ                  links: R=7E1 G=5A1 Y=6B2 C=4F0
      Q1..Q6, "Answers on the coloured buttons"   Ans A / Ans B / Ans C / Ans D
P555  YOUR STARS TONIGHT  "Lucky code: flag{coffee_velvet_muffin}"   (concealed, decoy)
P600  TV TONIGHT 1/9: "20:30 AVENGERS: DOOMSDAY (12A)"
```

So **RED on page 552 goes to P7E1**. It and the other hex pages are "QUIZ ANSWERS" pages that cycle through **24 subpages**, about one every 4 to 6 seconds. Each one says `Answer part:`, followed by rows 6 to 14 drawn in **mosaic (sixel) graphics** that are **concealed** (control code `0x18`), with `Press REVEAL` on row 23.

### Rendering the mosaic text

Each character cell in graphics mode is a 2×3 block. Bits 0, 1, 2, 3, 4, 6 of the character code are the six sixels, from top-left to bottom-right. Three teletext rows give a 9-pixel-high line of big text. Glyphs sit on a 6-pixel pitch (5 pixels of glyph plus 1 blank column).

```python
bits = [c & 1, c & 2, c & 4, c & 8, c & 16, c & 64]   # TL TR ML MR BL BR
```

I rendered all the subpages with REVEAL on and matched glyphs against a small template set. This turns up **~120 decoy fragments** across the five answer pages. Every subpage is one of:

- an opening half, `flag{<flavour>_<bake>_<item>_<verb>` (e.g. `flag{coffee_biscuit_roll_topped`)
- a closing half, `_with_<x>_and_<y>}` (e.g. `_with_crushed_sugar_and_almonds}`)
- blank (`(no answer on this page)`)

Any opening half fits any closing half. So you can't guess the flag: the **exact subpage on screen at each HOLD** decides it.

### What was on screen

P7E1 transmissions around the two HOLDs:

```
... 24@21:05:04  1@21:05:09  1@21:05:12  2@21:05:16 ...
... 5@21:05:45   6@21:05:50  6@21:05:56  7@21:05:57 ...
```

- **HOLD #1 at 21:05:11.5** freezes **P7E1 subpage 1/24**, which arrived at 21:05:09 and was sent again at 21:05:12. REVEAL at 21:05:17.5 shows:

```
flag{vanilla
_sponge_cake
_topped
```

- **HOLD #2 at 21:05:53** freezes **P7E1 subpage 6/24**, which arrived at 21:05:50 and was sent again at 21:05:56. REVEAL at 21:05:59 shows:

```
_with_whippe
d_cream_and_
berries}
```

Each HOLD falls on a subpage that was broadcast twice in a row. So the answer holds up even if the clock sync is off by a couple of seconds.

Joined together:

```
flag{vanilla_sponge_cake_topped_with_whipped_cream_and_berries}
```

## Traps and decoys

- **P555's plain-text "Lucky code"** (`flag{coffee_velvet_muffin}`) is concealed too, but Grandpa never went to 555.
- **The stray RC-5 frame with system address 5** in the middle of the digits. Counting it gives 5-5-5-2 and the wrong page.
- **The NACKed CEC OSD strings.** Syncing on `21:05:47` or `21:04:29` lands the HOLDs on other subpages: two closing halves, or halves from other pages.
- **The hundreds of fragments that fit together.** Only correct timing picks the right pair.
- **Reading the mosaic text by eye.** On my first pass I read `sponge` as `spoon`, because `g`, `k` and `y` look alike in the 5×7 font. Matching glyphs programmatically and checking character counts caught it.

## One open question

RED (21:04:59.0) falls in the same second that page 552 is first received after the digits are typed. A real decoder needs page 552's packet 27 to know where RED goes. The puzzle's design (552's red link is P7E1, and the two halves line up) points to the intended path being 552 → RED → P7E1, and that path gives the flag above.
