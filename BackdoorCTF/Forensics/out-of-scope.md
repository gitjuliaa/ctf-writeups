# Out of Scope: CTF write-up

20 Dec 2026 · @julia

## Summary

The flag is `flag{c2p4_k3str3l_bl1nd_sp0t_715m}`. AES-GCM authenticated the decryption, so it is confirmed.

Challenge: Out of Scope (forensics / crypto). File: `out_of_scope.7z`, holding `root_ca.pem` and `evidence.jpg`. Hint: "Everything is in scope."

Solve path:

1. `evidence.jpg` carries three chained C2PA provenance manifests in APP11 segments.
2. The last manifest's data hash leaves out an APP12 segment tagged `BLND`. That segment is the "out of scope" blind spot: no signature covers it.
3. `BLND` is a raw 160×340 1-bit bitmap. XORing it with the halftone thumbnail in manifest 2 shows `SEAL_TOKEN: K3Y_9F2A_7C4B`.
4. Manifest 3 includes a custom `org.kestrel.vault` assertion: an RSW time-lock puzzle with T = 715,000,000 squarings mod a 2048-bit N, plus an AES-256-GCM ciphertext.
5. About 16 minutes of sequential squaring gives `x_T`. The key `sha256(x_T + ":" + token)` decrypts the flag.

The image branch gives the seal token and the crypto branch gives `x_T`. The AES key needs both, so neither branch alone opens the vault.

## Recon

The archive is not password-protected. With no 7z binary available, `py7zr` extracted it.

`root_ca.pem` is a self-signed P-256 root: CN = Kestrel Observatory Root CA, O = Kestrel Observatory Imaging, valid 2026–2035. It anchors the signing chain for the manifests, but the solve never needs it.

`evidence.jpg` is an 800×600 baseline JPEG. `strings` shows C2PA keywords (`jumb`, `c2pa.claim.v2`, `c2pa.signature`). Walking the JPEG markers gives this layout:

| Offset | Marker | Length (bytes) | Contents |
|---|---|---|---|
| 2 | APP0 | 16 | JFIF header |
| 20 | APP11 | 64,010 | JUMBF / C2PA, part 1 |
| 64,032 | APP11 | 21,391 | JUMBF / C2PA, part 2 |
| 85,425 | APP12 | 6,810 | BLND + unknown binary |
| 92,237 | DQT, SOF0, DHT, SOS | — | Image data up to EOI at 178,700 |

I joined the two APP11 payloads, dropping the repeated JUMBF box header from the second, and walked the box tree. It holds three manifests, each signing the one before it:

| # | Generator | Signer cert | Notable assertions |
|---|---|---|---|
| 1 | GIMP 2.10.38 | Ingest Pipeline 02 | 400×300 halftone PNG thumbnail of `sky_plate_01.jpg` |
| 2 | Darktable 4.8.1 | Export Worker 01 | 160×340 halftone PNG thumbnail of `sky_detail_plate.png`; actions: crop (x 30, y 70, 340×160), rotate 90° CW, monochrome halftone |
| 3 | Darktable 4.8.1 | Export Worker 01 | 400×300 JPEG thumbnail of `sky_plate_export.jpg`; extra ingredient; custom `org.kestrel.vault`; action `c2pa.edited` |

Manifest 3 also has a stray duplicate `c2pa.assertions` description box. That oddity is what pointed me to look at its assertions closely.

## The blind spot: the BLND segment

The `c2pa.hash.data` assertion in manifest 3 lists two byte ranges that its hash skips:

| Start | Length | End | Covers |
|---|---|---|---|
| 20 | 85,405 | 85,425 | Both APP11 segments (the manifest store itself; normal) |
| 85,425 | 6,812 | 92,237 | The whole APP12 BLND segment (not normal) |

Leaving out the manifest store is standard, because a manifest cannot hash itself. The second range is the "out of scope" region in the title. Anything in BLND can change without breaking any signature, so a C2PA validator would still report the file as valid.

The segment's payload starts with `BLND 00 A0 01 54`. Read as two big-endian 16-bit numbers, that is width 160 and height 340. The rest is exactly 6,800 bytes, and 160 × 340 / 8 = 6,800. So it is a raw 1-bit bitmap with no compression.

```python
b = open('blnd.bin','rb').read()          # APP12 payload
w, h = b[4]<<8 | b[5], b[6]<<8 | b[7]    # 160, 340
mask = Image.frombytes('1', (w, h), b[8:])
```

Shown on its own, the bitmap looks like halftone noise with a faint rotated word in it. 160×340 is also the exact size of manifest 2's thumbnail, and "BLND" suggests blending, so the next step was to combine the two.

## Recovering the seal token

XORing the BLND bitmap with manifest 2's 160×340 thumbnail, then rotating 90°, gives `SEAL_TOKEN: K3Y_9F2A_7C4B`.

```python
thumb = Image.open('thumb_m2.png').convert('1')   # 160x340 PNG from manifest 2
out = ImageChops.logical_xor(mask, thumb).transpose(Image.ROTATE_90)
out = out.filter(ImageFilter.MedianFilter(3))       # optional denoise
```

What I tried, in order:

| Attempt | Result |
|---|---|
| BLND on its own | Halftone noise with a faint rotated word |
| BLND XOR manifest 2 thumbnail, after a 2× resize round-trip | Readable but blurred: `SEAL_TOKEN: ?3Y-?F2A_7C?8` |
| BLND XOR manifest 2 thumbnail, from raw bits | Clearer. Some halftone noise is left, because the mask was not made from exactly this thumbnail |
| BLND XOR manifest 1 thumbnail, cropped and rotated as manifest 2's actions say | Worse. The re-done crop does not match bit-for-bit (I checked: it differs from manifest 2's thumbnail) |
| Raw-bits XOR + 3×3 median filter | Best read: `K3Y_9F2A_7C4B` |

The first character and the 4 stayed a little uncertain. I did not guess: the decryptor tried every `?3Y[_-]?F2A[_-]7C?B` variant (each `?` over A–Z and 0–9; each separator `_` or `-`). GCM's authentication tag rejects every wrong key, so only the right token can decrypt. The first try, `K3Y_9F2A_7C4B`, was correct.

## The vault: a time-lock puzzle

The `org.kestrel.vault` assertion is a Rivest–Shamir–Wagner time-lock puzzle. It decodes from CBOR to:

| Field | Value |
|---|---|
| N | 2048-bit modulus, factors not given |
| a | 2048-bit base |
| T | 715,000,000 |
| hash | sha256 |
| key_format | `decimal(x_T) + ':' + seal_token` |
| cipher | aes-256-gcm |
| nonce | `d28e788770c4ffaa89b7d7b6` |
| ciphertext | 50 bytes (34-byte plaintext + 16-byte tag) |

The key needs this value:

```
x_T = a^(2^T) mod N
```

If you know the factors p and q, the shortcut is to reduce the exponent first: `e = 2^T mod (p−1)(q−1)`, then `x_T = a^e mod N`. That takes milliseconds. Without the factors, the only known way is T squarings one after another, which cannot be split across cores.

Factoring attempts (all failed, about 5 minutes total):

- Fermat's method, 2 million steps: p and q are not close together.
- Trial division by the first 200,000 primes: no small factor.
- Pollard p−1 up to B = 300,000: p−1 is not smooth.

Brute force: with gmpy2, one 2048-bit modular squaring took about 1.36 µs on this machine. That puts 715M squarings at about 16 minutes, which is fine to just run:

```python
x = mpz(v['a']); N = mpz(v['N'])
for _ in range(v['T']):
    x = x * x % N
```

The `715m` at the end of the flag refers to this T.

## Decryption and flag

With `x_T` and the token, decryption printed `flag{c2p4_k3str3l_bl1nd_sp0t_715m}`. It reads as "C2PA Kestrel blind spot, 715M".

```python
key = sha256(f"{x_T}:K3Y_9F2A_7C4B".encode()).digest()
AESGCM(key).decrypt(bytes.fromhex(nonce), bytes.fromhex(ciphertext), None)
# b'flag{c2p4_k3str3l_bl1nd_sp0t_715m}'
```

Full solve script (needs `py7zr`, `cbor2`, `gmpy2`, `pillow`, `cryptography`). It uses the box offsets found during recon. The squaring loop takes about 16 minutes.

```python
import io, re, hashlib, cbor2, gmpy2, py7zr
from PIL import Image, ImageChops, ImageFilter
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

py7zr.SevenZipFile('out_of_scope.7z').extractall('.')
d = open('out_of_scope/evidence.jpg', 'rb').read()

# 1. JUMBF from the two APP11 segments (2nd drops its repeated 8-byte box header)
j = d[20+12:20+2+64010] + d[64032+20:64032+2+21391]

# 2. BLND bitmap from APP12
b = d[85425+4:85425+2+6810]
mask = Image.frombytes('1', (160, 340), b[8:])

# 3. Manifest 2 thumbnail (160x340 PNG) and XOR
thumb = Image.open(io.BytesIO(j[19481:])).convert('1')
out = ImageChops.logical_xor(mask, thumb).transpose(Image.ROTATE_90)
out.convert('L').filter(ImageFilter.MedianFilter(3)).save('token.png')
token = 'K3Y_9F2A_7C4B'   # read from token.png

# 4. Vault assertion and time-lock
v = cbor2.loads(j[70788+8:70788+1479])
x, N = gmpy2.mpz(v['a']), gmpy2.mpz(v['N'])
for _ in range(v['T']):
    x = x * x % N

# 5. Decrypt
key = hashlib.sha256(f'{x}:{token}'.encode()).digest()
print(AESGCM(key).decrypt(bytes.fromhex(v['nonce']), bytes.fromhex(v['ciphertext']), None))
```

## Takeaways

- **Read the hash exclusions.** A valid C2PA signature only covers what `c2pa.hash.data` covers. Anything inside an exclusion range besides the manifest store itself is unsigned and worth looking at.
- **Walk the JUMBF box tree; don't just run `strings`.** The vault assertion and the duplicate description box only showed up in a proper box walk.
- **Match dimensions.** The BLND header gives 160×340, the same as manifest 2's thumbnail. That match, plus the segment's name, pointed to XOR.
- **Keep bitmaps bit-exact.** Resizing a 1-bit image and back damaged the XOR result. Work from the raw bytes.
- **Let authenticated encryption check uncertain reads.** GCM rejects every wrong key, so a noisy OCR read can be brute-forced over its unclear characters at almost no cost.
- **Size a time-lock before trying to break it.** Spend a few minutes on cheap factoring, then benchmark the squaring rate. Here brute force took about 16 minutes, much less time than further attacks on N would likely have cost.
- **Not everything is needed.** The root CA and manifest 3's JPEG thumbnail were context, not steps in the solve.
