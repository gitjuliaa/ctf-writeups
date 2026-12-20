# Dependency Hell: write-up

**Category:** misc / reversing
**Flag:** `flag{pubgrub_cant_do_linear_algebra}`

## The challenge

> Our intern pushed `flagchecker` to the internal package index on Friday. CI has been stuck on "Resolving dependencies..." ever since. Can you work out what it should have installed?
>
> The build machine runs CPython 3.9.18 on Linux x86_64.
> Warning: package resolvers can use many GB of RAM on this index. Set a memory limit.

The zip holds `README.txt` and a `wheels/` directory with **22,691 wheels** spread over **1,124 package names**. From the README:

```
pip install --no-index --find-links wheels "flagchecker[strict]"
```

- The resolved version of `flag-bit-NNN` is bit NNN of the flag: 8 bits per ASCII character, most significant bit first.
- On the build machine, the flag-bit versions are the same in every valid resolution.
- Names, versions, specifiers and markers follow the PyPA specifications.
- The wheels contain only metadata.

So the job is to **find a valid resolution by hand** and read the 288 flag bits (36 characters).

---

## 1. Extracting the metadata

Each wheel holds only `METADATA`, `WHEEL` and `RECORD`. I pulled every `METADATA` file into one JSON file with `zipfile`, then surveyed it:

- Every wheel is tagged `py3-none-any`, so there's no platform filtering.
- The only fields are `Name`, `Version` and `Requires-Dist`. There's no `Requires-Python`, and `Provides-Extra: strict` appears only on flagchecker.
- Every filename agrees with its metadata, and no two files share a normalised `(name, version)`.
- There are **no pre-release versions and no local versions**, so pip's pre-release rules don't come into it.
- Only three distinct markers appear: `python_version < "3.10"`, `python_version >= "3.10"` and `extra == "strict"`.

### PEP 440 / 508 edge cases

The index is built to catch anyone who matches specifiers by string or by hand. Names come in every spelling (`PY_CB2.297`, `Lib.Cf4.A29`, `core-d36.b0f`), so they must be normalised with `canonicalize_name`. The specifiers use every awkward feature:

| Specifier | Trap |
|---|---|
| `>3.1.post1,<=1!0.1` | Epoch `1!` sorts above every epoch-0 version, so this range is *not* empty |
| `>1.6` | Does **not** match `1.6.post1` (PEP 440 rule for exclusive `>`) |
| `!=2.3` | Excludes `2.3` but not `2.3.post1` |
| `==1.5.10.0` | Equal to `1.5.10` (trailing zeros don't count) |
| `==1!0.2.*`, `==1.20.*` | Prefix matching, including epochs |
| `~=2.0.post1` | Means `>=2.0.post1, ==2.*` |
| `2.8` vs `2.80` | Different versions |

Markers: on Python 3.9.18, `python_version` is `"3.9"`, so only the `< "3.10"` lines apply. Many packages list a second, conflicting set of requirements under `>= "3.10"`, which a careless solver would also apply. The `extra == "strict"` lines apply only to flagchecker, because the install asks for `flagchecker[strict]` and no dependency is requested with extras.

I didn't write any of these rules by hand. I used `packaging` (`Requirement`, `SpecifierSet.contains`, `Marker.evaluate`) with this environment:

```python
env = {"python_version": "3.9", "python_full_version": "3.9.18",
       "sys_platform": "linux", "platform_machine": "x86_64",
       "extra": "strict" if name == "flagchecker" else ""}
```

For every `(package, version)` I turned each applicable requirement into the set of versions of the target package that satisfy it. Repeated requirements on the same package are intersected.

---

## 2. First try: throw a solver at it (fails)

The direct encoding is easy to write:

- one boolean per `(package, version)`
- at most one version per package
- `flagchecker==1.0` is selected
- for each selected version and each requirement: `¬(P=v) ∨ ⋁(Q=w for w in allowed)`

That gives 22,691 variables and about 150k clauses. Both solvers I tried stalled:

- **CaDiCaL** (via pysat) found nothing in 20 minutes.
- **OR-Tools CP-SAT** (4 workers, pairwise table constraints) found nothing in 15 minutes.

Plain arc consistency doesn't remove a single version either. So this is real CI hell, and the structure needed a closer look.

---

## 3. Working out the structure

Grouping packages by how many versions they have shows a very regular design:

| Count | Versions | Requirements per version | Role |
|---|---|---|---|
| 288 | 2 (`0`, `1`) | none | `flag-bit-NNN`, the answer |
| 255 | 7 | none | **variables** with 7 values (versions like `2.5`, `2.5.post1`, `2.5.1.post1`, `1!0.5`, ...) |
| 261 | 6 | 2 × `!=a,!=b` | each version rules out 2 of the 7 values for two variables |
| 261 | 61 | 4 exact pins | each version pins one 6-version package and three variables |
| 58 | 49 | 5 bits + 2 exact pins | maps two variables to 5 flag bits |
| 1 | 1 | 319 | `flagchecker` requires all of the 61- and 49-version packages |

Every package is reachable from `flagchecker[strict]`, and every one must be installed.

### The 49-version packages: reading bits out

Each of the 58 packages pins two variables exactly, and its 49 versions cover all 7 × 7 value pairs. So **the flag bits are a fixed function of the variables**. Pin the variables down and you can read off the flag.

### The 61-version packages: traps plus Latin squares

Each 61-version package version pins `(S, x, y, z)`: one 6-version package `S` and three variables. The pinned version of `S` then rules out two values on two of `x`, `y`, `z`. Checking each version against its own `S` leaves:

- **12 versions per package that contradict themselves.** These are dead ends that make a resolver backtrack.
- **49 consistent versions.** The allowed `(x, y, z)` triples form a **Latin square**: any two values determine the third. This holds for 251 of the 261 packages. The other 10 are almost Latin, with 43 distinct pairs on two of their three axes.

Latin-square constraints of order 7 behave like XOR constraints. Unit propagation and clause learning get almost nothing out of them, and that's why both solvers stalled.

---

## 4. The key insight: it's linear algebra mod 7

A Latin square that is the addition table of a group, after relabelling, is called a **group isotope**. The test:

1. Pick a row `x0` and column `y0`. Let `f(y) = L(x0, y)` and `g(x) = L(x, y0)`.
2. Define the loop `u ∘ v = L(g⁻¹(u), f⁻¹(v))`. Its identity is `e = L(x0, y0)`.
3. Take any `h ≠ e` and compute its powers. If they run through all 7 values, the loop is cyclic of order 7. Label `γ(hᵏ) = k`.
4. Then `α(x) = γ(g(x))` and `β(y) = γ(f(y))` satisfy **`α(x) + β(y) ≡ γ(z) (mod 7)`** for every allowed triple. Check this.

All 251 Latin constraints pass. So each one is an addition mod 7 with hidden relabellings of the versions.

### Making the labelling global

Each variable shows up in several constraints, and every constraint suggests its own labelling. For Z₇, labellings of the same variable can only differ by an **affine map** `t ↦ a·t + b`. So:

1. Give each variable a **reference labelling** taken from the first constraint it appears in.
2. Rewrite every constraint in those reference labels and search for `a, b ∈ {1..6}` and `k` with `a·r_x + b·r_y − r_z ≡ k (mod 7)` over all 49 triples.

All 251 constraints fit. The resolution problem has become:

> **251 linear equations over GF(7) in 255 unknowns**, plus 10 non-linear side constraints.

---

## 5. Solving

**Gaussian elimination over GF(7)** (inverses `1⁻¹=1, 2⁻¹=4, 3⁻¹=5, 4⁻¹=2, 5⁻¹=3, 6⁻¹=6`):

- rank **251**, consistent, **4 free variables**, giving 7⁴ = 2,401 candidate assignments

I then filtered the candidates with the **10 near-Latin constraints** (as allowed-tuple tables):

- **exactly 1 solution** is left

From there everything else follows:

- each 61-version package has exactly one version matching the solved variables, and that version pins its 6-version package
- each 49-version package has exactly one version, and that version fixes 5 flag bits

### Verification

I checked the final assignment (1,124 packages, one version each) again, straight from the raw `METADATA` text: every `Requires-Dist` line, re-parsed, with markers evaluated for CPython 3.9.18 on Linux and `extra="strict"` on flagchecker.

```
assigned 1124 of 1124
violations 0
```

The variable solution is unique, and the bits are a fixed function of it. So the flag bits match in every valid resolution, as the README says.

## 6. The flag

Reading `flag-bit-000` … `flag-bit-287` in order, 8 bits per byte, most significant bit first:

```
flag{pubgrub_cant_do_linear_algebra}
```

PubGrub is the algorithm behind uv and Poetry; pip uses the similar resolvelib. Backtracking resolvers (and general CDCL SAT solvers) handle these equations very badly. Gaussian elimination solves them instantly.

---

## Scripts

| Script | Purpose |
|---|---|
| `extract.py` | dump every wheel's `METADATA` / `WHEEL` to `all.json` |
| `analyze.py` | parse with `packaging`, evaluate markers and specifiers, build the `(pkg, version) → {dep: allowed versions}` graph |
| `solve.py`, `cpsat.py` | the brute-force SAT and CP-SAT tries (both stall) |
| `local.py`, `latin.py` | remove the self-contradicting versions; find the 49-tuple Latin squares |
| `z7.py` | recover the Z₇ isotope labellings and turn each square into a linear equation |
| `gauss.py` | Gaussian elimination over GF(7), enumerate the null space, filter with the 10 non-Latin constraints |
| `final.py` | fill in the remaining packages, decode the flag, verify the whole resolution |

## Takeaways

- Let a real implementation (`packaging`) handle PEP 440/508. Epochs, `.post` releases with `>`, trailing zeros and the conflicting `>= "3.10"` requirement lines are all there to trip up string matching.
- When a general solver stalls on a structured instance, look at the shape of the constraints. Here the shape was a Latin square, which really meant an equation mod 7.
- XOR- and modular-arithmetic constraints are a known weak spot for clause-learning solvers and backtracking dependency resolvers. Algebra solves them easily.
