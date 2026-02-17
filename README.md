# Markov Password Generator 

- A character-level Markov chain password generator with built-in entropy analysis.

- This tool demonstrates how password predictability affects real security — and why human-style passwords are weaker than they appear.

---

## Major Takeaways

- How Markov chains model character patterns in text

- How attackers can exploit password predictability

- The difference between:

    - Random entropy (mathematical keyspace)

    - Markov entropy (predictability under a trained model)

- Why length matters more than complexity rules

---

## What Is a Markov Chain?

- A Markov chain predicts the next character based on the previous n characters.

- Example:

```python3
    # If trained on English text:
    "st" → most likely next letter is "o"
```

- So after "st", "o" is chosen more often than other letters.

- This mimics how attackers model leaked password datasets to generate likely guesses.

---

## How does this Program Work

- Train on a corpus file (text or wordlist)

- Generate passwords using a configurable Markov order

- Apply constraints:

    - Minimum uppercase characters

    - Minimum digits

    - Minimum symbols

    - No repeated characters

    - No dictionary words

- Compute:

    - Random entropy (H = L × log₂(N))

    - Markov entropy (self-information)

- Estimate crack time (assuming 1T guesses/sec)

---

## Why this Matters

- Humans create patterned passwords:

```text
    Dragon2024!
    SummerStorm1
```

- They look complex but follow predictable language structures.

- Attackers use:

    - Markov models

    - Probabilistic guessing

    - Large password leak datasets

- The report you have is essentially showing how much predictability reduces real strength:

    - Markov advantage = H_random - H_markov

- The larger the reduction, the more the model "knows" about the password.

---

## Enhancements

#### New constants

- STRENGTH_BANDS, TIME_AXIS, and CRACK_RATE are defined once at module level and shared across all three panels.

#### print_graph_guess_distribution (Panel 1)

- one horizontal bar per password. 
- Bar length is proportional to log₁₀(2^H) (i.e. the order of magnitude of the guess count), so bars stay readable regardless of the entropy range.
- Each row shows the password, the raw guess count in scientific notation, and a █░ bar.
- Bar colour and legend use the same strength-band colours as the rest of the script.

#### print_graph_cumulative_crack (Panel 2)

- a sparkline across a 10-column logarithmic time axis from 1ms to 1Myr.
- Each cell shows what percentage of the batch would be cracked by that point at 1T guesses/sec.
- Block-drawing characters ▁▂▃▄▅▆▇█ encode the fraction, and cells colour-shift green → yellow → red as more passwords fall.

#### print_graph_entropy_scatter (Panel 3)

- a horizontal axis spanning 0 to max(H) * 1.1 bits (always at least 130 bits so the Very Strong band is always visible).
- A ▬ band row shows the strength regions in colour.
- Each password gets a ◆ dot stacked vertically if two passwords land on the same column.
- A label row below tries to place password(Hb) annotations without overlapping; labels that would collide are silently dropped rather than corrupting alignment.
cmd_graph — loads or builds the model the same way generate does, generates the batch, and calls all three panels in order.

#### graph subparser 

- accepts --count (default 20), --min-len, --max-len, --upper, --digits, --symbols, and --width (default 72). No new dependencies.

---

## Key Insight

- Adding complexity rules barely increases entropy.
- Increasing length dramatically improves security.

- A long lowercase random password is often stronger than a short “complex” one.