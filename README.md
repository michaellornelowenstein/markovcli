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

## Key Insight

- Adding complexity rules barely increases entropy.
- Increasing length dramatically improves security.

- A long lowercase random password is often stronger than a short “complex” one.