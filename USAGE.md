# MarkovMakerCLI

Commands to explore all features:

demo — no files needed, good first run
```python
python markov_password.py demo
```

train — build a model from your own corpus
```python
# Free-text corpus (novel, logs, any prose)                 
python markov_password.py train --corpus corpus.txt

# One-word-per-line wordlist (e.g. rockyou.txt)
python markov_password.py train --corpus wordlist.txt --wordlist

# Higher-order model (more context, slower but more coherent)
python markov_password.py train --corpus corpus.txt --order 3 --model my_model.json
```
generate — produce passwords from a trained (or built-in) model
```python
# Basic — 5 passwords, default length 10–16
python markov_password.py generate

# Custom count and length
python markov_password.py generate --count 10 --min-len 12 --max-len 20

# With complexity constraints
python markov_password.py generate --upper 1 --digits 2 --symbols 1

# All constraints + full entropy report per password
python markov_password.py generate --count 8 --upper 1 --digits 1 --symbols 1 \
    --no-repeat --no-dict --entropy

# Use a specific trained model
python markov_password.py --model my_model.json generate --count 5 --entropy
```

entropy — analyse passwords you already have
```python
# Analyse one or more passwords directly
python markov_password.py entropy hunter2 correct-horse-battery-staple P@ssw0rd!

# Interactive mode (prompts for input)
python markov_password.py entropy

# Include the policy comparison table
python markov_password.py entropy --table

# With a trained model loaded (adds Markov entropy column)
python markov_password.py --model my_model.json entropy --table hunter2
```

graph — generate a batch and render the three panels
```python
# Default — 20 passwords, built-in corpus
python markov_password.py graph

# Larger batch, wider display
python markov_password.py graph --count 30 --width 100

# With constraints (same flags as generate)
python markov_password.py graph --count 20 --upper 1 --digits 1 --min-len 12

# Using a trained model
python markov_password.py --model my_model.json graph --count 25 --width 90
```

## What this does?

H(random) = L × log₂(N) — the classical keyspace entropy assuming a uniform random draw from alphabet of size N.
H(markov) = −Σ log₂ P(cᵢ | cᵢ₋₁...cᵢ₋ₖ) — the self-information of the password under your trained model. The gap between the two is the "Markov advantage": how many bits the model shaves off versus a brute-force attacker who doesn't know the generation policy.
Constraints supported
--upper N, --digits N, --symbols N, --no-repeat, --no-dict
Training on a real corpus
Point it at any wordlist (rockyou.txt, /usr/share/dict/words, etc.) with --wordlist, or at free-form text (Wikipedia dump, etc.) without that flag. The model is saved as a plain JSON file you can inspect or version.


## Example Demo Output
══ Markov Password Demo ══

Trained built-in demo corpus  (order=2, states=166)

── No constraints (baseline) ──

  Password : mountridger
  Length   : 11
  Charset  : 26  (lowercase=✓  uppercase=✗  digits=✗  symbols=✗)
  H(random): 51.70 bits  — keyspace = 26^11 = 2^51.7
  H(markov): 6.58 bits  — self-information under the trained model
  Markov advantage: 45.12 bits reduction  (how much the model 'knows')
  Strength : Reasonable
  Crack est: 1.0 hours  (1T guesses/sec offline)

  Password : knignarkov
  Length   : 10
  Charset  : 26  (lowercase=✓  uppercase=✗  digits=✗  symbols=✗)
  H(random): 47.00 bits  — keyspace = 26^10 = 2^47.0
  H(markov): 3.58 bits  — self-information under the trained model
  Markov advantage: 43.42 bits reduction  (how much the model 'knows')
  Strength : Reasonable
  Crack est: 2.4 minutes  (1T guesses/sec offline)

  Password : ralcobalcobal
  Length   : 13
  Charset  : 26  (lowercase=✓  uppercase=✗  digits=✗  symbols=✗)
  H(random): 61.11 bits  — keyspace = 26^13 = 2^61.1
  H(markov): 9.40 bits  — self-information under the trained model
  Markov advantage: 51.71 bits reduction  (how much the model 'knows')
  Strength : Strong
  Crack est: 28.7 days  (1T guesses/sec offline)

── ≥1 uppercase + ≥1 digit ──

── ≥1 upper + ≥1 digit + ≥1 sym ──

── Entropy policy comparison (length = 12) ──

Policy                                  N     L     Entropy              Keyspace
Crack est
───────────────────────────────────────────────────────────────────────────────────
─────────
  lowercase only                       26    12      56.41b  95,428,956,661,682,176
  1.1 days
  lowercase + digits                   36    12      62.04b  4,738,381,338,321,616,896  54.8 days
  mixed case                           52    12      68.41b  390,877,006,486,250,192,896  12.4 years
  mixed case + digits                  62    12      71.45b  3,226,266,762,397,899,821,056  102.3 years
  full printable ASCII                 95    12      78.84b  540,360,087,662,636,962,890,625  1.71e+04 years
  full ASCII + 1 upper req'd           95    12      78.84b  540,360,087,662,636,962,890,625  1.71e+04 years
  full ASCII + 1 digit req'd           95    12      78.84b  540,360,087,662,636,962,890,625  1.71e+04 years
