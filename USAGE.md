# MarkovMakerCLI

Commands                                                                                    Command Purpose
python markov_password.py demo                                                              Self-contained demo, no files needed

python markov_password.py entropy "hunter2" "P@sse!" --table                                Analyse specific passwords + policy table

python markov_password.py train --corpus rockyou.txt --wordlist                             Train on any wordlist/corpus

python markov_password.py generate --count 10 --upper 1 --digits 1 --symbols 1 --entropy    Generate with constraints + full report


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
