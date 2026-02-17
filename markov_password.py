#!/usr/bin/env python3
"""
markov_password.py
Markov chain password generator with entropy analysis.

Usage:
    python markov_password.py train   --corpus <file>  [options]
    python markov_password.py generate                 [options]
    python markov_password.py entropy                  [options]
    python markov_password.py demo                     [options]

Run `python markov_password.py --help` for full option list.
"""

import argparse
import math
import json
import random
import re
import string
import sys
from collections import defaultdict
from pathlib import Path
from typing import Optional

# ── colour helpers ────────────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
CYAN   = "\033[36m"
RED    = "\033[31m"
DIM    = "\033[2m"


def col(text: str, code: str) -> str:
    """Wrap text in an ANSI colour code (no-op on Windows without VT support)."""
    return f"{code}{text}{RESET}"


# ── entropy formulas ──────────────────────────────────────────────────────────

def charset_size(password: str) -> int:
    """Return the effective alphabet size N for a password."""
    N = 0
    if any(c in string.ascii_lowercase for c in password):
        N += 26
    if any(c in string.ascii_uppercase for c in password):
        N += 26
    if any(c.isdigit() for c in password):
        N += 10
    symbols = set(string.punctuation)
    if any(c in symbols for c in password):
        N += len(symbols)  # 32 printable symbols
    return max(N, 1)


def entropy_random(length: int, N: int) -> float:
    """H = L * log2(N)  — classic random keyspace entropy."""
    return length * math.log2(N)


def entropy_markov(chain: "MarkovChain", password: str) -> float:
    """
    Markov-model entropy: H = -sum( log2 P(c_i | c_{i-1}) )
    This measures the self-information of the password under the model.
    Lower values → the model considers it more 'predictable'.
    """
    total = 0.0
    order = chain.order
    tokens = list(password)
    for i in range(order, len(tokens)):
        ctx = "".join(tokens[i - order : i])
        probs = chain.transition_probs(ctx)
        ch = tokens[i]
        p = probs.get(ch, 1e-10)
        total += -math.log2(p)
    return total


def crack_time_label(entropy: float) -> str:
    """Rough crack-time label assuming 1 trillion guesses/sec (offline fast hash)."""
    guesses = 2 ** entropy
    rate = 1e12  # guesses/sec
    seconds = guesses / rate
    if seconds < 1:
        return col("instant", RED)
    if seconds < 60:
        return col(f"{seconds:.1f} seconds", RED)
    if seconds < 3600:
        return col(f"{seconds/60:.1f} minutes", YELLOW)
    if seconds < 86400:
        return col(f"{seconds/3600:.1f} hours", YELLOW)
    if seconds < 31_536_000:
        return col(f"{seconds/86400:.1f} days", YELLOW)
    years = seconds / 31_536_000
    if years < 1_000:
        return col(f"{years:.1f} years", GREEN)
    return col(f"{years:.2e} years", GREEN)


def strength_label(entropy: float) -> str:
    if entropy < 28:
        return col("Very Weak", RED)
    if entropy < 36:
        return col("Weak", RED)
    if entropy < 60:
        return col("Reasonable", YELLOW)
    if entropy < 128:
        return col("Strong", GREEN)
    return col("Very Strong", GREEN)


# ── constraint helpers ────────────────────────────────────────────────────────

def meets_constraints(
    password: str,
    min_upper: int = 0,
    min_digits: int = 0,
    min_symbols: int = 0,
    no_repeat: bool = False,
    no_dict_words: bool = False,
    dict_words: Optional[set] = None,
) -> bool:
    if sum(1 for c in password if c.isupper()) < min_upper:
        return False
    if sum(1 for c in password if c.isdigit()) < min_digits:
        return False
    if sum(1 for c in password if c in string.punctuation) < min_symbols:
        return False
    if no_repeat:
        for i in range(len(password) - 2):
            if password[i] == password[i + 1] == password[i + 2]:
                return False
    if no_dict_words and dict_words:
        pw_lower = password.lower()
        if any(w in pw_lower for w in dict_words if len(w) >= 4):
            return False
    return True


# ── Markov chain ──────────────────────────────────────────────────────────────

class MarkovChain:
    """Character-level Markov chain of configurable order."""

    START = "\x02"  # STX — start-of-sequence sentinel
    END   = "\x03"  # ETX — end-of-sequence sentinel

    def __init__(self, order: int = 2):
        self.order = order
        # counts[ctx][next_char] = int
        self.counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    # ── training ──────────────────────────────────────────────────────────────

    def train_from_text(self, text: str) -> None:
        """Train on a free-form string (each 'word' or token is a training sample)."""
        tokens = re.findall(r"\S+", text)
        for tok in tokens:
            self._ingest(tok)

    def train_from_wordlist(self, words: list[str]) -> None:
        for w in words:
            self._ingest(w.strip())

    def _ingest(self, sample: str) -> None:
        padded = self.START * self.order + sample + self.END
        for i in range(self.order, len(padded)):
            ctx  = padded[i - self.order : i]
            char = padded[i]
            self.counts[ctx][char] += 1

    # ── probability lookup ────────────────────────────────────────────────────

    def transition_probs(self, ctx: str) -> dict[str, float]:
        row = self.counts.get(ctx, {})
        total = sum(row.values())
        if total == 0:
            return {}
        return {c: n / total for c, n in row.items()}

    # ── generation ────────────────────────────────────────────────────────────

    def generate(
        self,
        min_len: int = 8,
        max_len: int = 16,
        max_attempts: int = 5_000,
        constraint_fn=None,
    ) -> Optional[str]:
        for _ in range(max_attempts):
            result = self._sample_one(max_len)
            if result is None:
                continue
            if min_len <= len(result) <= max_len:
                if constraint_fn is None or constraint_fn(result):
                    return result
        return None

    def _sample_one(self, max_len: int) -> Optional[str]:
        ctx  = self.START * self.order
        chars: list[str] = []
        for _ in range(max_len + 1):
            probs = self.transition_probs(ctx)
            if not probs:
                break
            nexts = list(probs.keys())
            weights = list(probs.values())
            chosen = random.choices(nexts, weights=weights, k=1)[0]
            if chosen == self.END:
                break
            chars.append(chosen)
            ctx = (ctx + chosen)[-self.order :]
        return "".join(chars) if chars else None

    # ── serialisation ─────────────────────────────────────────────────────────

    def save(self, path: str) -> None:
        data = {
            "order":  self.order,
            "counts": {k: dict(v) for k, v in self.counts.items()},
        }
        Path(path).write_text(json.dumps(data, indent=2))

    @classmethod
    def load(cls, path: str) -> "MarkovChain":
        data = json.loads(Path(path).read_text())
        mc = cls(order=data["order"])
        for ctx, row in data["counts"].items():
            mc.counts[ctx] = defaultdict(int, row)
        return mc

    @property
    def is_trained(self) -> bool:
        return bool(self.counts)


# ── built-in demo corpus ──────────────────────────────────────────────────────

DEMO_WORDLIST = [
    # common English syllables / fragments — gives plausible pronounceable output
    "pass", "word", "secure", "lock", "key", "auth", "login",
    "tiger", "shadow", "falcon", "storm", "river", "mountain",
    "signal", "bridge", "castle", "knight", "dragon", "forest",
    "crystal", "thunder", "silver", "golden", "winter", "summer",
    "python", "markov", "chain", "entropy", "random", "cipher",
    "matrix", "vector", "lambda", "kernel", "socket", "packet",
    "admin", "super", "master", "hunter", "rocket", "comet",
    "stella", "violet", "amber", "ember", "nova", "orbit",
    "anchor", "blaze", "cobalt", "delta", "echo", "frost",
    "ghost", "herald", "ivory", "jasper", "lunar", "mango",
]


# ── display helpers ───────────────────────────────────────────────────────────

def print_entropy_report(
    password: str,
    chain: Optional["MarkovChain"] = None,
    label: str = "",
) -> None:
    L = len(password)
    N = charset_size(password)
    H_rand = entropy_random(L, N)

    print()
    if label:
        print(col(f"  Password : ", BOLD) + col(password, CYAN))
    else:
        print(col(f"  Password : ", BOLD) + col(password, CYAN))

    print(f"  Length   : {L}")
    print(f"  Charset  : {N}  (lowercase={'✓' if any(c.islower() for c in password) else '✗'}"
          f"  uppercase={'✓' if any(c.isupper() for c in password) else '✗'}"
          f"  digits={'✓' if any(c.isdigit() for c in password) else '✗'}"
          f"  symbols={'✓' if any(c in string.punctuation for c in password) else '✗'})")

    print(f"  H(random): {col(f'{H_rand:.2f} bits', BOLD)}  "
          f"— keyspace = {N}^{L} = 2^{H_rand:.1f}")

    if chain and chain.is_trained:
        H_mc = entropy_markov(chain, password)
        print(f"  H(markov): {col(f'{H_mc:.2f} bits', BOLD)}  "
              f"— self-information under the trained model")
        print(f"  Markov advantage: {col(f'{H_rand - H_mc:.2f} bits reduction', YELLOW)}"
              f"  (how much the model 'knows')")

    print(f"  Strength : {strength_label(H_rand)}")
    print(f"  Crack est: {crack_time_label(H_rand)}  (1T guesses/sec offline)")


def print_constraint_entropy_table(length: int) -> None:
    """
    Print a comparison table showing how different policy constraints
    affect the effective keyspace and entropy.
    """
    scenarios = [
        ("lowercase only",              26, 0,   0),
        ("lowercase + digits",          36, 0,   0),
        ("mixed case",                  52, 0,   0),
        ("mixed case + digits",         62, 0,   0),
        ("full printable ASCII",        95, 0,   0),
        ("full ASCII + 1 upper req'd",  95, 1,   0),
        ("full ASCII + 1 digit req'd",  95, 0,   1),
    ]
    header = f"{'Policy':<35} {'N':>5}  {'L':>4}  {'Entropy':>10}  {'Keyspace':>20}  Crack est"
    print()
    print(col(header, BOLD))
    print("─" * len(header))
    for name, N, _, __ in scenarios:
        H = entropy_random(length, N)
        ks = N ** length
        ct = crack_time_label(H)
        print(f"  {name:<33} {N:>5}  {length:>4}  {H:>9.2f}b  {ks:>20,}  {ct}")
    print()


# ── CLI commands ──────────────────────────────────────────────────────────────

def cmd_train(args: argparse.Namespace) -> None:
    corpus_path = Path(args.corpus)
    if not corpus_path.exists():
        print(col(f"Error: corpus file '{args.corpus}' not found.", RED))
        sys.exit(1)

    text = corpus_path.read_text(encoding="utf-8", errors="ignore")
    mc = MarkovChain(order=args.order)

    if args.wordlist:
        words = text.splitlines()
        mc.train_from_wordlist(words)
        print(f"Trained on {len(words):,} words from wordlist.")
    else:
        mc.train_from_text(text)
        token_count = len(re.findall(r"\S+", text))
        print(f"Trained on {token_count:,} tokens from corpus.")

    mc.save(args.model)
    print(col(f"Model saved → {args.model}", GREEN))
    print(f"  Order        : {mc.order}")
    print(f"  Context states: {len(mc.counts):,}")


def cmd_generate(args: argparse.Namespace) -> None:
    # Load or build model
    model_path = Path(args.model)
    if model_path.exists():
        mc = MarkovChain.load(str(model_path))
        print(col(f"Model loaded from {args.model}", DIM))
    else:
        print(col("No model file found — using built-in demo corpus.", YELLOW))
        mc = MarkovChain(order=args.order)
        mc.train_from_wordlist(DEMO_WORDLIST)

    # Common words for dictionary check
    dict_words: set[str] = set()
    if args.no_dict:
        dict_words = {w.lower() for w in DEMO_WORDLIST}

    constraint_fn = lambda pw: meets_constraints(
        pw,
        min_upper   = args.upper,
        min_digits  = args.digits,
        min_symbols = args.symbols,
        no_repeat   = args.no_repeat,
        no_dict_words = args.no_dict,
        dict_words  = dict_words,
    )

    print()
    print(col(f"Generating {args.count} password(s) — "
              f"length {args.min_len}–{args.max_len} chars", BOLD))
    print(f"  Constraints: ≥{args.upper} upper  ≥{args.digits} digit(s)  "
          f"≥{args.symbols} symbol(s)  no-repeat={args.no_repeat}")
    print()

    generated = 0
    for _ in range(args.count):
        pw = mc.generate(
            min_len     = args.min_len,
            max_len     = args.max_len,
            constraint_fn = constraint_fn,
        )
        if pw is None:
            print(col("  ✗ Could not satisfy constraints — try relaxing them or "
                      "train on a larger corpus.", RED))
        else:
            print_entropy_report(pw, chain=mc if args.entropy else None)
            generated += 1

    print()
    print(f"Generated {generated}/{args.count} passwords.")


def cmd_entropy(args: argparse.Namespace) -> None:
    model_path = Path(args.model)
    mc: Optional[MarkovChain] = None
    if model_path.exists():
        mc = MarkovChain.load(str(model_path))
        print(col(f"Model loaded from {args.model}", DIM))

    if args.passwords:
        for pw in args.passwords:
            print_entropy_report(pw, chain=mc)
    else:
        # Interactive mode
        print(col("Enter passwords to analyse (Ctrl-C or empty line to quit):", BOLD))
        try:
            while True:
                pw = input("  password> ").strip()
                if not pw:
                    break
                print_entropy_report(pw, chain=mc)
        except (KeyboardInterrupt, EOFError):
            print()

    if args.table:
        for L in (args.min_len, args.max_len, 20):
            print(col(f"\n── Entropy table for length = {L} ──", BOLD))
            print_constraint_entropy_table(L)


def cmd_demo(args: argparse.Namespace) -> None:
    """End-to-end demo: train → generate → entropy report."""
    print(col("\n══ Markov Password Demo ══\n", BOLD + CYAN))

    mc = MarkovChain(order=args.order)
    mc.train_from_wordlist(DEMO_WORDLIST)
    print(f"Trained built-in demo corpus  (order={args.order}, "
          f"states={len(mc.counts)})\n")

    configs = [
        {"label": "No constraints (baseline)",     "upper": 0, "digits": 0, "symbols": 0},
        {"label": "≥1 uppercase + ≥1 digit",       "upper": 1, "digits": 1, "symbols": 0},
        {"label": "≥1 upper + ≥1 digit + ≥1 sym",  "upper": 1, "digits": 1, "symbols": 1},
    ]

    for cfg in configs:
        print(col(f"── {cfg['label']} ──", BOLD))
        constraint_fn = lambda pw, c=cfg: meets_constraints(
            pw, min_upper=c["upper"], min_digits=c["digits"], min_symbols=c["symbols"]
        )
        for _ in range(3):
            pw = mc.generate(min_len=10, max_len=16, constraint_fn=constraint_fn)
            if pw:
                print_entropy_report(pw, chain=mc)
        print()

    print(col("── Entropy policy comparison (length = 12) ──", BOLD))
    print_constraint_entropy_table(12)


# ── argument parsing ──────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="markov_password",
        description="Markov chain password generator with entropy analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--model",   default="markov_model.json",
                   help="Path to the model file  (default: markov_model.json)")
    p.add_argument("--order",   type=int, default=2,
                   help="Markov chain order (default: 2)")

    sub = p.add_subparsers(dest="command")

    # ── train ──
    t = sub.add_parser("train", help="Train on a corpus file")
    t.add_argument("--corpus",    required=True, help="Path to training corpus")
    t.add_argument("--wordlist",  action="store_true",
                   help="Treat corpus as one-word-per-line wordlist")

    # ── generate ──
    g = sub.add_parser("generate", help="Generate passwords")
    g.add_argument("--count",     type=int, default=5)
    g.add_argument("--min-len",   type=int, default=10, dest="min_len")
    g.add_argument("--max-len",   type=int, default=16, dest="max_len")
    g.add_argument("--upper",     type=int, default=0,
                   help="Minimum uppercase characters")
    g.add_argument("--digits",    type=int, default=0,
                   help="Minimum digit characters")
    g.add_argument("--symbols",   type=int, default=0,
                   help="Minimum symbol characters")
    g.add_argument("--no-repeat", action="store_true", dest="no_repeat",
                   help="Forbid 3+ consecutive identical characters")
    g.add_argument("--no-dict",   action="store_true",
                   help="Reject passwords containing common words")
    g.add_argument("--entropy",   action="store_true",
                   help="Show full entropy report per password")

    # ── entropy ──
    e = sub.add_parser("entropy", help="Analyse entropy of given passwords")
    e.add_argument("passwords",   nargs="*",
                   help="Passwords to analyse (omit for interactive mode)")
    e.add_argument("--min-len",   type=int, default=8,  dest="min_len")
    e.add_argument("--max-len",   type=int, default=20, dest="max_len")
    e.add_argument("--table",     action="store_true",
                   help="Also print policy comparison table")

    # ── demo ──
    sub.add_parser("demo", help="Run an end-to-end demo (no files needed)")

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "train":
        cmd_train(args)
    elif args.command == "generate":
        cmd_generate(args)
    elif args.command == "entropy":
        cmd_entropy(args)
    elif args.command == "demo":
        cmd_demo(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()