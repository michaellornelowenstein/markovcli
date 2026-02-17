#!/usr/bin/env python3
"""
markov_password.py
Markov chain password generator with entropy analysis.

Usage:
    python markov_password.py train   --corpus <file>  [options]
    python markov_password.py generate                 [options]
    python markov_password.py entropy                  [options]
    python markov_password.py demo                     [options]
    python markov_password.py graph                    [options]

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


def section(title: str, width: int = 52) -> str:
    """Return a bold section header line."""
    return col(f"  ┌─ {title} ", BOLD)


def divider(width: int = 52) -> str:
    return col("  " + "─" * width, DIM)


def info(label: str, value: str, label_width: int = 14) -> str:
    return f"  {col(label.ljust(label_width), DIM)}{value}"


def ok(msg: str) -> str:
    return col(f"  ✔  {msg}", GREEN)


def warn(msg: str) -> str:
    return col(f"  ⚠  {msg}", YELLOW)


def err(msg: str) -> str:
    return col(f"  ✖  {msg}", RED)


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

    has_lower   = any(c.islower()               for c in password)
    has_upper   = any(c.isupper()               for c in password)
    has_digit   = any(c.isdigit()               for c in password)
    has_symbol  = any(c in string.punctuation   for c in password)

    def tick(flag: bool) -> str:
        return col("✓", GREEN) if flag else col("✗", DIM)

    print()
    print(f"  {col(password, BOLD + CYAN)}")
    print(divider())
    print(info("Length",   str(L)))
    print(info("Charset",  (
        f"{N}  "
        f"[lower {tick(has_lower)}  "
        f"upper {tick(has_upper)}  "
        f"digits {tick(has_digit)}  "
        f"symbols {tick(has_symbol)}]"
    )))
    print(info("H(random)", (
        f"{col(f'{H_rand:.2f} bits', BOLD)}  "
        f"{col(f'({N}^{L} = 2^{H_rand:.1f})', DIM)}"
    )))

    if chain and chain.is_trained:
        H_mc = entropy_markov(chain, password)
        reduction = H_rand - H_mc
        print(info("H(markov)",
            f"{col(f'{H_mc:.2f} bits', BOLD)}  "
            f"{col('(self-information under model)', DIM)}"
        ))
        print(info("Advantage",
            f"{col(f'−{reduction:.2f} bits', YELLOW)}  "
            f"{col('(model knowledge)', DIM)}"
        ))

    print(info("Strength",  strength_label(H_rand)))
    print(info("Crack est", f"{crack_time_label(H_rand)}  {col('@ 1T guesses/sec offline', DIM)}"))


def print_constraint_entropy_table(length: int) -> None:
    """
    Print a comparison table showing how different policy constraints
    affect the effective keyspace and entropy.
    """
    scenarios = [
        ("lowercase only",              26),
        ("lowercase + digits",          36),
        ("mixed case",                  52),
        ("mixed case + digits",         62),
        ("full printable ASCII",        95),
        ("full ASCII + 1 upper req'd",  95),
        ("full ASCII + 1 digit req'd",  95),
    ]

    col_policy   = 34
    col_n        = 5
    col_entropy  = 11
    col_keyspace = 22

    header = (
        f"  {'Policy':<{col_policy}}"
        f"{'N':>{col_n}}"
        f"  {'L':>3}"
        f"  {'Entropy':>{col_entropy}}"
        f"  {'Keyspace':>{col_keyspace}}"
        f"  Crack est"
    )
    print()
    print(col(header, BOLD))
    print(divider(len(header) - 2))
    for name, N in scenarios:
        H  = entropy_random(length, N)
        ks = N ** length
        ct = crack_time_label(H)
        print(
            f"  {name:<{col_policy}}"
            f"{N:>{col_n}}"
            f"  {length:>3}"
            f"  {H:>{col_entropy - 1}.2f}b"
            f"  {ks:>{col_keyspace},}"
            f"  {ct}"
        )
    print()


# ── graph helpers ────────────────────────────────────────────────────────────

# Strength bands: (min_entropy_inclusive, label, ANSI colour code)
STRENGTH_BANDS = [
    (0,   "Very Weak",  RED),
    (28,  "Weak",       RED),
    (36,  "Reasonable", YELLOW),
    (60,  "Strong",     GREEN),
    (128, "Very Strong",GREEN),
]

# Logarithmic time axis for cumulative crack curve
# Each entry: (threshold_seconds, display_label)
TIME_AXIS = [
    (1e-3,       "1ms"),
    (1,          "1s"),
    (60,         "1min"),
    (3_600,      "1hr"),
    (86_400,     "1day"),
    (2_592_000,  "1mo"),
    (31_536_000, "1yr"),
    (3.15e9,     "100yr"),
    (3.15e11,    "10kyr"),
    (3.15e13,    "1Myr"),
]

CRACK_RATE = 1e12  # guesses / second (offline fast hash)


def _strip_ansi(s: str) -> str:
    """Remove ANSI escape sequences to get the printable width of a string."""
    return re.sub(r"\033\[[0-9;]*m", "", s)


def _bar(filled: int, total: int, fill_char: str = "█", empty_char: str = "░") -> str:
    """Return a filled/empty bar string of exactly `total` characters."""
    filled = max(0, min(filled, total))
    return fill_char * filled + empty_char * (total - filled)


def _band_colour(entropy: float) -> str:
    """Return the ANSI colour code for the strength band at this entropy value."""
    colour = RED
    for threshold, _, c in STRENGTH_BANDS:
        if entropy >= threshold:
            colour = c
    return colour


def print_graph_guess_distribution(
    passwords: list[str],
    width: int = 72,
) -> None:
    """
    Panel 1 — Horizontal bar chart of log10(guesses) per password.
    Bar length is proportional to log10(2^H_random).
    """
    if not passwords:
        return

    entropies   = [entropy_random(len(p), charset_size(p)) for p in passwords]
    log_guesses = [H * math.log10(2) for H in entropies]   # log10(2^H)
    max_log     = max(log_guesses) if log_guesses else 1.0

    pw_col   = max(len(p) for p in passwords)
    num_col  = 12   # "1.23e+45"  wide enough for scientific notation
    bar_col  = width - pw_col - num_col - 6   # 6 = spacing chars
    bar_col  = max(bar_col, 10)

    print()
    print(col(f"  ┌─ Panel 1 · Guess-count distribution ({len(passwords)} passwords) ─", BOLD))
    print(col(
        f"  {'Password':<{pw_col}}   {'log₁₀(guesses)':>{num_col}}  Bar  (each █ ≈ {max_log/bar_col:.1f} decades)",
        DIM,
    ))
    print(divider(width - 2))

    for pw, H, lg in zip(passwords, entropies, log_guesses):
        guesses     = 2 ** H
        filled      = round((lg / max_log) * bar_col) if max_log > 0 else 0
        bar_str     = _bar(filled, bar_col)
        c           = _band_colour(H)
        print(
            f"  {col(pw, CYAN):<{pw_col + 9}}"   # +9 for ANSI escapes in col()
            f"  {col(f'{guesses:.2e}', c):>{num_col + 9}}"
            f"  {col(bar_str, c)}"
        )

    print()
    # Legend
    legend_parts = []
    seen: set[str] = set()
    for _, label, c in STRENGTH_BANDS:
        if c not in seen:
            legend_parts.append(col(f"█ {label}", c))
            seen.add(c)
    print(f"  {col('Strength:', DIM)}  {'   '.join(legend_parts)}")


def print_graph_cumulative_crack(
    passwords: list[str],
    width: int = 72,
) -> None:
    """
    Panel 2 — Cumulative crack probability across a log-time axis.
    Each column on the axis shows what fraction of the batch would
    be cracked by that point at CRACK_RATE guesses/sec.
    """
    if not passwords:
        return

    entropies = [entropy_random(len(p), charset_size(p)) for p in passwords]
    n         = len(passwords)

    # For each time threshold, count how many passwords are cracked.
    # A password is "cracked" when CRACK_RATE * seconds >= 2^H,
    # i.e. seconds >= 2^H / CRACK_RATE.
    crack_seconds = [2 ** H / CRACK_RATE for H in entropies]

    # Build the sparkline data: fraction cracked at each time point
    fractions = []
    for threshold_s, _ in TIME_AXIS:
        cracked = sum(1 for cs in crack_seconds if cs <= threshold_s)
        fractions.append(cracked / n)

    # Sparkline characters (⅛ steps): ▁▂▃▄▅▆▇█
    SPARK = " ▁▂▃▄▅▆▇█"

    bar_width   = width - 2
    col_width   = max(bar_width // len(TIME_AXIS), 1)
    label_row   = ""
    spark_row   = ""
    pct_row     = ""

    for i, (_, lbl) in enumerate(TIME_AXIS):
        frac  = fractions[i]
        spark_idx = round(frac * (len(SPARK) - 1))
        spark_ch  = SPARK[spark_idx]

        # colour by fraction: red=0%, yellow=mid, green=100%
        if frac < 0.01:
            c = GREEN      # nothing cracked yet → good
        elif frac < 0.5:
            c = YELLOW
        else:
            c = RED

        cell_label = lbl.center(col_width)
        cell_spark = (spark_ch * col_width)
        cell_pct   = f"{frac*100:.0f}%".center(col_width)

        label_row += cell_label
        spark_row += col(cell_spark, c)
        pct_row   += cell_pct

    print()
    print(col("  ┌─ Panel 2 · Cumulative crack probability vs. time ─", BOLD))
    print(col(f"  Rate: 1T guesses/sec  ·  n={n} passwords", DIM))
    print(divider(width - 2))
    print(f"  {col(label_row, DIM)}")
    print(f"  {spark_row}")
    print(f"  {col(pct_row, DIM)}")
    print()
    print(
        f"  {col('▁', GREEN)} = 0% cracked   "
        f"{col('▄', YELLOW)} = ~50% cracked   "
        f"{col('█', RED)} = 100% cracked"
    )


def print_graph_entropy_scatter(
    passwords: list[str],
    width: int = 72,
) -> None:
    """
    Panel 3 — Entropy scatter plot on a horizontal axis.
    Each password is a labelled dot positioned by H(random).
    Strength bands are shown as background regions.
    """
    if not passwords:
        return

    entropies = [entropy_random(len(p), charset_size(p)) for p in passwords]
    H_min     = 0.0
    H_max     = max(max(entropies) * 1.1, 130.0)   # always show up to Very Strong

    axis_width = width - 4   # 2 indent + 2 margin

    def h_to_pos(H: float) -> int:
        return round((H - H_min) / (H_max - H_min) * (axis_width - 1))

    # Build a list of (position, password, entropy, colour)
    points = [
        (h_to_pos(H), pw, H, _band_colour(H))
        for pw, H in zip(passwords, entropies)
    ]
    points.sort(key=lambda x: x[0])

    # ── axis band background ──
    band_row = [" "] * axis_width
    for i in range(axis_width):
        H_at = H_min + (i / (axis_width - 1)) * (H_max - H_min)
        c = _band_colour(H_at)
        band_row[i] = col("▬", c)

    # ── dot row — one character per password, stacked if collision ──
    # Collect positions; if two passwords land on the same column, stack vertically.
    col_map: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for pos, pw, H, c in points:
        col_map[pos].append((pw, c))

    max_stack = max((len(v) for v in col_map.values()), default=1)

    # Build dot rows (one row per stack depth)
    dot_rows = []
    for depth in range(max_stack):
        row = [" "] * axis_width
        for pos, entries in col_map.items():
            if depth < len(entries):
                _, c = entries[depth]
                row[pos] = col("◆", c)
        dot_rows.append(row)

    # ── label rows — print password labels below dots ──
    # Each label is right-aligned to its dot column if space permits.
    # We render one label row (truncated to avoid overlap).
    label_chars = [" "] * axis_width
    for pos, pw, H, c in sorted(points, key=lambda x: x[0]):
        label = f"{pw}({H:.0f}b)"
        start = max(0, pos - len(label) // 2)
        end   = min(axis_width, start + len(label))
        start = end - len(label)
        if start >= 0:
            # Check no overlap with already-placed labels
            segment = label_chars[start:end]
            if all(ch == " " for ch in segment):
                for j, ch in enumerate(label):
                    label_chars[start + j] = col(ch, c)

    # ── axis tick row ──
    tick_positions = [0, 28, 36, 60, 128]
    tick_row  = [" "] * axis_width
    tick_lbls = ["0", "28", "36", "60", "128"]
    for H_tick, lbl in zip(tick_positions, tick_lbls):
        if H_tick <= H_max:
            p = h_to_pos(H_tick)
            tick_row[p] = col("┬", DIM)

    tick_label_row = [" "] * axis_width
    for H_tick, lbl in zip(tick_positions, tick_lbls):
        if H_tick <= H_max:
            p = h_to_pos(H_tick)
            for j, ch in enumerate(lbl):
                if p + j < axis_width:
                    tick_label_row[p + j] = col(ch, DIM)

    print()
    print(col("  ┌─ Panel 3 · Entropy scatter (H bits, random model) ─", BOLD))
    print(col(f"  axis: {H_min:.0f} – {H_max:.0f} bits", DIM))
    print(divider(width - 2))
    print(f"  {''.join(band_row)}")
    print(f"  {''.join(tick_row)}")
    print(f"  {''.join(tick_label_row)}")
    for dot_row in dot_rows:
        print(f"  {''.join(dot_row)}")
    print(f"  {''.join(label_chars)}")
    print()
    # Band key
    band_key = "  "
    for threshold, label, c in STRENGTH_BANDS:
        band_key += col(f"▬ {label} (≥{threshold}b)  ", c)
    print(band_key)


def cmd_graph(args: argparse.Namespace) -> None:
    """Generate a batch of passwords and render the three graph panels."""
    model_path = Path(args.model)
    if model_path.exists():
        mc = MarkovChain.load(str(model_path))
        print(col(f"\n  Model loaded from {args.model}", DIM))
    else:
        print(warn("No model file found — using built-in demo corpus."))
        mc = MarkovChain(order=args.order)
        mc.train_from_wordlist(DEMO_WORDLIST)

    constraint_fn = lambda pw: meets_constraints(
        pw,
        min_upper   = args.upper,
        min_digits  = args.digits,
        min_symbols = args.symbols,
    )

    print()
    print(section(f"Graph  ·  generating {args.count} passwords  ·  length {args.min_len}–{args.max_len}"))
    print(divider())

    passwords: list[str] = []
    for _ in range(args.count):
        pw = mc.generate(
            min_len       = args.min_len,
            max_len       = args.max_len,
            constraint_fn = constraint_fn,
        )
        if pw:
            passwords.append(pw)

    if not passwords:
        print(err("No passwords could be generated — relax constraints or use a larger corpus."))
        return

    if len(passwords) < args.count:
        print(warn(f"Only {len(passwords)}/{args.count} passwords generated — constraints may be too strict."))

    print_graph_guess_distribution(passwords, width=args.width)
    print_graph_cumulative_crack(passwords,   width=args.width)
    print_graph_entropy_scatter(passwords,    width=args.width)


# ── CLI commands ──────────────────────────────────────────────────────────────

def cmd_train(args: argparse.Namespace) -> None:
    corpus_path = Path(args.corpus)
    if not corpus_path.exists():
        print(err(f"Corpus file not found: '{args.corpus}'"))
        sys.exit(1)

    text = corpus_path.read_text(encoding="utf-8", errors="ignore")
    mc = MarkovChain(order=args.order)

    if args.wordlist:
        words = text.splitlines()
        mc.train_from_wordlist(words)
        source_desc = f"{len(words):,} words (wordlist)"
    else:
        mc.train_from_text(text)
        token_count = len(re.findall(r"\S+", text))
        source_desc = f"{token_count:,} tokens (free-text)"

    mc.save(args.model)

    print()
    print(section("Training complete"))
    print(info("Source",   source_desc))
    print(info("Order",    str(mc.order)))
    print(info("States",   f"{len(mc.counts):,}"))
    print(info("Saved to", ok(args.model)))
    print()


def cmd_generate(args: argparse.Namespace) -> None:
    # Load or build model
    model_path = Path(args.model)
    if model_path.exists():
        mc = MarkovChain.load(str(model_path))
        print(col(f"\n  Model loaded from {args.model}", DIM))
    else:
        print(warn("No model file found — using built-in demo corpus."))
        mc = MarkovChain(order=args.order)
        mc.train_from_wordlist(DEMO_WORDLIST)

    # Common words for dictionary check
    dict_words: set[str] = set()
    if args.no_dict:
        dict_words = {w.lower() for w in DEMO_WORDLIST}

    constraint_fn = lambda pw: meets_constraints(
        pw,
        min_upper     = args.upper,
        min_digits    = args.digits,
        min_symbols   = args.symbols,
        no_repeat     = args.no_repeat,
        no_dict_words = args.no_dict,
        dict_words    = dict_words,
    )

    constraints_summary = (
        f"≥{args.upper} upper  "
        f"≥{args.digits} digit(s)  "
        f"≥{args.symbols} symbol(s)  "
        f"no-repeat={'on' if args.no_repeat else 'off'}"
    )

    print()
    print(section(f"Generating {args.count} password(s)  ·  length {args.min_len}–{args.max_len}"))
    print(info("Constraints", constraints_summary))
    print(divider())

    generated = 0
    for _ in range(args.count):
        pw = mc.generate(
            min_len       = args.min_len,
            max_len       = args.max_len,
            constraint_fn = constraint_fn,
        )
        if pw is None:
            print(err("Could not satisfy constraints — try relaxing them or train on a larger corpus."))
        else:
            print_entropy_report(pw, chain=mc if args.entropy else None)
            generated += 1

    print()
    status = ok if generated == args.count else warn
    print(status(f"Generated {generated}/{args.count} passwords."))
    print()


def cmd_entropy(args: argparse.Namespace) -> None:
    model_path = Path(args.model)
    mc: Optional[MarkovChain] = None
    if model_path.exists():
        mc = MarkovChain.load(str(model_path))
        print(col(f"\n  Model loaded from {args.model}", DIM))

    if args.passwords:
        for pw in args.passwords:
            print_entropy_report(pw, chain=mc)
    else:
        # Interactive mode
        print()
        print(col("  Enter passwords to analyse — empty line or Ctrl-C to quit.", BOLD))
        print(divider())
        try:
            while True:
                pw = input(col("  password> ", CYAN)).strip()
                if not pw:
                    break
                print_entropy_report(pw, chain=mc)
        except (KeyboardInterrupt, EOFError):
            print()

    if args.table:
        for L in (args.min_len, args.max_len, 20):
            print(col(f"\n  ── Entropy table  ·  length = {L} ──", BOLD))
            print_constraint_entropy_table(L)


def cmd_demo(args: argparse.Namespace) -> None:
    """End-to-end demo: train → generate → entropy report."""
    print()
    print(col("  ══════════════════════════════════════", CYAN))
    print(col("       Markov Password Generator Demo   ", BOLD + CYAN))
    print(col("  ══════════════════════════════════════", CYAN))

    mc = MarkovChain(order=args.order)
    mc.train_from_wordlist(DEMO_WORDLIST)

    print()
    print(info("Corpus",  "built-in demo wordlist"))
    print(info("Order",   str(args.order)))
    print(info("States",  str(len(mc.counts))))
    print()

    configs = [
        {"label": "No constraints (baseline)",     "upper": 0, "digits": 0, "symbols": 0},
        {"label": "≥1 uppercase + ≥1 digit",       "upper": 1, "digits": 1, "symbols": 0},
        {"label": "≥1 upper + ≥1 digit + ≥1 sym",  "upper": 1, "digits": 1, "symbols": 1},
    ]

    for cfg in configs:
        print(divider())
        print(col(f"  {cfg['label']}", BOLD))
        constraint_fn = lambda pw, c=cfg: meets_constraints(
            pw, min_upper=c["upper"], min_digits=c["digits"], min_symbols=c["symbols"]
        )
        for _ in range(3):
            pw = mc.generate(min_len=10, max_len=16, constraint_fn=constraint_fn)
            if pw:
                print_entropy_report(pw, chain=mc)
        print()

    print(divider())
    print(col("  Entropy policy comparison  ·  length = 12", BOLD))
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

    # ── graph ──
    gr = sub.add_parser("graph", help="Render guess-count, crack-probability, and entropy graphs")
    gr.add_argument("--count",     type=int, default=20,
                    help="Number of passwords to generate and graph (default: 20)")
    gr.add_argument("--min-len",   type=int, default=10, dest="min_len")
    gr.add_argument("--max-len",   type=int, default=16, dest="max_len")
    gr.add_argument("--upper",     type=int, default=0,
                    help="Minimum uppercase characters")
    gr.add_argument("--digits",    type=int, default=0,
                    help="Minimum digit characters")
    gr.add_argument("--symbols",   type=int, default=0,
                    help="Minimum symbol characters")
    gr.add_argument("--width",     type=int, default=72,
                    help="Terminal column width for graphs (default: 72)")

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
    elif args.command == "graph":
        cmd_graph(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()