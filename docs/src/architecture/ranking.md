# 9 · Ranked scanning (`model` · `plan`)

← [Integrations](./integrations.md) · Next: [Rust primer →](./rust-primer.md)

Everything up to here scans everything. This page is about scanning the right
things first, and stopping early without hiding what you skipped.

Two pieces:

- `exfil-model`: a hidden Markov model over filesystem paths, trained on the
  scans already in your graph, that estimates `P(finding | path)`.
- `exfil-engine::plan`: the [`Budget`](#budgets) and [`ScanPlan`](#the-plan)
  that turn that estimate into an order and a stopping rule.

---

## 1. Why a model at all

A scan of a large tree spends most of its time in places that never yield
anything: `node_modules`, build output, vendored copies, docs. The graph already
knows which files had findings and which didn't, from every previous scan.

That's a labelled corpus, with no new scanning and no hand-labelling:

```text
  store                                    training samples
  ┌──────────────────────────┐
  │ file  /home/u/p/key.pem  │◄── in_file ──┐   ("/home/u/p/key.pem",  true)
  │ file  /home/u/p/README   │              │   ("/home/u/p/README",  false)
  │ finding aws-access-key   │──────────────┘   …
  └──────────────────────────┘
```

`Store::training_paths()` returns every recorded file's path, paired with
whether any finding was ever attached to it.

`file` records are keyed by path and content, so a file with the same content as
another is its own record and its own training sample. Duplicated content
(vendored libraries, repeated headers) counts once per copy.

---

## 2. Why a *sequence* model

A path isn't a bag of words. `.ssh` under a user's home means something
different from `.ssh` under `/tmp/build-1234`, and only a model that conditions
on what came before can tell them apart. That's the case for a Markov chain over
a simple frequency table. It's also worth measuring, since a bag-of-components
baseline is thirty lines and gets a lot of the way there.

The tokenizer ([`model/tokens.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-model/src/tokens.rs))
lowercases each path component and replaces the filename with its extension:

```text
  /home/tsd/proj/secrets/report-2024-final.pem
   home   tsd   proj   secrets   <ext:pem>
```

Filenames are nearly unique, so they carry almost no signal that transfers and
would bloat the vocabulary. `.pem` means something everywhere,
`report-2024-final.pem` only means something here.

---

## 3. Two chains, not one {#two-chains}

This took two attempts.

The first design fitted one chain over all paths and read a per-state risk off
it: `P(finding | state)` estimated from the labels, then
`score = Σ γ(i)·risk[i]`. It scored `secrets/` and `vendor/` the same.

That can't be patched. Baum-Welch maximises likelihood, and the labels play no
part in fitting. A single state that emits `secrets`, `docs` and `vendor` with
equal probability is a fine model of the corpus, and the likelihood objective
has no reason to split them. Once they're in one state, no read-out over states
can separate them.

The fix is the standard one for a generative classifier: one chain per class,
scored by likelihood ratio. Because the label picks the chain, training has a
reason to tell the families apart.

```mermaid
flowchart LR
    P["/home/u/proj/secrets/key.pem"] --> T["tokenize"]
    T --> POS["positive chain<br/>fitted on paths WITH findings"]
    T --> NEG["negative chain<br/>fitted on paths WITHOUT"]
    POS --> R["log P(path | finding)"]
    NEG --> S["log P(path | no finding)"]
    R & S --> SIG["σ(Δ + log-odds of base rate)"]
    SIG --> OUT["P(finding | path)"]
```

Everything is computed in log space and combined with a logistic. The
likelihoods themselves are tiny for a long path, and only their ratio means
anything.

### Numerical care

Multiplying hundreds of probabilities underflows `f64` to zero within a few
dozen steps, which would give a score of zero for any deep path. So the
forward-backward recursions are scaled: each timestep is normalised and the
scale factors are kept to recover the log-likelihood (the standard Rabiner
formulation). Viterbi works in logs for the same reason. A test scans a
400-component path to make sure this doesn't regress.

### Determinism

Baum-Welch can't break symmetry on its own: start every state identical and
they stay identical. Instead of an RNG and a seed, each state gets a
deterministic integer-hash tilt, so the same corpus always produces the same
model. A test checks this. You want that when a model's output affects what
gets scanned.

---

## 4. Budgets {#budgets}

`Budget` ([`engine/plan.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-engine/src/plan.rs)) parses from
a suffixed string, so one flag covers every unit:

| Input | Meaning | Reproducible? |
|---|---|---|
| `20%` | fraction of files found | yes |
| `2000` | file count | yes |
| `500mb` | bytes read | yes |
| `30s`, `5m`, `1h` | wall-clock | **no** |
| `90c`, `90%c` | share of the *expected findings* | yes |

Percentages and counts are deterministic and safe for CI. A time budget isn't:
two runs on the same commit scan different sets. That's why the scanned file set
is recorded in the scan record, so it's non-deterministic but you can audit it
afterwards.

Files are ranked by expected value, not probability:

```text
                P(finding | path)
   value  =  ─────────────────────       cost floored at one filesystem block
                   cost(bytes)
```

A 2 GB disk image at p=0.9 is worse value than five hundred dotfiles at p=0.3.
It's a greedy knapsack by ratio.

### Confidence, the budget that adapts {#confidence}

Every other budget caps cost. `90c` caps uncertainty: scan in ranked order until
the files examined account for 90% of the total expected findings, where
"expected" is the sum of the calibrated probabilities.

```text
expected  │      ╭─────────────  ← the knee: nearly everything of value found
 findings │    ╭─╯
    found │  ╭─╯
          │╭─╯
          └──────────────────── files scanned, ranked
               ▲
               90c stops here — wherever that happens to be
```

It's the one budget that adapts to the tree. If the risk is in a handful of
files it stops almost right away, and if it's spread thin it keeps going. A
fixed percentage can't do that, since it has to assume a shape in advance.

It only works with a calibrated model. It sums probabilities, so if those aren't
real probabilities the target isn't either. That's why it came after
[calibration](#calibration) and not with `--budget`.

---

## 5. The plan, and the two-phase walk {#the-plan}

`ScanPlan { model, budget, ruleset }` is what a front end hands the engine. With
no model and no budget, the engine does the normal streaming walk, since there's
nothing to order or stop and the simpler path is faster.

With either one, it switches to a two-phase walk:

```text
  ordinary                ranked
  ────────                ──────
  walk ──► process        walk ──► score      (stat only, no reads)
           each file                ↓ sort by value/cost
           as found              process in order, stopping on budget
```

The scoring pass replaces the old `count_files` pre-walk. That walk only existed
to give the progress gauge a denominator, so ranking costs no extra walk.

### Changed files always win

The order is lexicographic, not one score:

```text
  rank 1   changed / new files    ← the stat index knows these exactly
  rank 2   unchanged files        ← ordered by model value
```

Only changed files can produce new findings, and the stat index knows exactly
which they are. The model decides the order within each group, not between them.

---

## 6. Saying what you didn't do

A scanner that covers 20% and prints `0 findings` is dangerous if that reads like
a clean scan. Three rules prevent it:

1. The summary states coverage. `Summary::is_partial()` and `coverage()` drive a
   line saying how many files were examined, how many weren't, and whether the
   order was probability-ranked or just walk order.
2. `--budget` and `--fail-on` can't be combined, clap rejects it. A green CI
   badge from a 20% scan would be a lie, so it's not allowed.
3. The MCP `scan` tool adds an explicit *"absence of findings does not mean the
   target is clean"* to any partial result, because an agent reading tool output
   has even less context than a person at a terminal.

Also, `--budget` on a target that can't honour it (a crawl, a port sweep) warns
instead of quietly running a full scan.

---

## 7. The ruleset fingerprint {#fingerprint}

Ranking and budgeting made an existing bug worse, so it was fixed at the same
time.

The stat fast-path skips a file whose size and mtime match the last scan. That's
only safe for the rules that produced the stored findings. Pull a new dataset,
rescan, and every unchanged file is never checked by the new rules.

`setup::ruleset_fingerprint()` hashes every active rule's name and pattern
(sorted, so reordering a dataset doesn't force a rescan). Each scan records it.
When the next scan's fingerprint is different, the fast-path is bypassed,
everything is re-examined once, and the fingerprint settles again.

```mermaid
flowchart LR
    A["scan #1<br/>ruleset aaaa"] --> B["rescan<br/>ruleset aaaa"]
    B -->|fast-path applies| C["unchanged files skipped"]
    A --> D["exfil dataset update …"]
    D --> E["rescan<br/>ruleset bbbb"]
    E -->|fingerprint moved| F["fast-path bypassed<br/>everything re-examined"]
    F --> G["fingerprint settles<br/>fast-path resumes"]
```

The same fingerprint is stored on a trained model, so a model fitted under a
different ruleset warns instead of ranking on stale assumptions.

---

## 8. Using it

```sh
exfil scan ./project              # populate the graph first
exfil train                       # fit on what's there
exfil model get                   # states, vocabulary, base rate, ruleset
exfil model score src/auth/key.pem
                                  # probability + per-component log-odds

exfil scan ./project --ranked        # worst-first, still scans everything
exfil scan ./project --budget 20%    # worst-first, stops at 20%
exfil scan ./project --budget 30s    # …or after 30 seconds
```

Agents get the same through the MCP tools `train`, `model_score`, `model_get`
and `model_eval` ([Integrations](./integrations.md)).

---

## 9. Calibration {#calibration}

A good ranking and a real probability are different things, and you can only act
on the number if it's the second.

A likelihood ratio between two chains is very confident: on a separable corpus
the raw scores pile up at exactly 1.0 and 0.0. That ranks fine, and ordering is
all `--budget` needs. But "1.0" as a probability is a claim no model should
make, and a `--confidence` stop condition built on those numbers would mean
nothing.

So the raw log-odds go through Platt scaling, a two-parameter logistic fitted by
gradient descent on cross-entropy:

```text
   raw:  log P(path | finding) − log P(path | no finding)   (+ base-rate log-odds)
                          │
                   σ(a·z + b)          a, b fitted on held-out predictions
                          │
   calibrated:  P(finding | path)
```

Two details:

- It's fitted out of fold. Calibrating on the paths the chains were fitted on
  would be circular: the model has seen those labels, its log-odds on them are
  too confident, and the map would bake that in instead of correcting it. A
  throwaway model is fitted on part of the corpus and scored on the rest. The
  calibration is learned from those predictions and then applied to the
  full-data chains.
- It can't change the ranking. A logistic with a positive slope is monotonic, so
  recall-at-budget is the same before and after. `fit_platt` refuses a
  non-positive slope and falls back to the identity, and a test checks that the
  two orderings match.

When there's too little data to hold anything out, the map stays at the identity
and `model status` says `uncalibrated`.

`model eval` reports the quality:

- Brier score: mean squared error between predicted probability and outcome.
  Always guessing the base rate scores about 0.25.
- Expected calibration error: the average gap between claimed probability and
  observed frequency across ten bins. Above ~0.15 the values should be read as a
  ranking only, and the output says so.

```text
calibration: Brier 0.008, expected error 0.067
```

Before calibration, `secrets/x.env` scored a flat `1.0000`. Now it scores
`0.9000`, which you can act on.

---

## 10. Measuring it: `exfil model eval` {#eval}

The claim is "at N% of the work you recover far more than N% of the findings".
[`model/eval.rs`](https://github.com/rangertaha/exfil/blob/main/crates/exfil-model/src/eval.rs) checks it, and is built
to avoid three ways of fooling yourself:

- Out of sample. Paths are split train/test by a deterministic hash of the path.
  There's no RNG, so re-running gives the same answer and a lucky split can't
  pass as an improvement. Scoring the paths the model was fitted on would
  measure memorisation, not prediction.
- Against a real baseline. The bar that matters is a frequency prior over the
  parent directory: thirty lines, no sequence modelling.
- Against random. At budget *b*, blind selection recovers *b*. That's the floor.

```text
$ exfil model eval
trained on 109 path(s), measured on 51 held out (14 with findings)

   budget    model  baseline  random   lift
       5%      21%       21%      5%   4.3x
      10%      43%       43%     10%   4.3x
      20%      79%       79%     20%   3.9x
      30%     100%      100%     30%   3.3x

mean lift over blind selection: 3.2x
VERDICT: a plain directory-frequency prior does as well. The sequence model is
not earning its complexity on this corpus.
```

That verdict is the common case. When the directory name alone explains the
label (`secrets/` always has findings, `docs/` never does), a frequency table
matches the path model exactly. The 3.2× lift over blind selection is real, but
the sequence modelling adds nothing.

The sequence model only helps where context matters:

```text
  /srv/deploy/config/*.env   → findings        same directory name,
  /var/cache/config/*.env    → none            opposite labels
```

A prior keyed on `config` sees half positives and half negatives and can't beat
chance. A model that conditions on the prefix separates them. The
`context_dependent_corpus_is_where_the_sequence_model_wins` test covers that
case, and a second test covers the case where the baseline ties.

So run `model eval` on your own corpus before trusting `--budget`. If the
baseline ties, ranked scanning still helps a lot over walk order, but a much
simpler model would do the same job.

## 11. What isn't done

- The sequence model doesn't always earn its complexity. `exfil model eval`
  measures this and tells you.

---

**Next:** the [Rust primer](./rust-primer.md) covers the Rust concepts used in
these pages.
