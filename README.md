# GraphTLS

GraphTLS reads DNS, TLS and HTTP records exported by `tshark`, joins them into one graph, clusters the graph, and prints the clusters (communities) ordered by a suspicion score. It also draws the result as PNG figures or as an interactive HTML page.

## Install

Python 3.9 or later.

```bash
pip install networkx numpy scikit-learn python-igraph leidenalg requests matplotlib
# only for --encoder t5:
pip install torch transformers sentencepiece
```

## Prepare the input

```bash
tshark -r capture.pcap -Y "tls.handshake.type == 1 || tls.handshake.type == 2" -T json > tls.json
tshark -r capture.pcap -Y "dns.flags.response == 1" -T json > dns.json
tshark -r capture.pcap -Y "http" -T json > http.json
```

`--tls` is required; `--dns` and `--http` are optional. Records are grouped into epochs by frame number, and one TCP stream (`tcp.stream`) counts as one TLS connection.

## Run

```bash
# no threat-intelligence lookups
python GraphTLS.py --tls tls.json --dns dns.json --http http.json --mode discovery

# all three modes, with figures and an HTML report
python GraphTLS.py --tls tls.json --dns dns.json --http http.json --mode all \
       --intel-cache intel.json --plot graph.png --plot-scores scores.png --html report.html
```

The `balance` and `precision` modes look up indicators in the WhoisXML threat-intelligence and domain-reputation APIs. Put your key in the environment variable `THREAT_INTEL_API_KEY`, or pass `--intel-cache` with a file of earlier lookups to run offline.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--tls`, `--dns`, `--http` | | tshark JSON exports |
| `--mode` | `balance` | `balance`, `precision`, `discovery`, or `all` |
| `--weights A B C D` | from the mode | custom weights (see Scoring) |
| `--threshold` | `50` | communities above this score are flagged |
| `--epoch-packets` | `500000` | epoch size in packets |
| `--resolution` | `1.0` | Leiden CPM resolution |
| `--encoder` | `3gram` | text encoder for novelty: `3gram`, `t5`, `random` |
| `--seeds` | `1` | number of random seeds averaged for novelty |
| `--labels` | | file with one known-malicious `tcp.stream` per line; adds DR/FPR of the top community |
| `--intel-cache` | | JSON file that stores and reuses intelligence lookups |
| `--json` | | write all ranked communities to a file |
| `--plot` | | PNG of the top three communities and their neighbours |
| `--plot-full` | off | with `--plot`, draw the whole graph |
| `--plot-scores` | | PNG panel: score, its two factors, and signal coverage per community |
| `--html` | | interactive HTML report (one file, works offline) |
| `--html-title` | TLS file name | subtitle line of the HTML report |
| `--top` | `5` | communities printed per epoch |
| `--log-level` | `INFO` | logging level |

With `--mode all`, figure file names get the mode appended, e.g. `graph_balance.png`.

## Scoring

Graph construction (`build_graph`): vertices are DNS names, CNAMEs, IP addresses, TLS SNIs, HTTP requests, responses and URIs. Edges connect the parts of each record; vertices with the same address or name are shared, and an SNI vertex is linked to the DNS vertex of the same name.

Edge attributes:

- `rareness` (`assign_rareness`): each ClientHello and ServerHello is turned into tokens and a 128-bit SimHash. Its similarity to the most similar other handshake in the epoch is the FSS; rareness is 1 minus the lower FSS of the connection, and 0 for edges without a handshake.
- `ioc`, `risk` (`assign_intelligence`): 100 if an end point is listed in the IoC feed, else 0; risk is 100 minus the domain's reputation score.
- `weight` = max(1, a·ioc + b·risk) × (1 + c·rareness), used by Leiden.
- `novelty` (`edge_novelty`): Isolation Forest score of the edge's text encoding, scaled to 0–1 per epoch.

Community score (`score_communities`), using means over the community's edges:

```
score = max(1, a·ioc + b·risk) × (c·rareness + d·novelty)
```

| Mode | a, b, c, d |
|---|---|
| `balance` | 1, 1, 1, 1 |
| `precision` | 3, 1, 1, 1 |
| `discovery` | 0, 0, 1, 1 |

`failure_tests` reports, for each community, whether each signal on its own singles it out: the fingerprint (lowest FSS below `FSS_CH_THRESHOLD` / `FSS_SH_THRESHOLD`), novelty (above `NOVELTY_THRESHOLD`), and intelligence (share of matched lookups at least `INTEL_MATCH_SHARE`). The default thresholds are constants at the top of `GraphTLS.py`; tune them, and `--threshold`, on known-benign traffic from your own network.

## Output

The console lists the top communities of each epoch:

```
rank    score  intel  behav  rare novel FSS CH FSS SH  covered by
   1   115.86  151.7   0.76  0.04  0.72   0.88   0.88  novelty,intelligence *
```

`*` marks a score above `--threshold`. With `--labels`, DR is the fraction of labelled connections inside the top community and FPR the fraction of the same hosts' other connections inside it.

## Example data

`examples/make_demo_capture.py` writes a small synthetic capture with made-up hosts, labels and an intelligence cache, so every mode runs without network access:

```bash
cd examples
python make_demo_capture.py
python ../GraphTLS.py --tls tls.json --dns dns.json --http http.json --mode all \
       --intel-cache cache.json --labels labels.txt --html viewer.html
```

The PNG files and `viewer.html` in `examples/` come from this data.

## Limitations

- FSS is relative to the other handshakes of the same epoch, so it is not comparable across captures.
- Only TLS over TCP is parsed; QUIC is not supported.
