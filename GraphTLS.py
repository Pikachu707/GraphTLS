"""
GraphTLS: rank groups of related DNS, TLS and HTTP records in a capture.

Steps, repeated for each epoch (EPOCH_PACKETS packets):
  1. load_json, split_into_epochs, tls_connections: read the tshark exports;
  2. build_graph: one vertex per name, alias, address, SNI, URI or HTTP
     message, with edges between the parts of each record;
  3. assign_rareness, assign_intelligence, assign_edge_weights: weight the
     edges by handshake rareness and by IoC / reputation lookups;
  4. leiden_communities, edge_novelty: cluster the graph and score how
     unusual each edge is;
  5. score_communities: score = max(1, a*ioc + b*risk) * (c*rareness + d*novelty),
     with community means and the weights (a, b, c, d) of the chosen mode (MODES).

Run `python GraphTLS.py --help` for the options. Modes that use threat
intelligence read the API key from the THREAT_INTEL_API_KEY variable.
"""

import argparse
import hashlib
import ipaddress
import json
import logging
import math
import os
import sys
from collections import Counter, defaultdict

import networkx as nx
import numpy as np

logger = logging.getLogger("graphtls")

# =============================================================================
# Default parameters
# =============================================================================

EPOCH_PACKETS = 500_000          # one epoch = 500,000 packets

SIMHASH_BITS = 128               # SimHash signature length
LSH_PIECES = 4                   # LSH bands per signature
LSH_PIECE_BITS = 32              # bits per band
TIME_BUCKETS_PER_DECADE = 16     # log-scale buckets per decade for times
DEFICIT_BUCKETS = 32             # entropy deficit: 32 buckets
ENTROPY_LENGTH_CAP = 256         # deficit divides by log2(min(length, 256))
TTL_START_VALUES = (32, 64, 128, 255)

LEIDEN_RESOLUTION = 1.0          # CPM objective at resolution 1
LEIDEN_RESTARTS = 10             # Leiden uses 10 restarts

EMBED_DIM = 64                   # PCA shortens edge vectors to 64 numbers
T5_MODEL = "t5-base"             # 768-dimensional vectors
IF_TREES = 200                   # Isolation Forest: 200 trees,
IF_SAMPLES = 256                 # 256 samples per tree,
IF_CONTAMINATION = 0.05          # contamination 0.05

IOC_MATCH = 100.0                # IoC match: 100 if the edge touches a listed IoC
ALERT_THRESHOLD = 50.0           # escalate communities scoring above this

# Coverage tests: does a signal tell a community apart from ordinary traffic?
# These defaults are starting points; set them from benign traffic of your own
# network, since FSS and novelty depend on the traffic they are computed on.
FSS_CH_THRESHOLD = 0.40          # fingerprint passes if lowest ClientHello FSS < 0.40
FSS_SH_THRESHOLD = 0.42          # ... and lowest ServerHello FSS < 0.42
NOVELTY_THRESHOLD = 0.45         # novelty passes above 0.45
INTEL_MATCH_SHARE = 0.10         # intelligence passes if >= 1 in 10 queried records match

# Weights of (IoC match, reputation risk, rareness, novelty) per mode.
MODES = {
    "balance":   (1.0, 1.0, 1.0, 1.0),   # default: all four terms count equally
    "precision": (3.0, 1.0, 1.0, 1.0),   # favors IoC matches
    "discovery": (0.0, 0.0, 1.0, 1.0),   # ignores intelligence
}

API_KEY_ENV_VAR = "THREAT_INTEL_API_KEY"
THREAT_INTEL_URL = "https://threat-intelligence.whoisxmlapi.com/api/v1"
DOMAIN_REPUTATION_URL = "https://domain-reputation.whoisxmlapi.com/api/v2"
REQUEST_TIMEOUT = 15  # seconds


# =============================================================================
# Parsing tshark JSON exports
# =============================================================================

def _merge_duplicate_keys(pairs):
    """object_pairs_hook that keeps every value of a duplicated JSON key.

    tshark writes one key per extension and per key-share entry, so the same
    key can appear several times in one object. A plain json.load keeps only
    the last one. Here duplicates become a list, per packet.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            if isinstance(obj[key], list) and getattr(obj[key], "_dup", False):
                obj[key].append(value)
            else:
                merged = _DupList([obj[key], value])
                obj[key] = merged
        else:
            obj[key] = value
    return obj


class _DupList(list):
    """A list created from duplicated JSON keys (as opposed to a JSON array)."""
    _dup = True


def load_json(path):
    if not path:
        return []
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh, object_pairs_hook=_merge_duplicate_keys)
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected the JSON array written by 'tshark -T json'")
    return data


def as_list(value):
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def first(value):
    values = as_list(value)
    return values[0] if values else None


def find_all(obj, key):
    """Yield every value stored under `key` anywhere inside a nested record."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                for item in as_list(v):
                    yield item
            yield from find_all(v, key)
    elif isinstance(obj, list):
        for item in obj:
            yield from find_all(item, key)


def find_first(obj, key, default=None):
    return next(find_all(obj, key), default)


def layers(entry):
    return entry.get("_source", {}).get("layers", {})


def frame_number(entry):
    try:
        return int(first(layers(entry).get("frame", {}).get("frame.number")) or 0)
    except (TypeError, ValueError):
        return 0


def ip_pair(entry):
    lay = layers(entry)
    ip = lay.get("ip") or lay.get("ipv6") or {}
    src = first(ip.get("ip.src") or ip.get("ipv6.src"))
    dst = first(ip.get("ip.dst") or ip.get("ipv6.dst"))
    return src, dst


def split_into_epochs(dns_data, tls_data, http_data, epoch_packets=EPOCH_PACKETS):
    """Group records into epochs of `epoch_packets` frames, by frame number."""
    epochs = defaultdict(lambda: {"dns": [], "tls": [], "http": []})
    for name, data in (("dns", dns_data), ("tls", tls_data), ("http", http_data)):
        for entry in data:
            idx = max(frame_number(entry) - 1, 0) // epoch_packets
            epochs[idx][name].append(entry)
    return [epochs[k] for k in sorted(epochs)]


# =============================================================================
# Token-based TLS fingerprint
# =============================================================================

def hex_to_bytes(value):
    if not value:
        return b""
    text = str(value).replace(":", "").replace(" ", "")
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def entropy_deficit(data: bytes):
    """1 - entropy / log2(min(length, 256)).

    0 for random bytes, 1 for one repeated byte. Returns None for an
    absent field. A one-byte field cannot look random and scores 1.
    """
    if not data:
        return None
    n = len(data)
    max_entropy = math.log2(min(n, ENTROPY_LENGTH_CAP)) if n > 1 else 0.0
    if max_entropy == 0.0:
        return 1.0
    counts = Counter(data)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return max(0.0, min(1.0, 1.0 - entropy / max_entropy))


def time_bucket(seconds):
    """Log-scale bucket index of a time in seconds (TIME_BUCKETS_PER_DECADE per decade)."""
    try:
        t = float(seconds)
    except (TypeError, ValueError):
        return "na"
    if t <= 0:
        return "0"
    return str(math.floor(TIME_BUCKETS_PER_DECADE * math.log10(t)))


def deficit_bucket(deficit):
    if deficit is None:
        return "na"
    return str(min(DEFICIT_BUCKETS - 1, int(deficit * DEFICIT_BUCKETS)))


def ttl_token(ttl):
    """Token '<initial TTL>-<hops>', using the nearest value in TTL_START_VALUES."""
    try:
        value = int(first(ttl))
    except (TypeError, ValueError):
        return "na"
    start = next((s for s in TTL_START_VALUES if value <= s), 255)
    return f"{start}-{start - value}"


def _field_list(handshake, key):
    return [str(v) for v in find_all(handshake, key)]


def handshake_tokens(entry, kind):
    """Return the token set of one ClientHello ('ch') or ServerHello ('sh').

    Tokens cover the static handshake fields, the entropy, length and presence
    of the random-looking fields, and bucketed timing and TTL values.
    """
    lay = layers(entry)
    tls = lay.get("tls", {})
    tcp = lay.get("tcp", {})
    ip = lay.get("ip") or lay.get("ipv6") or {}
    tokens = []

    # --- Static fields (as in JA3/JA4) ---
    version = find_first(tls, "tls.handshake.version", "")
    ext_types = _field_list(tls, "tls.handshake.extension.type")
    tokens += [f"version:{version}", f"extensions:{'-'.join(ext_types)}",
               f"n_extensions:{len(ext_types)}"]
    if kind == "ch":
        ciphers = _field_list(tls, "tls.handshake.ciphersuite")
        groups = _field_list(tls, "tls.handshake.extensions_supported_group")
        versions = _field_list(tls, "tls.handshake.extensions.supported_version")
        sni = find_first(tls, "tls.handshake.extensions_server_name", "")
        tokens += [f"ciphers:{'-'.join(ciphers)}", f"n_ciphers:{len(ciphers)}",
                   f"groups:{'-'.join(groups)}", f"n_groups:{len(groups)}",
                   f"supported_versions:{'-'.join(versions)}", f"sni:{sni}"]
    else:
        cipher = find_first(tls, "tls.handshake.ciphersuite", "")
        version_sel = find_first(tls, "tls.handshake.extensions.supported_version", "")
        tokens += [f"cipher:{cipher}", f"supported_version:{version_sel}"]

    # --- Randomness: entropy deficit, length, and presence ---
    fields = {
        "random": [find_first(tls, "tls.handshake.random", "")],
        "session_id": [find_first(tls, "tls.handshake.session_id", "")],
        "key_share": list(find_all(tls, "tls.handshake.extensions_key_share_key_exchange")),
    }
    for name, values in fields.items():
        blobs = [hex_to_bytes(v) for v in values if v]
        blobs = [b for b in blobs if b]
        deficits = [d for d in (entropy_deficit(b) for b in blobs) if d is not None]
        deficit = max(deficits) if deficits else None   # the least random share counts
        length = max((len(b) for b in blobs), default=0)
        tokens += [f"{name}_present:{int(bool(blobs))}", f"{name}_len:{length}",
                   f"{name}_deficit:{deficit_bucket(deficit)}"]

    # --- Timing: time since the first packet, gap to the previous one, TTL ---
    stamps = tcp.get("Timestamps", {})
    tokens += [f"t_rel:{time_bucket(first(stamps.get('tcp.time_relative')))}",
               f"t_gap:{time_bucket(first(stamps.get('tcp.time_delta')))}",
               f"ttl:{ttl_token(ip.get('ip.ttl') or ip.get('ipv6.hlim'))}"]
    return tokens


def simhash(tokens, bits=SIMHASH_BITS):
    """SimHash of a token set; all tokens count equally."""
    acc = [0] * bits
    for token in set(tokens):
        h = int.from_bytes(hashlib.md5(token.encode("utf-8")).digest(), "big")  # 128 bits
        for i in range(bits):
            acc[i] += 1 if (h >> i) & 1 else -1
    sig = 0
    for i in range(bits):
        if acc[i] > 0:
            sig |= 1 << i
    return sig


def similarity(sig_a, sig_b, bits=SIMHASH_BITS):
    return 1.0 - bin(sig_a ^ sig_b).count("1") / bits


def nearest_neighbor_similarity(signatures):
    """FSS: similarity of each signature to the closest *other* one.

    Candidates come from LSH bands (LSH_PIECES bands of LSH_PIECE_BITS bits);
    a signature with no candidate is compared with all others.
    """
    n = len(signatures)
    if n < 2:
        return [0.0] * n, 0
    mask = (1 << LSH_PIECE_BITS) - 1
    buckets = defaultdict(set)
    keys = []
    for idx, sig in enumerate(signatures):
        k = [(p, (sig >> (p * LSH_PIECE_BITS)) & mask) for p in range(LSH_PIECES)]
        keys.append(k)
        for item in k:
            buckets[item].add(idx)
    fss, fallbacks = [], 0
    for idx, sig in enumerate(signatures):
        candidates = set()
        for item in keys[idx]:
            candidates |= buckets[item]
        candidates.discard(idx)
        if not candidates:
            fallbacks += 1
            candidates = set(range(n)) - {idx}
        fss.append(max(similarity(sig, signatures[j]) for j in candidates))
    return fss, fallbacks


# =============================================================================
# Provenance graph
# =============================================================================

def vid(kind, value):
    return f"{kind}:{value}"


def add_vertex(G, kind, value, layer):
    node = vid(kind, value)
    if not G.has_node(node):
        G.add_node(node, kind=kind, value=str(value), layer=layer)
    return node


def add_edge(G, u, v, label, conn=None):
    if not G.has_edge(u, v):
        G.add_edge(u, v, label=label, conns=set())
    if conn is not None:
        G[u][v]["conns"].add(conn)


def tls_connections(tls_data):
    """Group TLS handshakes by TCP stream: one connection per stream."""
    conns = {}
    for entry in tls_data:
        lay = layers(entry)
        types = [str(t) for t in find_all(lay.get("tls", {}), "tls.handshake.type")]
        if "1" not in types and "2" not in types:
            continue
        src, dst = ip_pair(entry)
        stream = first(lay.get("tcp", {}).get("tcp.stream"))
        key = stream if stream is not None else f"{src}-{dst}-{frame_number(entry)}"
        if "1" in types:
            c = conns.setdefault(key, {"id": key})
            c.setdefault("client", src)
            c.setdefault("server", dst)
            c["sni"] = find_first(lay.get("tls", {}), "tls.handshake.extensions_server_name")
            c["ch_tokens"] = handshake_tokens(entry, "ch")
        if "2" in types:
            c = conns.setdefault(key, {"id": key})
            c.setdefault("client", dst)
            c.setdefault("server", src)
            c["sh_tokens"] = handshake_tokens(entry, "sh")
    return conns


def build_graph(dns_data, tls_conns, http_data):
    """Vertices are parts of protocol records; edges link the parts of a record
    and cross protocols through the two anchors, the address and the name."""
    G = nx.Graph()

    # --- DNS: name, alias (CNAME), and address ---
    for entry in dns_data:
        dns = layers(entry).get("dns", {})
        qname = find_first(dns, "dns.qry.name")
        if not qname:
            continue
        name = add_vertex(G, "dns", qname, "DNS")
        cnames = list(find_all(dns, "dns.cname"))
        addrs = list(find_all(dns, "dns.a")) + list(find_all(dns, "dns.aaaa"))
        tail = name
        for cname in cnames:
            cn = add_vertex(G, "cname", cname, "DNS")
            add_edge(G, tail, cn, "CNAME")
            tail = cn
        for addr in addrs:
            add_edge(G, tail, add_vertex(G, "ip", addr, "DNS"), "A/AAAA")

    # --- TLS: server address and SNI ---
    for key, c in tls_conns.items():
        server = add_vertex(G, "ip", c.get("server"), "TLS")
        if c.get("sni"):
            sni = add_vertex(G, "sni", c["sni"], "TLS")
            add_edge(G, sni, server, "TLS", conn=key)
        else:
            # A connection without SNI still needs an edge to carry its rareness.
            nosni = add_vertex(G, "nosni", c.get("server"), "TLS")
            add_edge(G, nosni, server, "TLS (no SNI)", conn=key)

    # --- HTTP messages ---
    responses = {}
    for entry in http_data:
        http = layers(entry).get("http", {})
        uri = find_first(http, "http.response_for.uri")
        code = find_first(http, "http.response.code")
        if uri and code:
            responses[uri] = f"{code} {find_first(http, 'http.content_type', '')}".strip()
    for entry in http_data:
        http = layers(entry).get("http", {})
        uri = find_first(http, "http.request.full_uri")
        if not uri:
            continue
        _, dst = ip_pair(entry)
        method = find_first(http, "http.request.method", "")
        request = add_vertex(G, "http_req", f"{method} {uri}".strip(), "HTTP")
        add_edge(G, request, add_vertex(G, "uri", uri, "HTTP"), "URI")
        add_edge(G, request, add_vertex(G, "ip", dst, "HTTP"), "HTTP")
        if uri in responses:
            add_edge(G, request, add_vertex(G, "http_resp", f"{responses[uri]} {uri}", "HTTP"),
                     "Response")

    # --- Link each SNI vertex to the DNS vertex with the same name ---
    for node, data in list(G.nodes(data=True)):
        if data["kind"] == "sni" and G.has_node(vid("dns", data["value"])):
            add_edge(G, node, vid("dns", data["value"]), "same name")
    # Equal addresses already share one vertex ("ip:<address>").
    return G


def assign_rareness(G, tls_conns):
    """FSS per hello and rareness per connection and edge."""
    stats = {}
    for kind in ("ch", "sh"):
        keys = [k for k, c in tls_conns.items() if c.get(f"{kind}_tokens")]
        sigs = [simhash(tls_conns[k][f"{kind}_tokens"]) for k in keys]
        fss, fallbacks = nearest_neighbor_similarity(sigs)
        for k, value in zip(keys, fss):
            tls_conns[k][f"fss_{kind}"] = value
        stats[kind] = {"handshakes": len(keys), "fallback_scans": fallbacks}
    for c in tls_conns.values():
        values = [c[f] for f in ("fss_ch", "fss_sh") if f in c]
        c["rareness"] = 1.0 - min(values) if values else 0.0   # the rarer hello counts

    for u, v, data in G.edges(data=True):
        conns = [tls_conns[k] for k in data["conns"] if k in tls_conns]
        # An edge without a handshake has rareness 0. An edge that carries
        # several connections takes the rarest one.
        data["rareness"] = max((c["rareness"] for c in conns), default=0.0)
        data["fss_ch"] = min((c["fss_ch"] for c in conns if "fss_ch" in c), default=None)
        data["fss_sh"] = min((c["fss_sh"] for c in conns if "fss_sh" in c), default=None)
    return stats


# =============================================================================
# Threat intelligence and reputation
# =============================================================================

def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_link_local or ip.is_reserved
                or ip.is_loopback or ip.is_multicast)


def indicator_of(G, node):
    """The value to query for a vertex, or None if it is not an indicator."""
    data = G.nodes[node]
    kind, value = data["kind"], data["value"]
    if kind in ("dns", "cname", "sni", "uri"):
        return value
    if kind == "ip" and is_public_ip(value):
        return value
    return None


class ThreatIntel:
    """WhoisXML IoC feed and domain reputation, with an on-disk cache."""

    def __init__(self, api_key=None, cache_path=None, offline=False):
        self.api_key = api_key
        self.offline = offline or not api_key
        self.cache_path = cache_path
        self.cache = {"ioc": {}, "reputation": {}}
        if cache_path and os.path.exists(cache_path):
            with open(cache_path, "r", encoding="utf-8") as fh:
                self.cache.update(json.load(fh))

    def save(self):
        if self.cache_path:
            with open(self.cache_path, "w", encoding="utf-8") as fh:
                json.dump(self.cache, fh, indent=1, sort_keys=True)

    def _get(self, url, params):
        import requests  # only needed when intelligence is on
        params = dict(params, apiKey=self.api_key, outputFormat="json")
        try:
            resp = requests.get(url, params=params, timeout=REQUEST_TIMEOUT, allow_redirects=False)
        except requests.RequestException as exc:
            logger.warning("Lookup failed: %s", type(exc).__name__)
            return None
        if resp.status_code != 200:
            logger.warning("Lookup returned HTTP %s", resp.status_code)
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    def ioc(self, indicator):
        """Return (listed, lastSeen, threatType) from the IoC feed."""
        if indicator in self.cache["ioc"]:
            return tuple(self.cache["ioc"][indicator])
        if self.offline:
            return (False, None, None)
        data = self._get(THREAT_INTEL_URL, {"ioc": indicator}) or {}
        results = data.get("results") or []
        listed = bool(data.get("total", 0))
        top = results[0] if results else {}
        value = (listed, top.get("lastSeen"), top.get("threatType"))
        self.cache["ioc"][indicator] = list(value)
        return value

    def reputation_risk(self, domain):
        """100 minus the service's safety index (reputationScore), or 0 if unknown."""
        if domain in self.cache["reputation"]:
            return self.cache["reputation"][domain]
        if self.offline:
            return 0.0
        data = self._get(DOMAIN_REPUTATION_URL, {"domainName": domain}) or {}
        score = data.get("reputationScore")
        risk = 100.0 - float(score) if score is not None else 0.0
        self.cache["reputation"][domain] = risk
        return risk


def assign_intelligence(G, intel, use_ioc=True, use_reputation=True):
    """IoC match (0 or 100) and reputation risk (0 to 100) per vertex and edge."""
    for node in G.nodes:
        data = G.nodes[node]
        indicator = indicator_of(G, node)
        data["queried"] = indicator is not None and use_ioc
        data["ioc"] = 0.0
        data["risk"] = 0.0
        if indicator is None:
            continue
        if use_ioc:
            listed, last_seen, threat_type = intel.ioc(indicator)
            if listed:
                data.update(ioc=IOC_MATCH, lastSeen=last_seen, threatType=threat_type)
        if use_reputation and data["kind"] in ("dns", "cname", "sni"):
            data["risk"] = intel.reputation_risk(indicator)
    for u, v, data in G.edges(data=True):
        data["ioc"] = max(G.nodes[u]["ioc"], G.nodes[v]["ioc"])     # touches a listed IoC
        data["risk"] = max(G.nodes[u]["risk"], G.nodes[v]["risk"])


def edge_intelligence(data, w_ioc, w_rep):
    return max(1.0, w_ioc * data.get("ioc", 0.0) + w_rep * data.get("risk", 0.0))


def assign_edge_weights(G, weights):
    """Edge weight for Leiden: intelligence x (1 + rareness)."""
    w_ioc, w_rep, w_rare, _ = weights
    for u, v, data in G.edges(data=True):
        data["weight"] = edge_intelligence(data, w_ioc, w_rep) * (1.0 + w_rare * data["rareness"])


# =============================================================================
# Communities and novelty
# =============================================================================

def leiden_communities(G, resolution=LEIDEN_RESOLUTION, restarts=LEIDEN_RESTARTS, seed=0):
    """Leiden with the CPM objective; keep the best of `restarts` runs."""
    import igraph as ig
    import leidenalg

    nodes = list(G.nodes)
    index = {n: i for i, n in enumerate(nodes)}
    g = ig.Graph(n=len(nodes), edges=[(index[u], index[v]) for u, v in G.edges])
    weights = [d["weight"] for _, _, d in G.edges(data=True)]
    best = None
    for r in range(restarts):
        part = leidenalg.find_partition(
            g, leidenalg.CPMVertexPartition, weights=weights,
            resolution_parameter=resolution, seed=seed * 1000 + r)
        if best is None or part.quality() > best.quality():
            best = part
    membership = best.membership if best is not None else []
    communities = defaultdict(list)
    for node, cid in zip(nodes, membership):
        G.nodes[node]["community"] = cid
        communities[cid].append(node)
    return dict(communities)


def edge_text(G, u, v, data, tls_conns):
    """Text form of an edge (end points, label, and handshake tokens) for encoding."""
    parts = [f"{G.nodes[u]['kind']} {G.nodes[u]['value']}",
             f"{data['label']}",
             f"{G.nodes[v]['kind']} {G.nodes[v]['value']}"]
    for key in sorted(data["conns"], key=str)[:5]:
        c = tls_conns.get(key, {})
        parts += c.get("ch_tokens", [])[:8] + c.get("sh_tokens", [])[:5]
    return " | ".join(str(p) for p in parts)


def encode_texts(texts, encoder="3gram", seed=0):
    """Turn edge texts into vectors and shorten them to 64 numbers.

    3gram : character 3-grams (default; needs no model download)
    t5    : frozen t5-base encoder, mean-pooled (768 dimensions, then PCA)
    random: random vectors that ignore the text (a control)
    """
    from sklearn.decomposition import PCA, TruncatedSVD

    n = len(texts)
    if encoder == "random":
        out = []
        for t in texts:
            rng = np.random.default_rng(int(hashlib.sha256((t + str(seed)).encode()).hexdigest()[:8], 16))
            out.append(rng.standard_normal(EMBED_DIM))
        return np.array(out)
    if encoder == "t5":
        import torch
        from transformers import T5EncoderModel, T5Tokenizer
        tok = T5Tokenizer.from_pretrained(T5_MODEL)
        model = T5EncoderModel.from_pretrained(T5_MODEL).eval()
        vecs = []
        with torch.no_grad():
            for i in range(0, n, 32):
                batch = tok(texts[i:i + 32], return_tensors="pt", padding=True,
                            truncation=True, max_length=256)
                hidden = model(**batch).last_hidden_state
                mask = batch["attention_mask"].unsqueeze(-1)
                vecs.append(((hidden * mask).sum(1) / mask.sum(1)).numpy())
        X = np.vstack(vecs)
        k = min(EMBED_DIM, n, X.shape[1])
        return PCA(n_components=k, random_state=seed).fit_transform(X) if k >= 1 else X
    # default: character 3-grams
    from sklearn.feature_extraction.text import HashingVectorizer
    X = HashingVectorizer(analyzer="char", ngram_range=(3, 3), n_features=2 ** 18,
                          alternate_sign=False, norm="l2").transform(texts)
    k = min(EMBED_DIM, n - 1, X.shape[1] - 1)
    if k < 1:
        return X.toarray()
    return TruncatedSVD(n_components=k, random_state=seed).fit_transform(X)


def edge_novelty(G, tls_conns, encoder="3gram", seeds=(0,)):
    """Isolation Forest novelty per edge, rescaled to [0, 1] in each epoch."""
    from sklearn.ensemble import IsolationForest

    edges = list(G.edges(data=True))
    if not edges:
        return
    texts = [edge_text(G, u, v, d, tls_conns) for u, v, d in edges]
    runs = []
    for seed in seeds:
        X = encode_texts(texts, encoder=encoder, seed=seed)
        forest = IsolationForest(n_estimators=IF_TREES, max_samples=min(IF_SAMPLES, len(texts)),
                                 contamination=IF_CONTAMINATION, random_state=seed)
        forest.fit(X)
        raw = -forest.score_samples(X)          # higher = easier to set apart
        lo, hi = raw.min(), raw.max()
        runs.append((raw - lo) / (hi - lo) if hi > lo else np.full_like(raw, 0.5))
    novelty = np.mean(runs, axis=0)
    for (u, v, d), value in zip(edges, novelty):
        d["novelty"] = float(value)


# =============================================================================
# Ranking communities
# =============================================================================

def community_edges(G, nodes):
    members = set(nodes)
    inner = [(u, v, d) for u, v, d in G.edges(nodes, data=True) if u in members and v in members]
    if inner:
        return inner
    return list(G.edges(nodes, data=True))  # a lone vertex: use the edges that touch it


def score_communities(G, communities, weights):
    """score = max(1, a*IoC + b*risk) x (c*rareness + d*novelty), community averages."""
    w_ioc, w_rep, w_rare, w_nov = weights
    ranked = []
    for cid, nodes in communities.items():
        edges = community_edges(G, nodes)
        if not edges:
            continue
        mean = lambda key: float(np.mean([d.get(key, 0.0) for _, _, d in edges]))
        ioc, risk = mean("ioc"), mean("risk")
        rareness, novelty = mean("rareness"), mean("novelty")
        intelligence = max(1.0, w_ioc * ioc + w_rep * risk)
        behavior = w_rare * rareness + w_nov * novelty
        fss_ch = [d["fss_ch"] for _, _, d in edges if d.get("fss_ch") is not None]
        fss_sh = [d["fss_sh"] for _, _, d in edges if d.get("fss_sh") is not None]
        queried = [n for n in nodes if G.nodes[n].get("queried")]
        matched = [n for n in queried if G.nodes[n].get("ioc", 0) > 0]
        conns = set().union(*(d["conns"] for _, _, d in edges))
        ranked.append({
            "community": cid,
            "score": intelligence * behavior,
            "intelligence": intelligence,
            "behavior": behavior,
            "ioc_match": ioc,
            "reputation_risk": risk,
            "rareness": rareness,
            "novelty": novelty,
            "lowest_fss_ch": min(fss_ch) if fss_ch else None,
            "lowest_fss_sh": min(fss_sh) if fss_sh else None,
            "queried": len(queried),
            "ioc_matched": len(matched),
            "vertices": len(nodes),
            "edges": len(edges),
            "tls_connections": sorted(conns, key=str),
            "members": sorted(nodes),
        })
    ranked.sort(key=lambda r: r["score"], reverse=True)
    return ranked


def failure_tests(entry):
    """Which signals cover this community (tell it apart from ordinary traffic)."""
    ch, sh = entry["lowest_fss_ch"], entry["lowest_fss_sh"]
    queried = entry["queried"]
    return {
        # strict test: both hellos must be rare
        "fingerprint": ch is not None and sh is not None
        and ch < FSS_CH_THRESHOLD and sh < FSS_SH_THRESHOLD,
        # lenient variant: one hello below its threshold is enough
        "fingerprint_as_scored": (ch is not None and ch < FSS_CH_THRESHOLD)
        or (sh is not None and sh < FSS_SH_THRESHOLD),
        "novelty": entry["novelty"] > NOVELTY_THRESHOLD,
        "intelligence": queried > 0 and entry["ioc_matched"] / queried >= INTEL_MATCH_SHARE,
    }


# =============================================================================
# Metrics: DR and FPR of the top community, in TLS connections
# =============================================================================

def load_labels(path):
    """One malicious TLS connection per line, as its tcp.stream number."""
    with open(path, "r", encoding="utf-8") as fh:
        return {line.split("#")[0].strip() for line in fh if line.split("#")[0].strip()}


def detection_metrics(entry, tls_conns, malicious):
    returned = {str(k) for k in entry["tls_connections"]}
    bad = {k for k in malicious if k in {str(x) for x in tls_conns}}
    if not bad:
        return None
    hosts = {tls_conns[k]["client"] for k in tls_conns if str(k) in bad}
    benign = {str(k) for k, c in tls_conns.items() if c.get("client") in hosts} - bad
    return {
        "detected": bool(returned & bad),
        "DR": len(returned & bad) / len(bad),
        "FPR": len(returned & benign) / len(benign) if benign else 0.0,
    }


# =============================================================================
# Optional rendering of one epoch's graph
# =============================================================================

# Colour palette (navy / brick / gold / olive); one shape per vertex kind, so the
# figure also reads in greyscale.
_NAVY, _BRICK, _GOLD, _GOLD_D, _OLIVE, _LBLUE = "#1f3a5f", "#b5473a", "#c9b458", "#a8923a", "#7f8f2f", "#5b7aa6"
_GREY, _LGREY, _INK = "#7a7a7a", "#cfcfcf", "#333333"
_HULLS = ["#DCE9D5", "#F3ECE0", "#E4E7EC"]          # rank 1, 2, 3
_HULL_TEXT = ["#7f8f2f", "#a8923a", "#5b7aa6"]
_KIND_STYLE = {  # kind: (marker, face, edge, legend label)
    "dns": ("o", _NAVY, _NAVY, "DNS name"),
    "cname": ("^", _LBLUE, _LBLUE, "CNAME"),
    "sni": ("D", _GOLD, _GOLD_D, "SNI"),
    "nosni": ("D", "white", _GOLD_D, "TLS, no SNI"),
    "ip": ("s", _OLIVE, _OLIVE, "Address"),
    "http_req": ("p", _GREY, _GREY, "HTTP request"),
    "uri": ("v", _GREY, _GREY, "URI"),
    "http_resp": ("h", _GREY, _GREY, "HTTP response"),
}


def _short_label(kind, value, n=24):
    if kind == "nosni" or not value:
        return None
    if kind == "http_req":
        method = value.split(" ", 1)[0]
        value = "HTTP " + (method if method.isalpha() and method.isupper() else "request")
    return value if len(value) <= n else value[:n // 2 - 1] + "\u2026" + value[-(n // 2 - 1):]


def _packed_layout(G, aspect=2.0, edge_len=1.9, label_len=None, fig_w_in=7.0, char_in=0.068,
                   char_units=None):
    """Lay out each connected piece on its own (Kamada-Kawai), then pack the
    pieces in rows. Pieces are spaced by the width of their longest label."""
    pieces = []
    for c in sorted(nx.connected_components(G), key=lambda c: (-len(c), sorted(c)[0])):
        nodes, n = sorted(c), len(c)
        if n == 1:
            p = {nodes[0]: np.zeros(2)}
        elif n == 2:
            p = {nodes[0]: np.array([0.0, 0.7]), nodes[1]: np.array([0.0, -0.7])}
        else:
            H = G.subgraph(c)
            p = (nx.kamada_kawai_layout(H, weight=None) if n <= 150 else
                 nx.spring_layout(H, seed=0, k=1.5 / np.sqrt(n), iterations=300, weight=None))
            med = np.median([np.linalg.norm(p[u] - p[v]) for u, v in H.edges]) or 1.0
            centre = np.mean(list(p.values()), axis=0)
            p = {k: (v - centre) / med * edge_len for k, v in p.items()}
        pieces.append((c, p))

    def pack(extra):
        dims = []
        for (c, p), e in zip(pieces, extra):
            arr = np.array(list(p.values()))
            w, h = np.ptp(arr, 0) + 1.6
            dims.append((p, max(w, e + 0.6) + 0.5 * e, h + 0.9))
        total = sum(w * h for _, w, h in dims)
        row_w = max(max(w for _, w, _ in dims), np.sqrt(total * aspect) * 1.5)
        pos, x, y, row_h = {}, 0.0, 0.0, 0.0
        for p, w, h in dims:
            if x + w > row_w + 1e-9 and x > 0:
                y, x, row_h = y - row_h, 0.0, 0.0
            arr = np.array(list(p.values()))
            low, off = arr.min(0), (w - np.ptp(arr, 0)[0]) / 2
            for k, v in p.items():
                pos[k] = v - low + np.array([x + off, y - h + 0.8])
            x, row_h = x + w, max(row_h, h)
        return pos, row_w

    if label_len and char_units:   # label width known in layout units (HTML viewer)
        return pack([max([label_len.get(n, 0) for n in c] + [0]) * char_units for c, _ in pieces])[0]
    pos, row_w = pack([0.0] * len(pieces))
    if label_len:
        for _ in range(2):
            per_in = row_w * 1.05 / fig_w_in
            pos, row_w = pack([max([label_len.get(n, 0) for n in c] + [0]) * char_in * per_in
                               for c, _ in pieces])
    return pos


def _draw_blob(ax, pts, color, pad_pt=18):
    """Soft rounded area behind a community."""
    from scipy.spatial import ConvexHull
    pts = np.asarray(pts)
    if len(pts) >= 3:
        try:
            pts = pts[ConvexHull(pts).vertices]
        except Exception:
            pass
    if len(np.unique(pts, axis=0)) == 1:   # a lone vertex: a round patch
        ax.scatter(pts[:1, 0], pts[:1, 1], s=(pad_pt * 1.3) ** 2, color=color, lw=0, zorder=0)
        return
    ring = np.vstack([pts, pts[:1]])
    ax.plot(ring[:, 0], ring[:, 1], color=color, lw=pad_pt, solid_capstyle="round",
            solid_joinstyle="round", zorder=0)
    if len(pts) >= 3:
        ax.fill(pts[:, 0], pts[:, 1], color=color, lw=0, zorder=0)


def draw_graph(G, ranked, path, top=3, title=None, full=False):
    """Draw the highest-ranked communities with their neighbors.

    Shape and colour show the vertex kind, a brick ring marks an IoC match, and
    shaded areas mark the top communities. By default only the top communities,
    IoC vertices and their neighbors are shown, which keeps large epochs
    readable; with full=True every linked vertex is drawn.
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.collections import LineCollection
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch

    H = G.copy()
    H.remove_nodes_from(list(nx.isolates(H)))
    tops = [set(e["members"]) & set(H) for e in ranked[:top]]
    ioc = {n for n in H if H.nodes[n].get("ioc", 0) > 0}
    if not full:
        core = set().union(*tops) | ioc if tops else set(ioc)
        keep = set(core)
        for n in core:
            keep |= set(H[n])
        H = H.subgraph(keep).copy()
    if H.number_of_nodes() == 0:
        logger.warning("Nothing to draw")
        return

    labels = {n: _short_label(H.nodes[n]["kind"], H.nodes[n]["value"]) for n in H}
    deg = dict(H.degree())
    # Labels: everything in small drawings; otherwise the top communities
    # (only their IoC and best-connected vertices if large) and IoC vertices.
    named = set(ioc)
    for t in tops:
        named |= t if len(t) <= 12 else ({n for n in t if n in ioc} |
                                         set(sorted(t, key=lambda n: -deg[n])[:3]))
    if H.number_of_nodes() <= 30:
        named = set(H)
    pos = _packed_layout(H, label_len={n: len(labels[n] or "") for n in named})

    fig = plt.figure(figsize=(7.2, 4.6))
    ax = fig.add_axes([0.01, 0.13, 0.98, 0.75])
    for i in reversed(range(len(tops))):
        if tops[i]:
            _draw_blob(ax, [pos[n] for n in tops[i]], _HULLS[i % 3])

    first = tops[0] if tops else set()
    segs, cols, widths = [], [], []
    for u, v, d in H.edges(data=True):
        segs.append([pos[u], pos[v]])
        if u in first and v in first:
            cols.append(_NAVY); widths.append(1.6)
        elif str(d.get("label", "")).startswith("TLS"):
            cols.append(_GREY); widths.append(0.9)
        else:
            cols.append(_LGREY); widths.append(0.7)
    ax.add_collection(LineCollection(segs, colors=cols, linewidths=widths, zorder=1, capstyle="round"))

    base = 40 if H.number_of_nodes() <= 60 else (24 if H.number_of_nodes() <= 200 else 10)
    size = {n: base * (1 + 0.2 * np.sqrt(deg[n])) for n in H}
    for kind, (marker, face, edge, _) in _KIND_STYLE.items():
        ns = [n for n in H if H.nodes[n]["kind"] == kind]
        if ns:
            xy = np.array([pos[n] for n in ns])
            ax.scatter(xy[:, 0], xy[:, 1], marker=marker, s=[size[n] for n in ns], c=face,
                       edgecolors=edge if kind == "nosni" else "white", linewidths=0.8, zorder=3)
    ring = [n for n in H if n in ioc]
    if ring:
        xy = np.array([pos[n] for n in ring])
        ax.scatter(xy[:, 0], xy[:, 1], marker="o", s=[size[n] * 2.7 for n in ring],
                   facecolors="none", edgecolors=_BRICK, linewidths=1.4, zorder=3.2)

    centre = {}
    for c in nx.connected_components(H):
        m = np.mean([pos[n] for n in c], axis=0)
        centre.update({n: m for n in c})
    sni_names = {H.nodes[n]["value"] for n in H if H.nodes[n]["kind"] == "sni"}
    texts = []
    for n in H:
        if n not in named or labels[n] is None:
            continue
        if H.nodes[n]["kind"] == "dns" and H.nodes[n]["value"] in sni_names:
            continue  # the SNI with the same name carries the label
        v = pos[n] - centre[n]
        v = np.array([0.0, -1.0]) if np.linalg.norm(v) < 0.25 else v / np.linalg.norm(v)
        ha = "left" if v[0] > 0.35 else ("right" if v[0] < -0.35 else "center")
        va = "bottom" if v[1] > 0.35 else ("top" if v[1] < -0.35 else "center")
        inside = n in ioc or any(n in t for t in tops)
        texts.append(ax.text(*(pos[n] + v * 0.42), labels[n], fontsize=7, ha=ha, va=va, zorder=2.8,
                             color=_INK if inside else "#6b6b6b",
                             bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.88)))
    for i, t in enumerate(tops):
        if t:
            xy = np.array([pos[n] for n in t])
            texts.append(ax.text(xy[:, 0].mean(), xy[:, 1].max() + 0.6, f"#{i + 1}", fontsize=8,
                                 fontweight="bold", color=_HULL_TEXT[i % 3], ha="center", va="bottom",
                                 zorder=6, bbox=dict(boxstyle="round,pad=0.2", fc="white",
                                                     ec=_HULL_TEXT[i % 3], lw=0.6)))
    ax.set_aspect("equal", adjustable="box")
    ax.axis("off")
    ax.autoscale_view()
    ax.margins(0.04)
    # Push overlapping labels apart vertically, then keep them inside the area.
    fig.canvas.draw()
    renderer, inv = fig.canvas.get_renderer(), ax.transData.inverted()
    for _ in range(60):
        boxes = [t.get_window_extent(renderer).expanded(1.04, 1.15) for t in texts]
        clash = next(((i, j) for i in range(len(texts)) for j in range(i + 1, len(texts))
                      if boxes[i].overlaps(boxes[j])), None)
        if clash is None:
            break
        i, j = clash
        gap = (min(boxes[i].y1, boxes[j].y1) - max(boxes[i].y0, boxes[j].y0)) / 2 + 1
        up, down = (i, j) if boxes[i].y0 + boxes[i].y1 >= boxes[j].y0 + boxes[j].y1 else (j, i)
        for k, shift in ((up, gap), (down, -gap)):
            px = ax.transData.transform(texts[k].get_position())
            texts[k].set_position(inv.transform((px[0], px[1] + shift)))
    (x0, x1), (y0, y1) = ax.get_xlim(), ax.get_ylim()
    for t in texts:
        bb = t.get_window_extent(renderer)
        (a, b), (c, d) = inv.transform([[bb.x0, bb.y0], [bb.x1, bb.y1]])
        x0, x1, y0, y1 = min(x0, a), max(x1, c), min(y0, b), max(y1, d)
    ax.set_xlim(x0 - 0.02 * (x1 - x0), x1 + 0.02 * (x1 - x0))
    ax.set_ylim(y0 - 0.02 * (y1 - y0), y1 + 0.02 * (y1 - y0))

    scores = ",  ".join(f"#{i + 1} {e['score']:.0f}" for i, e in enumerate(ranked[:top]))
    if title:
        fig.text(0.01, 0.985, title, fontsize=9, fontweight="bold", ha="left", va="top")
    what = "All linked vertices" if full else "Highest-scoring communities and their neighbors"
    fig.text(0.01, 0.935, f"{what}. Scores: {scores}",
             fontsize=8, color="#555555", ha="left", va="top")
    kinds = {H.nodes[n]["kind"] for n in H}
    handles = [Line2D([], [], ls="", marker=m, markersize=6, markerfacecolor=f,
                      markeredgecolor=e if k == "nosni" else f, label=lab)
               for k, (m, f, e, lab) in _KIND_STYLE.items() if k in kinds]
    handles += [Line2D([], [], ls="", marker="o", markersize=8, markerfacecolor="none",
                       markeredgecolor=_BRICK, markeredgewidth=1.4, label="IoC listed")]
    handles += [Patch(facecolor=_HULLS[i], label="Top community" if i == 0 else f"Rank {i + 1}")
                for i in range(min(top, 3))]
    handles += [Line2D([], [], color=_NAVY, lw=1.6, label="Edge in top community"),
                Line2D([], [], color=_GREY, lw=0.9, label="TLS edge")]
    fig.legend(handles=handles, loc="lower center", ncol=(len(handles) + 1) // 2, fontsize=7,
               frameon=False, bbox_to_anchor=(0.5, 0.0), handletextpad=0.4, columnspacing=1.0)
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def viewer_payload(G, ranked, mode, weights, epoch, threshold=ALERT_THRESHOLD, metrics=None):
    """Plain-JSON summary of one epoch for the interactive HTML viewer."""
    H = G.copy()
    H.remove_nodes_from(list(nx.isolates(H)))
    rank_of = {}
    for i, e in enumerate(ranked):
        for m in e["members"]:
            rank_of[m] = i + 1
    def layout(sub):
        """Positions and outward label directions for one drawing."""
        if sub.number_of_nodes() == 0:
            return {}, {}
        labels = {n: _short_label(sub.nodes[n]["kind"], sub.nodes[n]["value"]) or "" for n in sub}
        pos = _packed_layout(sub, aspect=1.6, edge_len=1.6, label_len={n: len(l) for n, l in labels.items()},
                             char_units=0.19)
        out = {}
        for c in nx.connected_components(sub):
            centre = np.mean([pos[n] for n in c], axis=0)
            for n in c:
                v = pos[n] - centre
                out[n] = (0.0, -1.0) if np.linalg.norm(v) < 0.25 else tuple(v / np.linalg.norm(v))
        return pos, out

    pos, way = layout(H)
    ioc = {n for n in H if H.nodes[n].get("ioc", 0) > 0}
    core = {m for e in ranked[:3] for m in e["members"] if m in H} | ioc
    keep = set(core)
    for n in core:
        keep |= set(H[n])
    tpos, tway = layout(H.subgraph(keep))
    r3 = lambda x: round(float(x), 3)
    nodes = []
    for n in H:
        d = H.nodes[n]
        item = {"id": n, "kind": d["kind"], "value": d["value"],
                "x": r3(pos[n][0]), "y": r3(-pos[n][1]), "lx": r3(way[n][0]), "ly": r3(-way[n][1]),
                "rank": rank_of.get(n), "ioc": n in ioc,
                "threat": d.get("threatType"), "risk": round(float(d.get("risk", 0.0)), 1),
                "deg": H.degree(n)}
        if n in tpos:
            item.update(tx=r3(tpos[n][0]), ty=r3(-tpos[n][1]), tlx=r3(tway[n][0]), tly=r3(-tway[n][1]))
        nodes.append(item)
    edges = [{"u": u, "v": v, "label": d.get("label", ""), "tls": len(d.get("conns", ())),
              "rare": round(float(d.get("rareness", 0.0)), 3), "nov": round(float(d.get("novelty", 0.0)), 3)}
             for u, v, d in H.edges(data=True)]
    comms = []
    for i, e in enumerate(ranked):
        tests = failure_tests(e)
        comms.append({"rank": i + 1, "name": _community_name(e), "score": round(e["score"], 3),
                      "intelligence": round(e["intelligence"], 2), "behavior": round(e["behavior"], 3),
                      "ioc": round(e["ioc_match"], 2), "risk": round(e["reputation_risk"], 2),
                      "rareness": round(e["rareness"], 3), "novelty": round(e["novelty"], 3),
                      "fss_ch": e["lowest_fss_ch"], "fss_sh": e["lowest_fss_sh"],
                      "queried": e["queried"], "matched": e["ioc_matched"],
                      "vertices": e["vertices"], "edges": e["edges"], "tls": len(e["tls_connections"]),
                      "members": e["members"], "escalated": e["score"] > threshold,
                      "covers": {"fingerprint": tests["fingerprint_as_scored"],
                                 "novelty": tests["novelty"], "intelligence": tests["intelligence"]}})
    return {"mode": mode, "weights": list(weights), "epoch": epoch, "threshold": threshold,
            "isolated": G.number_of_nodes() - H.number_of_nodes(), "nodes": nodes, "edges": edges,
            "communities": comms, "metrics": metrics}


def _community_name(entry, n=28):
    """A readable name for a community: its first server name, else an address,
    else its HTTP record."""
    def cut(v):
        return v if len(v) <= n else v[:n // 2 - 1] + "\u2026" + v[-(n // 2 - 1):]
    parts = [m.partition(":")[::2] for m in entry["members"]]
    for kind in ("sni", "dns", "cname", "ip", "nosni", "uri"):
        for k, v in parts:
            if k == kind and v:
                return cut(v)
    for k, v in parts:
        if k == "http_req":
            return cut("HTTP " + v)
        if k == "http_resp":
            return cut("response " + v.split(" ")[0])
    return cut(entry["members"][0]) if entry["members"] else "?"


def draw_scores(ranked, path, weights, threshold=ALERT_THRESHOLD, top=10, title=None):
    """Ranking panel: score, its two factors, and which signals cover each community.

    Columns: (a) score on a log axis with the alert threshold; (b) intelligence
    factor max(1, a*IoC + b*risk); (c) behavior factor c*rareness + d*novelty,
    split into its two parts; (d) coverage tests (filled = the
    signal covers the community).
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.ticker
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch

    rows = ranked[:top]
    if not rows:
        logger.warning("No communities to draw")
        return
    _, _, w_rare, w_nov = weights
    k = len(rows)
    fig = plt.figure(figsize=(7.2, 1.15 + 0.27 * k))
    gs = fig.add_gridspec(1, 4, width_ratios=[2.2, 1.0, 1.4, 1.0], wspace=0.12,
                          left=0.27, right=0.99, top=1 - 0.62 / (1.15 + 0.27 * k),
                          bottom=0.5 / (1.15 + 0.27 * k))
    axes = [fig.add_subplot(gs[0, i]) for i in range(4)]
    y = np.arange(k)[::-1]

    def tidy(ax, label):
        ax.set_ylim(-0.6, k - 0.4)
        ax.set_yticks([])
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_color("#999999")
        ax.tick_params(axis="x", labelsize=7, colors="#555555", length=2)
        ax.set_title(label, fontsize=8, loc="left", color=_INK, pad=4)
        for yy in y[::2]:
            ax.axhspan(yy - 0.5, yy + 0.5, color="#F4F4F4", zorder=0, lw=0)

    # (a) score
    ax = axes[0]
    scores = np.array([max(r["score"], 1e-3) for r in rows])
    esc = scores > threshold
    ax.barh(y, scores, height=0.62, color=[_NAVY if e else "#9fb0c6" for e in esc], zorder=2)
    ax.set_xscale("log")
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    lo = min(0.1, scores.min() / 2)
    ax.set_xlim(lo, max(threshold * 4, scores.max() * 2.5))
    ax.axvline(threshold, color=_BRICK, lw=0.9, ls=(0, (3, 2)), zorder=3)
    ax.text(threshold, k - 0.45, f" alert > {threshold:g}", color=_BRICK, fontsize=7, va="bottom", ha="left")
    for yy, s in zip(y, scores):
        ax.text(s * 1.08, yy, f"{s:.1f}", va="center", ha="left", fontsize=7, color=_INK, zorder=4,
                bbox=dict(boxstyle="square,pad=0.05", fc="white", ec="none", alpha=0.8))
    tidy(ax, "Score (log scale)")
    for yy, r, i in zip(y, rows, range(k)):
        ax.text(-0.02, yy, f"#{i + 1}  {_community_name(r)}", transform=ax.get_yaxis_transform(),
                ha="right", va="center", fontsize=7, color=_INK)
        ax.text(-0.02, yy - 0.33, f"{r['vertices']} vert{'ex' if r['vertices'] == 1 else 'ices'}, "
                f"{len(r['tls_connections'])} TLS conn.",
                transform=ax.get_yaxis_transform(), ha="right", va="center", fontsize=6.5, color="#777777")

    # (b) intelligence factor
    ax = axes[1]
    intel = np.array([r["intelligence"] for r in rows])
    ax.barh(y, intel, height=0.62, color=_BRICK, alpha=0.85, zorder=2)
    ax.set_xscale("log")
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xlim(0.8, max(10, intel.max() * 2.5))
    for yy, v in zip(y, intel):
        ax.text(v * 1.1, yy, f"{v:.0f}", va="center", fontsize=7, color=_INK)
    tidy(ax, "Intelligence")

    # (c) behavior factor, split into rareness and novelty
    ax = axes[2]
    rare = np.array([w_rare * r["rareness"] for r in rows])
    nov = np.array([w_nov * r["novelty"] for r in rows])
    ax.barh(y, rare, height=0.62, color=_GOLD, zorder=2)
    ax.barh(y, nov, left=rare, height=0.62, color=_OLIVE, zorder=2)
    ax.set_xlim(0, max(1.0, (rare + nov).max() * 1.25))
    for yy, v in zip(y, rare + nov):
        ax.text(v + 0.03, yy, f"{v:.2f}", va="center", fontsize=7, color=_INK)
    tidy(ax, "Behavior")

    # (d) failure tests: which signals cover the community
    ax = axes[3]
    names = [("fingerprint_as_scored", "FP"), ("novelty", "Nov"), ("intelligence", "Intel")]
    for j, (key, _) in enumerate(names):
        cov = [failure_tests(r)[key] for r in rows]
        ax.scatter(np.full(k, j), y, s=46, marker="o", zorder=3, linewidths=1.1,
                   facecolors=[_NAVY if c else "white" for c in cov], edgecolors=_NAVY)
    ax.set_xlim(-0.6, 2.6)
    ax.set_xticks(range(3))
    ax.set_xticklabels([n for _, n in names])
    tidy(ax, "Covered by")
    ax.spines["bottom"].set_visible(False)
    ax.tick_params(axis="x", length=0)

    handles = [Patch(color=_NAVY, label=f"Score above {threshold:g} (escalated)"),
               Patch(color="#9fb0c6", label="Score below alert"),
               Patch(color=_GOLD, label="Rareness"), Patch(color=_OLIVE, label="Novelty"),
               Line2D([], [], ls="", marker="o", markersize=6, markerfacecolor=_NAVY,
                      markeredgecolor=_NAVY, label="Signal covers"),
               Line2D([], [], ls="", marker="o", markersize=6, markerfacecolor="white",
                      markeredgecolor=_NAVY, label="Signal fails")]
    fig.legend(handles=handles, loc="lower center", ncol=6, fontsize=7, frameon=False,
               bbox_to_anchor=(0.55, 0.0), handletextpad=0.4, columnspacing=0.9)
    head = title or "Ranked communities"
    fig.text(0.01, 1 - 0.08 / (1.15 + 0.27 * k), head, fontsize=9, fontweight="bold", ha="left", va="top")
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)


# =============================================================================
# Entry point
# =============================================================================

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="GraphTLS: rank communities of DNS/TLS/HTTP records.")
    p.add_argument("--dns", help="DNS records: tshark -r x.pcap -Y dns -T json")
    p.add_argument("--tls", required=True, help="TLS records: tshark -r x.pcap -Y tls.handshake -T json")
    p.add_argument("--http", help="HTTP records: tshark -r x.pcap -Y http -T json")
    p.add_argument("--mode", choices=sorted(MODES) + ["all"], default="balance",
                   help="ranking mode, or 'all' for the three modes in turn (default: %(default)s)")
    p.add_argument("--weights", nargs=4, type=float, metavar=("IOC", "REP", "RARE", "NOV"),
                   help="override the mode's weights")
    p.add_argument("--encoder", choices=["3gram", "t5", "random"], default="3gram",
                   help="edge encoder for novelty (default: %(default)s)")
    p.add_argument("--resolution", type=float, default=LEIDEN_RESOLUTION, help="Leiden CPM resolution")
    p.add_argument("--seeds", type=int, default=1,
                   help="average novelty over this many seeds")
    p.add_argument("--epoch-packets", type=int, default=EPOCH_PACKETS)
    p.add_argument("--threshold", type=float, default=ALERT_THRESHOLD,
                   help="escalate communities scoring above this (Balance: 50)")
    p.add_argument("--labels", help="file of malicious tcp.stream numbers, for DR and FPR")
    p.add_argument("--intel-cache", help="JSON file that caches IoC and reputation lookups")
    p.add_argument("--json", help="write the ranked communities of every epoch to this file")
    p.add_argument("--plot", help="draw the last epoch's top communities and their neighbors (PNG)")
    p.add_argument("--plot-full", action="store_true",
                   help="with --plot, draw every linked vertex of the epoch, not only the top communities")
    p.add_argument("--html", help="write an interactive viewer of the last epoch (one self-contained "
                   "HTML file; with --mode all it holds all three modes)")
    p.add_argument("--html-title", help="line shown above the finding in the viewer (default: the TLS file name)")
    p.add_argument("--plot-scores", help="draw the last epoch's ranking panel: score, intelligence, "
                   "behavior, and which signals cover each community (PNG)")
    p.add_argument("--top", type=int, default=5, help="communities to print per epoch")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p.parse_args(argv)


def run_epoch(idx, records, args, weights, intel, malicious):
    tls_conns = tls_connections(records["tls"])
    G = build_graph(records["dns"], tls_conns, records["http"])
    if G.number_of_edges() == 0:
        logger.info("Epoch %d: no edges, skipped.", idx)
        return None, None
    fss_stats = assign_rareness(G, tls_conns)
    assign_intelligence(G, intel, use_ioc=weights[0] > 0, use_reputation=weights[1] > 0)
    assign_edge_weights(G, weights)
    communities = leiden_communities(G, resolution=args.resolution)
    edge_novelty(G, tls_conns, encoder=args.encoder, seeds=tuple(range(args.seeds)))
    ranked = score_communities(G, communities, weights)
    for entry in ranked:
        entry["covered_by"] = failure_tests(entry)
        entry["escalated"] = entry["score"] > args.threshold
    result = {
        "epoch": idx,
        "vertices": G.number_of_nodes(),
        "edges": G.number_of_edges(),
        "tls_connections": len(tls_conns),
        "communities": len(communities),
        "fast_search": fss_stats,
        "ranked": ranked,
    }
    if malicious:
        result["top_community_metrics"] = detection_metrics(ranked[0], tls_conns, malicious) if ranked else None
    return result, G


def _with_mode(path, mode, many):
    """Add the mode to a file name when one run writes several modes."""
    if not many:
        return path
    stem, dot, ext = path.rpartition(".")
    return f"{stem}_{mode}.{ext}" if dot else f"{path}_{mode}"


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level), format="%(levelname)s: %(message)s")
    modes = ["balance", "precision", "discovery"] if args.mode == "all" else [args.mode]
    if args.weights and len(modes) > 1:
        logger.error("--weights needs a single --mode.")
        return 1
    api_key = os.environ.get(API_KEY_ENV_VAR)
    malicious = load_labels(args.labels) if args.labels else None
    dns_data, tls_data, http_data = load_json(args.dns), load_json(args.tls), load_json(args.http)
    epochs = split_into_epochs(dns_data, tls_data, http_data, args.epoch_packets)
    many = len(modes) > 1
    all_results, viewer_runs = {}, []

    for mode in modes:
        weights = tuple(args.weights) if args.weights else MODES[mode]
        needs_intel = weights[0] > 0 or weights[1] > 0
        if needs_intel and not api_key and not args.intel_cache:
            logger.error("Mode '%s' uses threat intelligence. Set %s, pass --intel-cache, "
                         "or use --mode discovery.", mode, API_KEY_ENV_VAR)
            if many:
                continue
            return 1
        intel = ThreatIntel(api_key=api_key, cache_path=args.intel_cache, offline=not needs_intel)
        print(f"{'' if mode == modes[0] else chr(10)}Mode {mode} (weights IoC, reputation, rareness, novelty = "
              f"{weights}); {len(epochs)} epoch(s) of up to {args.epoch_packets:,} packets.")

        results, last = [], None
        for idx, records in enumerate(epochs):
            result, G = run_epoch(idx, records, args, weights, intel, malicious)
            if result is None:
                continue
            results.append(result)
            last = (idx, G, result)
            print(f"\n=== Epoch {idx}: {result['tls_connections']} TLS connections, "
                  f"{result['communities']} communities ===")
            print(f"{'rank':>4} {'score':>8} {'intel':>6} {'behav':>6} {'rare':>5} {'novel':>5} "
                  f"{'FSS CH':>6} {'FSS SH':>6}  covered by")
            for rank, e in enumerate(result["ranked"][:args.top], start=1):
                cov = ",".join(k for k, ok in e["covered_by"].items() if ok and k != "fingerprint_as_scored")
                fmt = lambda x: f"{x:.2f}" if x is not None else "  -- "
                flag = " *" if e["escalated"] else ""
                print(f"{rank:>4} {e['score']:>8.2f} {e['intelligence']:>6.1f} {e['behavior']:>6.2f} "
                      f"{e['rareness']:>5.2f} {e['novelty']:>5.2f} {fmt(e['lowest_fss_ch']):>6} "
                      f"{fmt(e['lowest_fss_sh']):>6}  {cov or 'none'}{flag}")
            if result.get("top_community_metrics"):
                m = result["top_community_metrics"]
                print(f"Top community: detected={m['detected']} DR={m['DR']:.2f} FPR={m['FPR']:.2f}")
        intel.save()
        all_results[mode] = {"weights": weights, "epochs": results}
        if last is None:
            continue
        idx, G, result = last
        head = f"Epoch {idx}, {mode} mode"
        if args.plot:
            out = _with_mode(args.plot, mode, many)
            draw_graph(G, result["ranked"], out, title=head, full=args.plot_full)
            print(f"Graph written to {out}")
        if args.plot_scores:
            out = _with_mode(args.plot_scores, mode, many)
            draw_scores(result["ranked"], out, weights, threshold=args.threshold,
                        top=max(args.top, 3), title=f"{head}: ranked communities")
            print(f"Ranking panel written to {out}")
        if args.html:
            viewer_runs.append(viewer_payload(G, result["ranked"], mode, weights, idx,
                                              threshold=args.threshold,
                                              metrics=result.get("top_community_metrics")))

    print(f"\n* = escalated (score above {args.threshold:g}).")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"modes": all_results}, fh, indent=1, default=str)
        print(f"Ranked communities written to {args.json}")
    if args.html and viewer_runs:
        from graphtls_viewer import write_viewer
        write_viewer(viewer_runs, args.html, source=args.html_title or os.path.basename(args.tls),
                     title="GraphTLS results")
        print(f"Interactive viewer written to {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
