"""Optional per-region ranking of already verified nodes. No pass/fail threshold."""
from __future__ import annotations

from collections import Counter
from statistics import mean

from extensions.community import FEEDS
from extensions.geo_labels import country_order
from extensions.verified_nodes import node_identity

WINDOW = 6
GRACE = 2
ORIGINAL = "原有来源"
SOURCES = (ORIGINAL, *FEEDS)


def _numbers(values, lower, upper):
    if not isinstance(values, list):
        return []
    return [x for x in values[-WINDOW:] if type(x) is int and lower <= x <= upper]


def _record(state, key):
    record = state.get(key)
    return record if isinstance(record, dict) else {}


def rank(nodes, previous, live, failed, fresh, community, state, delays, mainland, *, cn_times=None):
    """Keep every accepted node. Group by country, mainland pass first, then quality."""
    old = _record(state, "nodes")
    previous_by_id = {node_identity(n): n for n in previous}
    accepted = {node_identity(n) for n in nodes}
    primary = {node_identity(n) for n in live} | mainland
    cn_times = cn_times or {}
    measured = primary | {node_identity(n) for n in failed} | accepted

    def source(key):
        if key in fresh:
            return ORIGINAL
        last = _record(old, key).get("source")
        return community.sources.get(key, last if last in SOURCES else ORIGINAL)

    totals = Counter(map(source, measured))
    successes = Counter(map(source, accepted))
    rates, stats = {}, Counter()
    for label in SOURCES:
        past = _numbers(_record(state, "rates").get(label), 0, 100)
        if totals[label]:
            past.append(round(100 * (successes[label] + 2) / (totals[label] + 4)))
        rates[label] = past[-WINDOW:]
        stats[label + " 实测"] = totals[label]
        stats[label + " 通过出口验证"] = successes[label]
        if label != ORIGINAL:
            stats[label + " 本轮新增通过"] = sum(community.sources.get(k) == label for k in accepted)

    records, retry = {}, []
    for key in accepted | previous_by_id.keys():
        prior = _record(old, key)
        history = _numbers(prior.get("history"), 0, 1)
        if key in previous_by_id and not history:
            history.append(1)
        if key in measured:
            history.append(int(key in accepted))
        samples = _numbers(prior.get("ms"), 1, 60000)
        if key in delays and key in accepted:
            samples.append(delays[key])
        cn_samples = _numbers(prior.get("cn_ms"), 1, 60000)
        if key in mainland and 1 <= cn_times.get(key, 0) <= 60000:
            cn_samples.append(cn_times[key])
        data = {"source": source(key), "history": history[-WINDOW:], "ms": samples[-WINDOW:],
                "cn_ms": cn_samples[-WINDOW:], "mainland": key in mainland}
        if key not in accepted:
            # Migrate old counters that charged skipped tests. Only trailing real failures count.
            missed = prior.get("missed", 0)
            if type(missed) is not int or missed < 0:
                missed = 0
            past = _numbers(prior.get("history"), 0, 1)
            missed = min(missed, len(past) - max((i + 1 for i, hit in enumerate(past) if hit), default=0))
            if key in measured:
                if missed >= GRACE:
                    continue
                missed += 1
            else:
                stats["未独立实测保留机会"] += 1
            data["missed"] = missed
            retry.append(previous_by_id[key])
        records[key] = data

    for node in nodes:
        key = node_identity(node)
        data = records[key]
        # The relay path includes two connections and exit verification, unlike GitHub RTT.
        samples = data["cn_ms"] if key in mainland else data["ms"]
        latency = 20 / (1 + mean(samples) / 500) if samples else 10
        variation = [abs(a - b) for a, b in zip(samples, samples[1:])]
        stable = 10 / (1 + mean(variation) / 250) if variation else 5
        success = 40 * mean(data["history"]) + 10 * (key in primary)
        origin = 0.08 * mean(rates[data["source"]] or [50])
        signal = community.signal(node)
        cn = 4 * (signal is True) + 8 * (key in mainland)
        data["score"] = round(success + latency + stable + origin + cn, 2)
        stats["国内 TCP 命中通过"] += signal is True
        stats["国内 TCP 未通仍收录"] += signal is False
        stats["大陆出口实测通过"] += key in mainland
        stats["GitHub 首测延迟样本"] += key in delays
        stats["大陆链路耗时样本"] += key in cn_times
        stats["跨轮延迟可比较"] += bool(variation)
        stats["历史重试恢复"] += bool(_record(old, key).get("missed"))

    def order(node):
        key = node_identity(node)
        return country_order(node["name"]), key not in mainland, -records[key]["score"], key

    ordered = sorted(nodes, key=order)
    stats["留待下轮复测"] = len(retry)
    stats["参与排序"] = len(ordered)
    return ordered, {"nodes": records, "rates": rates}, retry, stats
