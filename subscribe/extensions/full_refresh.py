"""Fork-specific sources, verified history and publishing for process.py mode 0."""
from __future__ import annotations

import os
import re
import time
from collections import Counter
from pathlib import Path

import subconverter
import utils
from config.models import NodeInput, ProcessConfig, SiteConfig, StorageItem
from crawl.helpers import naming_task
from discovery import collect_airport, parse_records
from extensions import community, mainland, mainland_sources, quality
from extensions.client_nodes import core_filter, normalize_nodes
from extensions.connection_check import recover_failed
from extensions.geo_labels import label_verified_nodes
from extensions.node_dns import log_stage, mask_credentials
from extensions.profile_publish import publish_profiles
from extensions.subscription_history import SubscriptionHistory
from extensions.verified_nodes import gist_files, merge_candidates, node_identity, nodes_from_files, snapshot_content
from logger import logger
from urlvalidator import isurl

GROUP = "refresh"
ROOT = Path(__file__).resolve().parents[2]
RECHECK_CUTOFF = 270 * 60


def configure(pc: ProcessConfig) -> None:
    """Supply the existing Gist secrets only at runtime, before ProcessConfig.verify."""
    link = os.getenv("GIST_LINK", "").strip()
    token = os.getenv("GIST_PAT", "").strip()
    if not token or not re.fullmatch(r"[\w-]+/[0-9a-fA-F]+", link):
        raise ValueError("请检查 GIST_LINK 和 GIST_PAT")
    if set(pc.groups) != {GROUP} or pc.storage.engine != "gist" or not pc.crawl or not pc.crawl.enable:
        raise ValueError("Refresh 需要启用完整采集和独立的 Gist 输出组")
    if pc.crawl.persist.subscribe or pc.crawl.persist.nodes:
        raise ValueError("采集状态必须和通过验证的客户端配置一起发布")
    group = pc.groups[GROUP]
    if group.list_only or not {"clash", "surge"}.issubset(group.targets):
        raise ValueError("需生成完整的 Clash、Surge 配置")
    username, gist_id = link.split("/")
    pc.storage.token = token
    for target, filename in group.targets.items():
        if filename != subconverter.get_filename(target):
            raise ValueError("平台文件名与转换器不一致")
        pc.storage.items[filename] = StorageItem(username=username, gist_id=gist_id, filename=filename)


def discover(threads: int, display: bool) -> list[SiteConfig]:
    """Retain the original directory and CUSTOMIZE_LINK inputs alongside Process sources."""
    records = {}
    try:
        records.update(collect_airport(channel="jichang_list", page_num=500, num_threads=threads,
                                      allow_gmail_alias=False, skip_captcha=True, display=display,
                                      delimiter="@#@#") or {})
    except Exception as exc:
        logger.warning("站点目录暂不可用，继续处理其他来源（%s）", type(exc).__name__)
    custom = os.getenv("CUSTOMIZE_LINK", "").strip()
    if custom:
        try:
            data = utils.http_get(url=custom) if isurl(custom) else (ROOT / "data" / custom).read_text("utf-8")
            records.update(parse_records(content=data, delimiter="@#@#"))
        except Exception as exc:
            logger.warning("自定义站点清单暂不可用（%s）", type(exc).__name__)
    return [SiteConfig(name=naming_task(domain), domain=domain, push_to=[GROUP], coupon=record.coupon,
                       invite_code=record.invite_code, api_prefix=record.api_prefix or "/api/v1/",
                       skip_captcha=True) for domain, record in records.items()]


class FullRefresh:
    def __init__(self, pc: ProcessConfig, threads: int, display: bool):
        self.started = time.monotonic()
        self.group = pc.groups[GROUP]
        item = pc.storage.items[self.group.targets["clash"]]
        self.username, self.gist_id, self.token = item.username, item.gist_id, pc.storage.token
        self.threads = threads
        self.options = pc.community
        os.environ["AGGREGATOR_CAPTURE_NODE_DNS"] = "1"
        os.environ["AGGREGATOR_CAPTURE_DELAY"] = "1"
        os.environ["AGGREGATOR_CN_RELAYS"] = "1"
        files = gist_files(self.gist_id, self.token)
        self.state = {}
        self.previous = nodes_from_files(files, state=self.state)
        self.previous.extend(self.state.get("retry", []))
        self.history = SubscriptionHistory.load(files, pc.crawl.max_fails)
        self.history.recover(self.gist_id, self.token)
        self.public = {url for site in pc.sites if site.enable for url in site.nodes.subscribe_list()}
        old = self.history.validate(self.public, threads)
        for index, url in enumerate(old):
            pc.sites.append(SiteConfig(name=f"history-{index}", nodes=NodeInput(subscribe=url), push_to=[GROUP]))
        logger.info("完整采集：公开订阅=%d，已有及找回订阅通过预检=%d，历史节点=%d",
                    len(self.public), len(old), len(self.previous))
        pc.sites.extend(discover(threads, display))

    def prepare(self, proxies, tasks, datasets):
        # Plain YAML can bypass the converter's return-to-China remark filter.
        def relay_only(n):
            return n.get("_relay_only") or "回国" in str(n.get("name", ""))

        extra = [n for n in proxies if isinstance(n, dict) and relay_only(n)]
        proxies = [n for n in proxies if isinstance(n, dict) and not relay_only(n)]
        log_stage("采集后", proxies, logger.info)
        counts = Counter()
        productive = set()
        for task in tasks:
            result = [n for n in datasets.get(task.taskid, []) if isinstance(n, dict) and not relay_only(n)]
            urls = set(task.nodes.subscribe_list())
            if task.nodes.uris or task.nodes.proxies:
                category = "公开单节点"
            elif urls & self.public:
                category = "公开源"
            elif urls & self.history.recovered:
                category = "找回订阅"
            elif urls:
                category = "现有订阅"
            else:
                category = "目录站点"
            counts[category + "任务"] += 1
            if result:
                counts[category + "有结果"] += 1
                counts[category + "节点"] += len(result)
                productive.update(urls)
                productive.update(p["sub"] for p in result if isinstance(p.get("sub"), str) and p["sub"])
        self.shared = self.history.finish(productive)
        counts.update(self.history.stats)
        self.stats = counts
        # Fresh and historical records must be tested with the exact same corrected settings.
        fresh = normalize_nodes(proxies, counts)
        previous = normalize_nodes([n for n in self.previous if not relay_only(n)], counts)
        # Read these files outside Process tasks, subscription history and DNS enrichment.
        dedicated, metrics = [], Counter()
        if time.monotonic() - self.started <= RECHECK_CUTOFF:
            try:
                dedicated = mainland_sources.collect(metrics)
            except Exception as exc:
                logger.warning("独立回国源暂不可用（%s），继续原出口检查", type(exc).__name__)
                metrics["采集异常"] = 1
        else:
            metrics["剩余时间不足"] = 1
        # A public unauthenticated relay can recur in the ordinary pool or snapshot under
        # a different name. Never blacklist unrelated protocols or authenticated accounts.
        reserved = {(n["type"], n["server"], n["port"]) for n in dedicated}
        isolated = normalize_nodes(extra, Counter())
        extra_ids = {node_identity(n) for n in isolated}

        def publishable(n):
            if extra_ids and node_identity(n) in extra_ids:
                return False
            if n.get("type") in ("http", "socks5") and not (n.get("username") or n.get("password") or n.get("tls")):
                return (n["type"], n["server"], int(n["port"])) not in reserved
            return True

        before = len(fresh) + len(previous)
        fresh = [n for n in fresh if publishable(n)]
        previous = [n for n in previous if publishable(n)]
        metrics["普通及历史同节点隔离"] = before - len(fresh) - len(previous)
        self.report("回国节点独立采集（仅供复测）", metrics)
        self.previous = previous
        self.fresh = {node_identity(n) for n in fresh}
        merged, recovered = merge_candidates(fresh, previous)
        for node in merged:
            # Neither a channel nor an old snapshot may bypass the live check.
            node.pop("sub", None)
            node.pop("delay", None)
            node["liveness"] = True
        if merged:
            merged = core_filter(merged, counts, candidates=True)
        # Validate incremental data separately so it cannot replace a known endpoint,
        # change its DNS hints, or break the working set with a malformed profile.
        self.community = community.Community()
        if time.monotonic() - self.started <= RECHECK_CUTOFF:
            try:
                additions = self.community.collect(self.options, merged, publishable)
                merged.extend(additions)
            except Exception as exc:
                logger.warning("增量源异常（%s），保留原有候选", type(exc).__name__)
                self.community = community.Community()
                self.community.stats["增量源跳过"] = 1
        else:
            self.community.stats["剩余时间不足"] = 1
        signals = Counter(self.community.signal(node) for node in merged)
        self.community.stats.update({"国内 TCP 可达": signals[True], "国内 TCP 未通": signals[False],
                                     "无有效探针数据": signals[None]})
        self.report("外部来源及国内探针（只读取公开结果）", self.community.stats)
        self.relay_pool = dedicated + [dict(n) for n in merged]
        if isolated:
            try:
                candidates, _ = merge_candidates(isolated, [])
                stripped = [{k: v for k, v in n.items() if k not in ("sub", "_relay_only")} for n in candidates]
                self.relay_pool[:0] = core_filter(stripped, Counter(), candidates=True)
            except Exception as exc:
                logger.warning("额外回国候选未通过检查（%s），继续原采集", type(exc).__name__)
        mask_credentials(merged)
        log_stage("历史合并与去重后", merged, logger.info)
        logger.info("节点复检：新获取=%d，历史候选=%d，额外找回=%d，合计=%d",
                    len(proxies), len(self.previous), recovered, len(merged))
        self.stats.update({"本轮获取": len(proxies), "历史节点额外找回": recovered, "合并去重": len(merged)})
        self.report("完整采集与订阅复检", self.stats)
        if not merged:
            raise RuntimeError("新旧候选均为空，本轮不发布")
        return merged

    @staticmethod
    def report(title, stats):
        logger.info("%s：%s", title, "，".join(f"{k}={v}" for k, v in stats.items()))
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"\n### {title}\n\n|项目|数量|\n|---|---:|\n")
                for name, value in stats.items():
                    f.write(f"|{name}|{value}|\n")

    def publish(self, live, converter, *, failed=()):
        # Both lists come from the same de-duplicated check. Never replace first-pass successes.
        delays = {}
        for n in live:
            value = n.pop("delay", None)
            if type(value) is int and 0 < value <= 60000:
                delays[node_identity(n)] = value

        def priority(n):
            # Keep all previous recovery slots ahead of new, unproven sources.
            return (node_identity(n) in self.community.sources, self.community.signal(n) is not True)

        failed = sorted(failed, key=priority)
        recovered, checked = recover_failed(failed)
        combined = live + recovered
        self.report("首轮落选节点补测（GitHub 网络）", {
            "首轮通过": len(live), "首轮未通过": len(failed), "完成补测": checked,
            "补测未完成": len(failed) - checked, "补测通过": len(recovered),
            "合并通过": len(combined),
        })
        log_stage("连通性检测后", combined, logger.info)
        nodes, geo = label_verified_nodes(combined, num_threads=self.threads)
        # GEO renames nodes. Match connection parameters, never just host, port or source label.
        recovered_ids = {node_identity(n) for n in recovered}
        additions = [n for n in nodes if node_identity(n) in recovered_ids]
        recovered_names = {n["name"] for n in additions}
        # A local error or an incomplete CF batch is not a confirmed second failure.
        direct_ids = {node_identity(n) for n in combined}
        remaining = [n for n in failed[:checked] if node_identity(n) not in direct_ids]
        confirmed = set()
        sample = [n for n in nodes if node_identity(n) in self.community.sources]
        sample.sort(key=lambda n: self.community.signal(n) is not True)
        # The Actions job has 330 minutes. Keep a margin for the existing conversion,
        # 20-minute client recheck and independent uploads even on slow collection runs.
        if time.monotonic() - self.started > RECHECK_CUTOFF:
            extra, routes, stats = [], {}, {"剩余时间不足，跳过额外复测": 1}
        else:
            extra, routes, stats = mainland.recover(self.relay_pool, remaining, nodes,
                                                     sample=sample, confirmed=confirmed)
            confirmed.update(node_identity(n) for n in extra)
        self.report("大陆出口补测（独立出口，成功后只收录末端节点）", stats)
        nodes.extend(extra)
        self.report("连通与出口检测", {
            "GitHub 连通通过": len(combined), "未知地区剔除": geo["unknown"], "最终可用": len(nodes),
            "大陆出口另增": len(extra),
            "其中补测且出口确认": len(additions),
            "其中补测 SS": sum(n["type"] == "ss" for n in additions),
            "其中补测 VMess": sum(n["type"] == "vmess" for n in additions),
        })
        if not nodes:
            raise RuntimeError("无法确认出口地区，保留上次订阅和快照")
        try:
            ordered, ratings, retry, details = quality.rank(
                nodes, self.previous, live, failed, self.fresh, self.community,
                self.state.get("quality", {}), delays, confirmed)
            snapshot = snapshot_content(ordered, quality=ratings, retry=retry)
            nodes = ordered
            self.report("质量评分（仅同地区排序，无淘汰线）", details)
        except Exception as exc:
            logger.warning("评分不可用（%s），按原顺序发布所有已验证节点", type(exc).__name__)
            snapshot = snapshot_content(nodes)
        self.shared["verified-nodes.json"] = {"content": snapshot}
        arrivals = {n["name"]: self.community.sources[node_identity(n)] for n in nodes
                    if node_identity(n) in self.community.sources}
        publish_profiles(nodes, self.group.targets, converter, self.username, self.gist_id, self.token,
                         shared=self.shared,
                         require_primary=True, recheck_rendered=True, recovered_names=recovered_names,
                         cn_routes=routes, arrivals=arrivals)
