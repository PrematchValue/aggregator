"""Fork-specific sources, verified history and publishing for process.py mode 0."""
from __future__ import annotations

import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

import clash
import subconverter
import utils
from config.models import NodeInput, ProcessConfig, SiteConfig, StorageItem
from crawl.helpers import naming_task
from discovery import collect_airport, parse_records
from extensions import community, mainland, mainland_sources, quality
from extensions.client_nodes import core_filter, normalize_nodes
from extensions.connection_check import recover_failed
from extensions.geo_labels import label_groups, label_verified_nodes
from extensions.node_dns import log_stage, mask_credentials
from extensions.profile_publish import SupplementNeeded, publish_profiles, shortages
from extensions.subscription_history import SubscriptionHistory
from extensions.verified_nodes import gist_files, merge_candidates, node_identity, nodes_from_files, snapshot_content
from logger import logger
from urlvalidator import isurl

GROUP = "refresh"
ROOT = Path(__file__).resolve().parents[2]
RECHECK_CUTOFF = 270 * 60
# Reserve the last 75 minutes of the 330-minute job for direct checks, GEO and publication.
MAINLAND_CUTOFF = 255 * 60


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
    def __init__(self, pc: ProcessConfig, threads: int, display: bool, *, started=None):
        self.started = time.monotonic() if started is None else started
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
                self.relay_pool[:0] = [dict(n, _relay_only=True) for n in core_filter(stripped, Counter(), candidates=True)]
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

    def run(self, candidates, converter, direct_check):
        # Apply upstream duplicate semantics before splitting paths. Label changes never
        # form part of node_identity, which also links history to the final profiles.
        candidates = clash.filter_proxies(list(candidates))["proxies"]
        candidates.sort(key=lambda n: (self.community.signal(n) is not True,
                                       node_identity(n) in self.community.sources))
        refill = mainland_sources.make_refill(self.relay_pool, self.options.get("mainland_refill", 48))
        cn = mainland.screen(self.relay_pool, candidates, self.started + MAINLAND_CUTOFF, refill=refill)
        self.exhausted = {node_identity(n): n for n in candidates if node_identity(n) in cn.exhausted}
        self.report("大陆跳板首测（任一入口通过即保留）", cn.stats)
        self.previous = [n for n in self.previous if node_identity(n) not in cn.excluded]
        countries = defaultdict(list)
        pending = []
        for n in candidates:
            key = node_identity(n)
            if route := cn.routes.get(key):
                countries[route.country].append(n)
            elif key not in cn.excluded:
                pending.append(n)
        domestic = label_groups(countries)
        missing = shortages(n["name"] for n in domestic)
        self.report("大陆首测数量缺口", missing)
        if not pending or not any(missing.values()):
            try:
                self._publish(domestic, cn, [], [], [], converter, gate=bool(pending))
                self.report("测速决策", {"大陆通过": len(domestic), "GitHub 直测": 0, "可补测候选": len(pending)})
                return
            except SupplementNeeded as exc:
                logger.info("客户端实际可用数量不足，补充 GitHub 测试（%s）", exc)

        self.report("测速决策", {"大陆通过": len(domestic), "交给 GitHub 补测": len(pending)})
        failed = []
        try:
            live = direct_check(pending, failed)
        except Exception as exc:
            if not domestic:
                raise
            logger.warning("GitHub 直测中断（%s），保留大陆已通过节点", type(exc).__name__)
            live, failed = [], []
        # Only explicit negative results get the alternative HTTPS test.
        failed.sort(key=lambda n: (node_identity(n) in self.community.sources, self.community.signal(n) is not True))
        recovered, checked = recover_failed(failed) if failed else ([], 0)
        self.report("首轮落选节点补测（GitHub 网络）", {
            "首轮通过": len(live), "首轮未通过": len(failed), "完成补测": checked,
            "补测未完成": len(failed) - checked, "补测通过": len(recovered),
            "合并通过": len(live) + len(recovered),
        })
        self._publish(domestic, cn, live, failed[:checked], recovered, converter, gate=False)

    def _publish(self, domestic, cn, live, failed, recovered, converter, *, gate):
        delays = {}
        for n in live:
            value = n.pop("delay", None)
            if type(value) is int and 0 < value <= 60000:
                delays[node_identity(n)] = value
        combined = live + recovered
        log_stage("连通性检测后", domestic + combined, logger.info)
        ordinary, geo = (label_verified_nodes(combined, num_threads=self.threads) if combined
                         else ([], {"unknown": 0}))
        recovered_ids = {node_identity(n) for n in recovered}
        # Never publish a confirmed return exit or store it as a pending historical node.
        cn_flags = {node_identity(n) for n in ordinary if n["name"].startswith("🇨🇳 ")}
        self.previous = [n for n in self.previous if node_identity(n) not in cn_flags]
        nodes = list(domestic)
        seen = set(cn.routes) | cn.excluded | cn_flags
        for n in ordinary:
            key = node_identity(n)
            if key not in seen:
                nodes.append(n)
                seen.add(key)
        self.report("连通与出口检测", {
            "大陆通过": len(domestic), "GitHub 连通通过": len(combined), "未知地区剔除": geo["unknown"],
            "回国出口隔离": len(cn_flags), "最终可用": len(nodes),
            "其中补测且出口确认": sum(node_identity(n) in recovered_ids for n in nodes),
        })
        if not nodes:
            raise RuntimeError("无法确认出口地区，保留上次订阅和快照")
        # No attempt or a partial relay sweep must not count as an independent failure.
        failures = {node_identity(n): n for n in failed}
        failures.update(self.exhausted)
        confirmed = set(cn.routes)
        cn_times = {key: round(route.seconds * 1000) for key, route in cn.routes.items()}
        ordered, ratings, retry, details = quality.rank(
            nodes, self.previous, live, list(failures.values()), self.fresh, self.community,
            self.state.get("quality", {}), delays, confirmed, cn_times=cn_times)
        self.report("质量评分（同地区大陆优先，无淘汰线）", details)
        # Temporary labels from each path may collide. Number the merged order once;
        # each client closes its own remaining gaps after protocol validation.
        counters = Counter()
        nodes = []
        for n in ordered:
            prefix = n["name"].rsplit(" ", 1)[0]
            counters[prefix] += 1
            nodes.append(dict(n, name=f"{prefix} {counters[prefix]:03d}"))
        self.shared["verified-nodes.json"] = {"content": snapshot_content(nodes, quality=ratings, retry=retry)}
        routes, arrivals, recovered_names = {}, {}, set()
        for n in nodes:
            key, name = node_identity(n), n["name"]
            if key in cn.routes:
                routes[name] = cn.routes[key]
            if key in self.community.sources:
                arrivals[name] = self.community.sources[key]
            if key in recovered_ids:
                recovered_names.add(name)
        publish_profiles(nodes, self.group.targets, converter, self.username, self.gist_id, self.token,
                         shared=self.shared, require_primary=True, recheck_rendered=True,
                         recovered_names=recovered_names, cn_routes=routes, arrivals=arrivals,
                         check_capacity=gate)
