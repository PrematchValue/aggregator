"""Recover previous subscription lists and retain transient failures across Refresh runs."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import utils
from crawl.helpers import check_status
from extensions.verified_nodes import _file_content, _read_url, gist_files
from logger import logger

SOURCES = "subscribes.txt"
HEALTH = "subscription-health.json"
# Last good run before the incident, plus an earlier high-coverage snapshot.
# Only migration reads these revisions. Subsequent runs use the rolling source list.
ANCHORS = ("2026-12-15T18:17:00+08:00", "2026-12-11T09:00:00+08:00")


def _valid(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (parsed.scheme in {"https", "http"} and bool(parsed.hostname)
                and not parsed.username and not parsed.password and not re.search(r"\s", url)
                and not utils.is_suspicious_url(url))
    except ValueError:
        return False


def _links(files: dict) -> set[str]:
    if SOURCES not in files:
        return set()
    content = _file_content(files[SOURCES])
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if lines and not any(_valid(line) for line in lines):
        raise ValueError("订阅清单格式无效")
    return {line for line in lines if _valid(line)}


def _key(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()


def _versions(gist_id: str, token: str, wanted: set[str]) -> dict[str, str]:
    """Find the last revision before each target time. A run may make several Gist commits."""
    if not re.fullmatch(r"[0-9a-fA-F]+", gist_id):
        raise ValueError("Gist ID 无效")
    pending = {key: datetime.fromisoformat(key).astimezone(timezone.utc) for key in wanted}
    found = {}
    for page in range(1, 13):
        url = f"https://api.github.com/gists/{gist_id}/commits?per_page=100&page={page}"
        commits = json.loads(_read_url(url, token))
        if not isinstance(commits, list):
            raise ValueError("Gist 版本列表无效")
        for entry in commits:
            when = datetime.fromisoformat(entry["committed_at"].replace("Z", "+00:00"))
            sha = entry["version"]
            if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                raise ValueError("Gist 历史版本无效")
            for key, cutoff in pending.items():
                if key not in found and cutoff - timedelta(hours=24) <= when < cutoff:
                    found[key] = sha
        if len(found) == len(pending) or len(commits) < 100 or when < min(pending.values()) - timedelta(hours=24):
            return found
    raise ValueError("未能翻页至指定历史日期")


def _probe(url: str) -> tuple[bool, bool]:
    try:
        return check_status(url, retry=2, connectable=False, retry_not_found=True)
    except Exception:
        return False, False


@dataclass
class SubscriptionHistory:
    current: set[str]
    failures: dict[str, int]
    completed: set[str]
    max_fails: int
    recovered: set[str] = field(default_factory=set)
    expired: set[str] = field(default_factory=set)
    stats: Counter = field(default_factory=Counter)

    @classmethod
    def load(cls, files: dict, max_fails: int) -> SubscriptionHistory:
        raw = json.loads(_file_content(files[HEALTH])) if HEALTH in files else {
            "version": 1, "failures": {}, "completed": []
        }
        if (not isinstance(raw, dict) or raw.get("version") != 1
                or not isinstance(raw.get("failures"), dict)
                or not isinstance(raw.get("completed"), list)
                or not all(isinstance(x, str) for x in raw["completed"])
                or not all(type(n) is int and n > 0 for n in raw["failures"].values())):
            raise ValueError("订阅复检记录无法解析，保留现有文件")
        if HEALTH in files and SOURCES not in files:
            raise ValueError("缺少订阅清单，保留现有文件")
        return cls(_links(files), raw["failures"], set(raw["completed"]), max_fails)

    def recover(self, gist_id: str, token: str) -> None:
        pending = set(ANCHORS) - self.completed
        if not pending:
            return
        try:
            versions = _versions(gist_id, token, pending)
        except Exception as exc:
            logger.warning("历史版本暂不可读，下轮重试（%s）", type(exc).__name__)
            self.stats["历史待读取"] = len(pending)
            return
        for anchor in sorted(pending, reverse=True):
            try:
                if anchor in versions:
                    previous = gist_files(gist_id, token, versions[anchor])
                    if SOURCES not in previous:
                        raise ValueError("旧版本缺少订阅清单")
                    self.recovered.update(_links(previous) - self.current)
                else:
                    logger.warning("历史时间窗口内未找到版本：%s", anchor[:10])
                self.completed.add(anchor)
            except Exception as exc:
                logger.warning("历史清单 %s 暂不可读，下轮重试（%s）", anchor[:10], type(exc).__name__)
        self.stats["历史待读取"] = len(set(ANCHORS) - self.completed)
        self.stats["历史额外找回地址"] = len(self.recovered)

    def validate(self, configured: set[str], threads: int) -> list[str]:
        # Configured sources already have a task in process.py. Never fetch them twice.
        pending = sorted((self.current | self.recovered) - configured)
        masks = utils.multi_thread_run(func=_probe, tasks=pending, num_threads=max(1, min(threads, 8)))
        available = []
        for url, mask in zip(pending, masks):
            if mask and mask[1]:
                self.expired.add(url)
            elif mask and mask[0]:
                available.append(url)
        self.stats.update({"已有地址": len(self.current), "通过预检": len(available),
                           "明确失效": len(self.expired), "历史找回通过预检": len(self.recovered.intersection(available))})
        return available

    def finish(self, productive: set[str]) -> dict:
        """One strike per run, including URLs which validated but subsequently failed to parse."""
        active = {url for url in productive if _valid(url)}
        failures, retained = {}, set(active)
        for url in (self.current | self.recovered) - active - self.expired:
            key = _key(url)
            count = self.failures.get(key, 0) + 1
            if count <= self.max_fails:
                failures[key] = count
                retained.add(url)
            else:
                self.stats["超出复检次数"] += 1
        self.stats.update({"成功返回节点的地址": len(active), "历史找回有节点": len(active & self.recovered),
                           "暂存下轮复检": len(failures), "下轮订阅总数": len(retained)})
        # The existing source list stays internal to the workflow. No raw URL in diagnostics.
        meta = {"version": 1, "completed": sorted(self.completed), "failures": failures}
        return {SOURCES: {"content": "\n".join(sorted(retained)) or "# empty"},
                HEALTH: {"content": json.dumps(meta, separators=(",", ":"), sort_keys=True)}}
