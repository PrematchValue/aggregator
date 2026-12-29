"""Shared client formatting and independent Gist publication after validation."""
from __future__ import annotations

import os
import shutil
import sys
from collections import Counter
from pathlib import Path

import yaml

import clash
import push
import subconverter
import utils
from config.models import StorageItem
from extensions.client_nodes import check_clash
from extensions.geo_labels import continuous_names
from extensions.profile_layout import region_of
from extensions.surge_provider import check_surge
from extensions.node_dns import log_stage
from logger import logger

PATH = str(Path(__file__).resolve().parents[2])
DATA_BASE = os.path.join(PATH, "data")


MINIMUMS = {"总数": 100, "香港节点": 5, "台湾节点": 2, "日本节点": 5, "狮城节点": 5, "美国节点": 10}


class SupplementNeeded(Exception):
    """Client-specific filtering left too few nodes. Nothing has been uploaded yet."""


def shortages(names):
    counts = Counter(map(region_of, names))
    counts["总数"] = sum(counts.values())
    return {key: max(0, minimum - counts[key]) for key, minimum in MINIMUMS.items()}


def _final_labels(profile, target, sources):
    """Apply the validated client subset in source rank order before groups and DNS."""
    from extensions.node_dns import _replace_root_block
    from extensions.surge_provider import POLICY_RE, SECTION_RE

    if target == "clash":
        doc = yaml.safe_load(profile)
        key = "proxies" if "proxies" in doc else "Proxy"
        rows = doc[key]
        names = [n["name"] for n in rows]
    else:
        lines = profile.splitlines(keepends=True)
        inside, slots, names = False, [], []
        for i, line in enumerate(lines):
            if heading := SECTION_RE.fullmatch(line.strip()):
                inside = heading[1].strip().lower() == "proxy"
            elif inside and (match := POLICY_RE.fullmatch(line.strip())):
                names.append(match[1].strip())
                slots.append(i)
    present = set(names)
    kept = [n for n in sources if n["name"] in present]
    if len(names) != len(present) or len(kept) != len(names):
        raise ValueError("转换后的节点与原始节点名称不一一对应")
    labels = continuous_names(n["name"] for n in kept)
    if names != list(labels.values()) or any(k != v for k, v in labels.items()):
        if target == "clash":
            by_name = dict(zip(names, rows, strict=True))
            profile = _replace_root_block(profile, key, [dict(by_name[n], name=v) for n, v in labels.items()])
        else:
            by_name = {n: lines[i].split("=", 1)[1].rstrip("\r\n") for n, i in zip(names, slots, strict=True)}
            for i, (n, v) in zip(slots, labels.items(), strict=True):
                lines[i] = f"{v} ={by_name[n]}\n"
            profile = "".join(lines)
    return profile, [dict(n, name=labels[n["name"]]) for n in kept]


def publish_profiles(nodes, formats, subconverter_bin, username, gist_id, access_token, *,
                     shared=None, geo_rename=True, list_only_profile=False,
                     ignore_default_filters=False, require_primary=False,
                     recheck_rendered=False, recovered_names=frozenset(), cn_routes=None, arrivals=None,
                     check_capacity=False):
    """Keep one conversion path for the full workflow and upstream CLI."""
    from extensions.node_dns import clean_nodes, mappings
    if any(n.get("_relay_only") or n.get("dialer-proxy") for n in nodes):
        raise ValueError("检测到临时复测链路，保留原订阅")
    log_stage("出口地区确认后", nodes, logger.info)
    logger.info(f"节点专用 DNS：保留 {len(mappings(nodes))} 个节点服务器域名映射")
    data = {"proxies": clean_nodes(nodes)}
    source = "proxies.yaml"
    generate_conf = os.path.join(PATH, "subconverter", "generate.ini")

    # 如果文件夹不存在则创建
    os.makedirs(DATA_BASE, exist_ok=True)

    supplier = os.path.join(PATH, "subconverter", source)
    if os.path.exists(supplier) and os.path.isfile(supplier):
        os.remove(supplier)

    with open(supplier, "w+", encoding="utf8") as f:
        yaml.add_representer(clash.QuotedStr, clash.quoted_scalar)
        yaml.dump(data, f, allow_unicode=True)
        # Use the exact converter input with plain, YAML-safe scalar types.
        f.seek(0)
        source_nodes = yaml.safe_load(f)["proxies"]

    subconverter.clear_conf(generate_conf)

    targets, records = [], {}
    for target in formats:
        target = utils.trim(target).lower()
        convert_name = f'convert_{target.replace("&", "_").replace("=", "_")}'

        filename = subconverter.get_filename(target=target)
        list_only = False if target == "v2ray" or target == "mixed" or "ss" in target else list_only_profile
        targets.append((convert_name, filename, target, list_only, ignore_default_filters))

    # Conversion and validation are independent for each target. A broken
    # sing-box output must never prevent a valid Clash/Surge/V2Ray publication.
    failed_targets = {}
    clients = {}
    for t in targets:
        target_name = t[2]
        filepath = os.path.join(DATA_BASE, t[1])
        try:
            # Never consume a stale output left by an earlier conversion.
            Path(PATH, "subconverter", t[1]).unlink(missing_ok=True)
            success = subconverter.generate_conf(
                generate_conf, t[0], source, t[1], t[2],
                None if geo_rename else True, t[3], t[4]
            )
            if not success:
                raise ValueError("无法生成 SubConverter 参数")
            if not subconverter.convert(binname=subconverter_bin, artifact=t[0]):
                raise ValueError("SubConverter 转换失败")
            shutil.move(os.path.join(PATH, "subconverter", t[1]), filepath)

            if target_name in ("clash", "surge"):
                from profile_layout import apply_profile_layout
                with open(filepath, encoding="utf-8") as rendered:
                    profile = rendered.read()
                # Validate each platform independently before constructing groups or DNS references.
                stats = Counter()
                if target_name == "surge":
                    profile = check_surge(profile, stats, source_nodes=source_nodes, recovered_names=recovered_names,
                                          cn_names=set(cn_routes or ()),
                                          arrivals=arrivals,
                                          dedicated_names={name for name, route in (cn_routes or {}).items()
                                                           if route.relay.node.get("_relay_only")})
                else:
                    profile = check_clash(profile, stats, verified=source_nodes if recheck_rendered else None,
                                          recovered_names=recovered_names, cn_routes=cn_routes, arrivals=arrivals)
                audit = (f"{target_name} 节点格式检查：字段修正={stats['字段修正']}，"
                         f"字段异常剔除={stats['字段异常剔除']}，内核解析剔除={stats['内核解析剔除']}，"
                         f"保留={stats['保留']}")
                if target_name == "surge":
                    audit += f"，VMess SNI 补回={stats['VMess SNI 补回']}，SS 加密方式异常={stats['SS 加密方式异常']}"
                elif recheck_rendered:
                    audit += (f"，首测通过={stats['首测通过']}，复测通过={stats['复测通过']}，"
                              f"原参数恢复={stats['原参数恢复']}，本轮未收录={stats['本轮未收录']}")
                if recheck_rendered:
                    audit += (f"，其中补测收录={stats['补测收录']}，大陆首测收录={stats['大陆收录']}，"
                              f"其中专用源收录={stats['专用源收录']}")
                    audit += f"，FreeNodes 新增收录={stats['FreeNodes']}，AutoMerge 新增收录={stats['AutoMerge']}"
                logger.info(audit)
                if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
                    with open(summary_path, "a", encoding="utf-8") as summary:
                        summary.write(f"\n- {audit}\n")
                client_nodes = nodes
                if recheck_rendered:
                    profile, client_nodes = _final_labels(profile, target_name, nodes)
                clients[target_name] = client_nodes
                updated = apply_profile_layout(profile, target_name)
                if target_name == 'clash':
                    document = yaml.safe_load(updated)
                    if not document.get('rules') and not document.get('Rule'):
                        raise ValueError('Clash rule list missing')
                    if document.get('rule-providers'):
                        raise ValueError('Clash Mi fallback must not use external providers')
                # Clash Mi: keep the former SubConverter inline routing output.
                # This avoids 20+ remote rule providers on the first client start.
                if target_name == 'surge':
                    from external_rule_sets import externalize_surge
                    updated = externalize_surge(updated)
                    from extensions.node_dns import apply_surge_profile
                    updated = apply_surge_profile(updated, client_nodes)
                    from extensions.node_dns import log_profile
                    log_profile("Surge", updated, client_nodes, logger.info)
                elif target_name == 'clash':
                    from extensions.node_dns import apply_clash_profile, log_profile
                    updated = apply_clash_profile(updated, client_nodes)
                    log_profile("Clash", updated, client_nodes, logger.info)
                with open(filepath, "w", encoding="utf-8") as rendered:
                    rendered.write(updated)

            if target_name == "singbox":
                from singbox_layout import apply_singbox_layout
                with open(filepath, encoding="utf-8") as source_file:
                    profile = source_file.read()
                updated = apply_singbox_layout(profile)
                from external_rule_sets import externalize_singbox
                updated = externalize_singbox(updated)
                with open(filepath, "w", encoding="utf-8") as output_file:
                    output_file.write(updated)

            if target_name == "surge" and username and gist_id:
                from surge_provider import fix_managed_gist_url
                with open(filepath, encoding="utf-8") as source_file:
                    profile = source_file.read()
                profile = fix_managed_gist_url(profile, username, gist_id)
                with open(filepath, "w", encoding="utf-8") as output_file:
                    output_file.write(profile)

            if not os.path.getsize(filepath):
                raise ValueError("转换输出为空")
            records[t[1]] = filepath
            logger.info(f"{target_name} 转换与校验成功")
        except Exception as exc:
            failed_targets[target_name] = type(exc).__name__
            records.pop(t[1], None)
            logger.error(f"{target_name} 处理失败，保留该平台旧订阅：{failed_targets[target_name]}")
            continue

    subconverter.clear_conf(generate_conf)

    # Output-only Smart derivatives: reuse the fully rendered standard Clash.
    # Each derivative has its own failure boundary and Gist publication group.
    if "clash.yaml" in records:
        from extensions.smart_profiles import SMART_OUTPUTS, derive_smart_profile
        for smart_target, smart_filename in SMART_OUTPUTS:
            try:
                with open(records["clash.yaml"], encoding="utf-8") as handle:
                    standard_clash = handle.read()
                smart_profile = derive_smart_profile(standard_clash, smart_target)
                smart_path = os.path.join(DATA_BASE, smart_filename)
                with open(smart_path, "w", encoding="utf-8") as handle:
                    handle.write(smart_profile)
                records[smart_filename] = smart_path
                logger.info(f"{smart_target} 派生与校验成功")
            except Exception as exc:
                records.pop(smart_filename, None)
                failed_targets[smart_target] = type(exc).__name__
                logger.error(f"{smart_target} 生成失败，保留旧订阅：{failed_targets[smart_target]}")

    # Minimal output extension: preserve a pure proxy policy-path alongside
    # upstream's normal Surge profile. No independent conversion engine.
    if 'surge.conf' in records:
        from surge_provider import proxy_lines_only
        try:
            from extensions.node_dns import surge_dns_module
            with open(records['surge.conf'], 'r', encoding='utf-8') as surge_source:
                full_surge = surge_source.read()
            provider_content = proxy_lines_only(full_surge)
            module_path = os.path.join(DATA_BASE, 'surge-node-dns.sgmodule')
            with open(module_path, 'w', encoding='utf-8') as module_file:
                module_file.write(surge_dns_module(full_surge, clients["surge"]))
            provider_path = os.path.join(DATA_BASE, 'surge-proxy.conf')
            with open(provider_path, 'w', encoding='utf-8') as provider_file:
                provider_file.write(provider_content)
            records['surge-proxy.conf'] = provider_path
            records['surge-node-dns.sgmodule'] = module_path
            logger.info('Surge 外部代理节点列表已生成：surge-proxy.conf')
        except (OSError, ValueError):
            # Keep the last two published Surge artifacts unchanged together.
            records.pop('surge.conf', None)
            failed_targets['surge'] = 'Surge 外部节点列表生成失败'
            logger.warning('Surge 外部代理节点列表生成失败；本轮跳过 Surge 两份文件')

    if check_capacity:
        for client, file in (("clash", "clash.yaml"), ("surge", "surge.conf")):
            kept = clients.get(client, []) if file in records else []
            missing = shortages(n["name"] for n in kept)
            if any(missing.values()):
                Path(supplier).unlink(missing_ok=True)
                raise SupplementNeeded(f"{client} 还缺 {missing}")
    if len(records) > 0:
        os.remove(supplier)
    else:
        logger.error(f"all targets convert failed, you can view the temporary file: {supplier}")
        sys.exit(1)

    logger.info(f"found {len(nodes)} proxies, save it to {list(records.values())}")

    # Only independently validated targets are eligible for Gist updates.
    # One PATCH per platform; Surge complete profile and pure proxy list are
    # published together. Files absent from the PATCH retain their old version.
    from output_publish import publication_groups
    groups = publication_groups(targets, records)
    published_targets = []
    if gist_id and access_token:
        push_client = push.PushToGist(token=access_token)
        shared = dict(shared or {})
        for target_name, filenames in groups:
            try:
                files = {}
                for filename in filenames:
                    with open(records[filename], "r", encoding="utf-8") as handle:
                        content = utils.trim(handle.read())
                    if not content:
                        raise ValueError(f"空的输出文件：{filename}")
                    files[filename] = {"content": content, "filename": filename}
                # Publish shared node history once, with the first successful
                # target. If that PATCH fails, retry with the next target.
                files.update(shared)
                item = StorageItem(gist_id=gist_id, filename=filenames[0])
                success = push_client.push_to(
                    content="", item=item, payload={"files": files}, group=target_name
                )
                if not success:
                    raise ValueError("Gist PATCH 失败")
                shared = {}
                published_targets.append(target_name)
                logger.info(f"{target_name} Gist 发布成功")
            except Exception as exc:
                failed_targets[target_name] = type(exc).__name__
                logger.error(f"{target_name} 发布失败，该平台保留旧版：{failed_targets[target_name]}")
        if not published_targets:
            logger.error("全部平台发布失败，旧订阅未被本轮成功更新")
            sys.exit(1)
    else:
        published_targets = [name for name, _ in groups]

    state = "部分成功" if failed_targets else "全部成功"
    logger.info(f"本轮平台更新：{state}；成功={','.join(published_targets) or '无'}；"
                f"失败={','.join(failed_targets) or '无'}")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as summary:
            summary.write(f"\n### Refresh 平台转换与发布：{state}\n")
            summary.write(f"- 成功平台：{', '.join(published_targets) or '无'}\n")
            summary.write(f"- 失败平台（旧版保留）：{', '.join(failed_targets) or '无'}\n")

    if require_primary and not {"clash", "clash-smart", "surge"}.issubset(published_targets):
        raise RuntimeError("主要订阅有未更新的平台，请检查各平台发布结果")
