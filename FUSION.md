# Aggregator 融合版

仓库和发布路径保持不变。生产入口是 [Refresh](.github/workflows/refresh.yaml)，参数保存在 [refresh.json](subscribe/extensions/refresh.json)。运行摘要只记录计数，避免把订阅地址、登录信息和节点地址写入日志。

## 从哪里看效果

在 [Refresh 运行记录](https://github.com/PrematchValue/aggregator/actions/workflows/refresh.yaml) 打开最近一次实际执行了 `process` 的任务，依次看下面四项。

| 摘要 | 可以看出什么 |
| --- | --- |
| 外部来源及国内探针 | 原始条目、去重后新增候选、可达、未通和缺少有效观测分别计数 |
| GitHub 首测与补测 | 首轮通过、首轮落选、完成补测、补测通过、地区确认后收录和未测完的数量 |
| 质量评分 | 通过出口验证数、历史重试恢复数、可比较的跨轮延迟数 |
| 客户端检查与发布 | Clash 和 Surge 各自保留了多少新增节点，对应平台发布成功后才算实际更新 |

计数按节点配置统计。国内 TCP 记录按入口地址和端口匹配，多个账号可能共用一条记录。公开数据取自 [AutoMerge 的 Globalping 检查](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized/blob/main/core/globalping.py)。国内测点不代表所有运营商。TCP 成功也不能证明认证、转发和家宽可用性。

## 采集与复测

- 原始订阅、目录、自定义清单和历史节点先合并。旧配置和专用 DNS 保留优先权。
- [FreeNodes](https://github.com/Barabama/FreeNodes) 每轮最多补 512 个新候选。[AutoMerge](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized) 优先使用 verified，再补 global，每轮合计最多 320 个。剩余的普通候选按四小时轮换。上限只适用于本轮新来源，已验证历史不受限。
- 只读取固定地址的公开数据。每个文件独立检查，忽略远端路由、规则和脚本。上游异常时继续原流程。在 `community` 中将某个项目的数值设为 0 可暂停该项增量采集。
- `china_probe` 只读 data 分支的公开探针缓存，不上传本项目节点。可达记录最长 12 小时，未通记录最长 24 小时。超时、数据缺失和不适用 TCP 的协议按未知处理。未通和未知均不扣分。

### GitHub 直测与补测

1. 新旧节点合并、清理配置并去重后，全部进入 GitHub 运行器的原生连通性检测。每次只连接待测节点。公开探针仅用于补充参考，任何来源都不能免测。
2. 只对首轮明确未通过的节点更换 HTTPS 目标补测。已经通过的节点直接保留，补测异常时仍可继续处理已完成的结果。
3. 合并首测和补测通过的节点，确认实际出口地区。回国节点和无法确认地区的结果不发布。整轮无可用结果时保留原订阅和快照。
4. Clash 转换后逐一复测，转换导致失败时可复测原始参数。Smart 复用同一份校验结果。Surge 校验协议、地址与配置字段，保留 VMess 的 SNI 修正。

## 评分和历史

每个节点按完整连接参数识别。同一地区按最近六轮的质量分从高到低排列。香港、台湾、日本、狮城、美国依次排在其他地区之前。客户端校验后再按地区从 001 连续编号，Clash 和 Smart 共用一份，Surge 整份与纯节点共用一份。编号随质量和平台可用节点变化。评分不设置淘汰线。

| 信号 | 权重 |
| --- | ---: |
| 近期通过率 | 40 |
| 本轮首测通过 | 10 |
| GitHub 首测延迟 | 20 |
| 跨轮延迟稳定性 | 10 |
| 来源近期通过率 | 8 |
| 国内 TCP 可达 | 4 |

六项权重合计 92，按比例换算成百分制。延迟只使用 GitHub 首测记录。缺样本时对应项取中间分。跨轮变化不能代表家宽的实时抖动。上轮验证过、本轮没有通过的节点可再参加两轮复测。没有独立测得失败的节点不消耗机会。它们存放在 `verified-nodes.json` 的独立重试区，通过验证后才能重新进入客户端。全轮无有效结果时保留上次发布。

## 发布与定时维护

[订阅转发](workers/sub-feed.mjs) 使用加密变量 `GIST_ROOT`。只开放下表中的文件，支持 GET、HEAD，并禁用缓存。旧版 FlClash Smart 地址已关闭，无重定向。正式 Smart 使用 `clash-smart.yaml`。Cloudflare 下发的 Surge 完整配置将托管更新地址设为当前订阅域名的 HTTPS 路径，保留 interval 和 strict 参数。直接从 Gist 下载的原始配置仍使用 Gist。

| 客户端 | 文件 |
| --- | --- |
| Clash | `clash.yaml`、`clash-smart.yaml` |
| Surge | `surge.conf`、`surge-proxy.conf`、`surge-node-dns.sgmodule` |
| 其他格式 | `v2ray.txt`、`singbox.json` |

各平台独立更新，同一次 Surge 发布包含三份文件。单个平台的转换或写入失败会保留该平台原文件。不要将 Gist 实际地址、令牌和客户端订阅内容提交到仓库。

| 任务 | 北京时间计划 | 处理方式 |
| --- | --- | --- |
| Refresh | 每天 00:17 起每 4 小时 | 核对实际采集任务，手动触发不受普通定时去重限制 |
| [Cloudflare 备用检查](workers/aggregator-refresh-watchdog.mjs) | 每天 02:17 起每 4 小时 | 计入 push、定时和手动触发，识别跳过的任务，按需补跑。GitHub 排队后再核对一次 |
| [规则快照](.github/workflows/rules-update.yaml) | 每天 10:13 | 逐源验证，失败保留旧版，测试通过并确认主分支未变才推送 |
| [上游检查](.github/workflows/collect.yaml) | 每周一 08:00 | 保护扩展、规则和模板，核心冲突、工作流变化或测试失败时保留现状 |

计划时间可能受平台排队影响。两个 Worker 的仓库副本供审查和回归测试，发布到 Cloudflare 时需保留现有域名、定时器及加密绑定。GitHub 提交不会自动覆盖线上 Worker。备用检查只允许定时入口调用，公开访问不会触发采集。

上游在 2026 年 12 月重写了历史。核对旧版 `7b8790e51` 和新版 `76ba8c430` 的共同源码后，本分支选择性合并至 `66809591d`，保留现有内核、转换器、规则和发布流程。采纳并发转换修复，移除旧独立检测脚本，未引入新存储后端、替代解析器或运行时下载器。
