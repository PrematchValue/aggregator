const REPOSITORY = 'PrematchValue/aggregator';
const WORKFLOW = 'refresh.yaml';

const FOUR_HOURS = 4 * 60 * 60 * 1000;
const SIX_HOURS = 6 * 60 * 60 * 1000;

const ACTIVE = new Set([
  'queued',
  'pending',
  'waiting',
  'requested',
  'in_progress'
]);

async function github(token, path, options = {}) {
  const response = await fetch(
    `https://api.github.com/repos/${REPOSITORY}${path}`,
    {
      ...options,
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'aggregator-cloudflare-watchdog',
        ...(options.headers || {}),
      },
    }
  );

  if (!response.ok) {
    throw new Error(
      `GitHub API HTTP ${response.status} (${path.split('?')[0]})`
    );
  }

  return response.status === 204
    ? null
    : response.json();
}

async function checkRefresh(token) {
  const now = Date.now();

  const data = await github(
    token,
    `/actions/workflows/${WORKFLOW}/runs?branch=main&per_page=100`
  );

  if (!Array.isArray(data?.workflow_runs)) {
    throw new Error('无法确认 GitHub Refresh 运行列表');
  }

  const runs = data.workflow_runs
    .filter(run =>
      run?.head_branch === 'main' &&
      ['schedule', 'workflow_dispatch', 'push'].includes(run.event) &&
      Number.isFinite(Date.parse(run.created_at)) &&
      Date.parse(run.created_at) <= now
    )
    .sort(
      (a, b) =>
        Date.parse(b.created_at) - Date.parse(a.created_at)
    );

  // 已排队或运行中的 Refresh，不重复启动。
  for (const run of runs) {
    const age = now - Date.parse(run.created_at);

    if (ACTIVE.has(run.status) && age < SIX_HOURS) {
      return `跳过：Refresh #${run.id} 正在运行或排队`;
    }
  }

  // 检查近期运行记录。
  // 与 GitHub 备用门限一致，按开始时间归属时段。运行中的任务已在上面保护。
  const recent = runs.filter(run => now - Date.parse(run.created_at) <= FOUR_HOURS);

  for (const run of recent) {
    if (ACTIVE.has(run.status)) {
      return `跳过：Refresh #${run.id} 状态未结束`;
    }

    if (run.status !== 'completed') {
      return `跳过：Refresh #${run.id} 状态不明确`;
    }

    const result = await github(
      token,
      `/actions/runs/${run.id}/jobs?per_page=100`
    );

    if (
      !Array.isArray(result?.jobs) ||
      result.jobs.length === 0
    ) {
      throw new Error(
        `Refresh #${run.id} 无法获取任务详情`
      );
    }

    const process = result.jobs.filter(
      job =>
        job.name === 'process' ||
        job.name?.endsWith(' / process')
    );

    if (process.length === 0) {
      throw new Error(
        `Refresh #${run.id} 没有 process 任务记录`
      );
    }

    const conclusion =
      process[process.length - 1].conclusion;

    if (conclusion === 'success') {
      return `跳过：Refresh #${run.id} 已完成实际采集`;
    }

    if (conclusion === 'skipped') {
      continue;
    }

    if (
      ['failure', 'cancelled', 'timed_out']
        .includes(conclusion)
    ) {
      return await dispatch(
        token,
        `Refresh #${run.id} 采集失败`
      );
    }

    return `跳过：Refresh #${run.id} 采集状态不明确`;
  }

  return dispatch(
    token,
    '近 4 小时未发现成功执行的采集'
  );
}

async function dispatch(token, reason) {
  await github(
    token,
    `/actions/workflows/${WORKFLOW}/dispatches`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        ref: 'main',
        inputs: {
          backup_slot: new Date().toISOString()
        }
      }),
    }
  );

  return `已请求 GitHub 补跑：${reason}`;
}

export default {
  // 公开网页请求不会触发 GitHub 补跑。
  async fetch() {
    return new Response(
      '此 Worker 仅由 Cloudflare Cron 自动检查 GitHub Refresh。',
      {
        headers: {
          'content-type': 'text/plain; charset=utf-8'
        }
      }
    );
  },

  // Cloudflare 定时触发入口。
  async scheduled(_event, env) {
    if (!env.GITHUB_TOKEN) {
      throw new Error(
        '未配置加密变量 GITHUB_TOKEN'
      );
    }

    const message = await checkRefresh(
      env.GITHUB_TOKEN
    );

    console.log(`备用检查：${message}`);
  },
};
