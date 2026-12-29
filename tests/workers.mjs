import assert from "node:assert/strict";
import feed from "../workers/sub-feed.mjs";
import watchdog from "../workers/aggregator-refresh-watchdog.mjs";

const env = { GIST_ROOT: "https://gist.githubusercontent.com/fixture/abc123/raw/" };
let calls = [];
const ask = (path, method = "GET") =>
  feed.fetch(new Request("https://fixture.example/" + path, {method}), env);
globalThis.fetch = async (url, init) => {
  calls.push(url);
  assert.equal(init.cf.cacheTtl, 0);
  const body = url.endsWith("/surge.conf")
    ? `#!MANAGED-CONFIG ${env.GIST_ROOT}surge.conf interval=86400 strict=true\r\n[Proxy]\n测试`
    : "test data";
  return new Response(body);
};
for (const path of ["clash.yaml", "clash-smart.yaml", "v2ray.txt",
                    "singbox.json", "surge.conf", "surge-proxy.conf", "surge-node-dns.sgmodule"]) {
  for (const method of ["GET", "HEAD"]) {
    const res = await ask(path + "?update=1", method);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const expected = path === "surge.conf"
      ? "#!MANAGED-CONFIG https://fixture.example/surge.conf interval=86400 strict=true\r\n[Proxy]\n测试"
      : "test data";
    assert.equal(await res.text(), method === "HEAD" ? "" : expected);
    assert.equal(calls.at(-1), env.GIST_ROOT + path);
  }
}
for (const path of ["", "flclash-smart.yaml", "constructor", "verified-nodes.json", "history", "abc/../unknown"]) {
  assert.equal((await ask(path)).status, 404);
}
assert.equal((await ask("clash.yaml", "POST")).status, 405);
assert.equal(calls.length, 14);
for (const invalid of ["", "[Proxy]\n", "#!MANAGED-CONFIG https://a\n#!MANAGED-CONFIG https://b\n"]) {
  globalThis.fetch = async () => new Response(invalid);
  assert.equal((await ask("surge.conf")).status, 502);
}
globalThis.fetch = async () => new Response("unavailable", {status: 404});
assert.equal((await ask("surge.conf")).status, 502);
globalThis.fetch = async () => { throw new Error("offline"); };
assert.equal((await ask("clash.yaml")).status, 502);

const run = (id, event, status, minutes) => ({
  id, event, status, head_branch: "main", created_at: new Date(Date.now() - minutes * 60000).toISOString()
});
async function check(runs, conclusions, expected) {
  let sent = 0;
  globalThis.fetch = async (url, opts) => {
    assert.ok(url.startsWith("https://api.github.com/repos/PrematchValue/aggregator/actions/"));
    assert.equal(opts.headers.Authorization, "Bearer example");
    if (url.endsWith("/dispatches")) {
      assert.equal(opts.method, "POST");
      const {ref, inputs} = JSON.parse(opts.body);
      assert.equal(ref, "main");
      assert.ok(Date.parse(inputs.backup_slot));
      sent++;
      return new Response(null, {status: 204});
    }
    if (url.includes("/runs?")) return Response.json({workflow_runs: runs});
    const id = url.match(/\/runs\/(\d+)\/jobs/)[1];
    assert.ok(id in conclusions);
    return Response.json({jobs: [{name: "process", conclusion: conclusions[id]}]});
  };
  await watchdog.scheduled({}, {GITHUB_TOKEN: "example"});
  assert.equal(sent, expected);
}
const done = run(1, "push", "completed", 140);
const skip = run(2, "workflow_dispatch", "completed", 10);
await check([run(3, "push", "in_progress", 125)], {}, 0);
await check([skip, done], {1:"success", 2:"skipped"}, 0);
await check([skip, done], {1:"failure", 2:"skipped"}, 1);
await check([skip], {2:"skipped"}, 1);
await check([run(4, "schedule", "completed", 260)], {}, 1);
await check([run(5, "workflow_dispatch", "queued", 6)], {}, 0);
await check([], {}, 1);
globalThis.fetch = async () => { throw new Error("offline"); };
assert.equal((await watchdog.fetch()).status, 200);
await assert.rejects(watchdog.scheduled({}, {GITHUB_TOKEN:"example"}));
