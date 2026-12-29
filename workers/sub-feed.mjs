const formats = {
  "clash.yaml": "text/yaml",
  "clash-smart.yaml": "text/yaml",
  "v2ray.txt": "text/plain",
  "singbox.json": "application/json",
  "surge.conf": "text/plain",
  "surge-proxy.conf": "text/plain",
  "surge-node-dns.sgmodule": "text/plain"
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const file = url.pathname.slice(1);

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    if (!Object.hasOwn(formats, file)) {
      return new Response("Not Found", { status: 404 });
    }

    try {
      if (!/^https:\/\/gist\.githubusercontent\.com\/[\w-]+\/[a-f0-9]+\/raw\/$/.test(env.GIST_ROOT)) {
        throw new Error("Gist origin unavailable");
      }
      const response = await fetch(env.GIST_ROOT + file, {
        redirect: "follow",
        cf: { cacheTtl: 0 }
      });

      if (!response.ok || request.method === "HEAD") {
        await response.body?.cancel().catch(() => {});
      }
      if (!response.ok) {
        return new Response("Subscription unavailable", { status: 502 });
      }

      let body = request.method === "HEAD" ? null : response.body;
      if (file === "surge.conf" && body) {
        // Keep managed refreshes on this delivery host. Do not forward query strings,
        // credentials, the upstream Gist URL or a different profile's path.
        const profile = await response.text();
        const header = /^#!MANAGED-CONFIG[ \t]+\S+([^\r\n]*)/;
        if (!header.test(profile) || (profile.match(/^#!MANAGED-CONFIG/gm) || []).length !== 1) {
          return new Response("Subscription unavailable", {status: 502});
        }
        body = profile.replace(header, (_, options) =>
          `#!MANAGED-CONFIG https://${url.host}/surge.conf${options}`);
      }
      return new Response(
        body,
        {
          status: 200,
          headers: {
            "Content-Type": formats[file] + "; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
          }
        }
      );
    } catch {
      return new Response("Subscription unavailable", { status: 502 });
    }
  }
};
