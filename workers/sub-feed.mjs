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

      return new Response(
        request.method === "HEAD" ? null : response.body,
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
