export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/") {
      return new Response("Workers + R2 + D1/KV OK", { status: 200 });
    }
    if (url.pathname === "/kv") {
      await env.KV.put("hello", "kv-working");
      const v = await env.KV.get("hello");
      return new Response("KV: " + v);
    }
    if (url.pathname === "/d1") {
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, msg TEXT)").run();
      await env.DB.prepare("INSERT INTO t (msg) VALUES (?)").bind("d1-working").run();
      const row = await env.DB.prepare("SELECT msg FROM t LIMIT 1").first();
      return new Response("D1: " + (row ? row.msg : "null"));
    }
    if (url.pathname === "/r2") {
      await env.R2.put("hello.txt", "r2-working");
      const obj = await env.R2.get("hello.txt");
      const text = obj ? await obj.text() : "null";
      return new Response("R2: " + text);
    }
    return new Response("Not found", { status: 404 });
  },
};
