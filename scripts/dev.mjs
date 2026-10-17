import { createServer } from "node:http";
import { createServer as createVite } from "vite";
import handler from "../api/index.mjs";
const vite = await createVite({
  server: { middlewareMode: true, hmr: false },
  appType: "spa",
});
createServer(async (req, res) => {
  if (req.url.startsWith("/api/")) {
    let raw = "";
    for await (const chunk of req) {
      raw += chunk;
      if (Buffer.byteLength(raw) > 96000) {
        res.writeHead(413).end();
        return;
      }
    }
    req.body = raw;
    res.status = (n) => {
      res.statusCode = n;
      return res;
    };
    res.json = (v) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(v));
    };
    await handler(req, res);
  } else vite.middlewares(req, res);
}).listen(4473, "127.0.0.1", () =>
  console.log("TLD preview: http://127.0.0.1:4473"),
);
