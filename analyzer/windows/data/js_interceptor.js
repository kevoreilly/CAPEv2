// CAPE js_console interceptor.
//
// modules/auxiliary/js_console.py writes a copy of this file, with the CONFIG placeholder
// below replaced by the task's settings, and has every Node.js, Bun and Deno process load it
// before the sample: NODE_OPTIONS=--require, BUN_OPTIONS=--preload, and deno run --preload.
// Each process writes JSON lines to its own log file in CONFIG.logDir.
//
// The interceptor must never stop the sample: anything that throws while it sets up just
// leaves the remaining hooks out. The syntax stays within ES2018, because NODE_OPTIONS also
// reaches old node.exe copies that a sample may bring along.
try {
  (() => {
    const CONFIG = Object.assign(
      {
        logDir: "",                      // per-process logs and buffer files go here
        interceptorPath: "",             // this file's path; a deno started by the sample gets it as --preload
        timerMaxMs: 1000,                // setTimeout/setInterval delays above this are cut to it; 0 = off
        evalHook: false,                 // log eval() strings and save the source of dynamic code (turns direct eval into indirect eval)
        tcpCapture: true,                // log net/tls payloads; large or binary streams go to files
        bodyMaxChars: 4096,              // longest body or message text kept in one event
        bufferMaxBytes: 64 * 1024 * 1024, // TCP and WebSocket payload bytes saved per process
        logMaxBytes: 16 * 1024 * 1024,   // log bytes written per process
      },
      /*@CONFIG@*/ {}
    );

    // A Deno process without read, write and env permission (a sample's restricted child that got
    // this file through NODE_OPTIONS) would stop at a permission prompt, or fail, as soon as the
    // interceptor touched its log or the environment. Such a process is left alone; querySync
    // never prompts.
    if (typeof Deno !== "undefined" && Deno.permissions && typeof Deno.permissions.querySync === "function") {
      const granted = (name) => Deno.permissions.querySync({ name }).state === "granted";
      if (!(granted("read") && granted("write") && granted("env"))) return;
    }

    // Deno runs preload scripts as ES modules, where require() doesn't exist; Node and Bun
    // provide it. process.getBuiltinModule() returns the same builtin objects in all three.
    const requireBuiltin =
      typeof require === "function"
        ? require
        : (id) => {
            const mod = process.getBuiltinModule(id);
            if (!mod) throw new Error(`no builtin module ${id}`);
            return mod;
          };

    const fs = requireBuiltin("fs");
    const os = requireBuiltin("os");
    const path = requireBuiltin("path");
    const zlib = requireBuiltin("zlib");
    const { Buffer } = requireBuiltin("buffer"); // not a global in every Deno context

    // Node's module loader thread, which module.register() starts, runs preloads too. It is the
    // only worker without a parentPort; a sample's worker always has one, whatever its options.
    const workerThreads = safeCall(() => requireBuiltin("worker_threads"), null);
    if (workerThreads && !workerThreads.isMainThread && workerThreads.parentPort === null && typeof Deno === "undefined" && typeof Bun === "undefined") return;

    // The interceptor's own writes go through these, captured before the fs hooks go in.
    const appendFileSync = fs.appendFileSync;
    const mkdirSync = fs.mkdirSync;

    const MAX_INLINE_BYTES = 4096; // small text TCP payloads log inline; larger or binary go to a file
    const RAW_BODY_MAX = 1024 * 1024; // HTTP body bytes collected for a preview
    const DECODE_MAX = 8 * 1024 * 1024; // decompressed-size ceiling, so a gzip bomb can't exhaust memory

    // Hooked functions should look native: Function.prototype.toString reports the original's
    // source for every wrapper, itself included. Hooked objects are tracked here rather than
    // with marker properties, which a sample could enumerate.
    const originals = new WeakMap();
    const hooked = new WeakSet();
    const nativeToString = Function.prototype.toString;
    const maskedToString = {
      toString() {
        return nativeToString.call(originals.get(this) || this);
      },
    }.toString;
    originals.set(maskedToString, nativeToString);
    Function.prototype.toString = maskedToString;

    // util.promisify() uses this instead of the function when it is set.
    const PROMISIFY_CUSTOM = Symbol.for("nodejs.util.promisify.custom");

    function disguise(wrapper, original, skipKey) {
      if (typeof wrapper !== "function" || typeof original !== "function") return wrapper;
      originals.set(wrapper, original);
      // Copy the original's own properties: name and length, and the symbols util.promisify()
      // reads (promisify.custom, Node's internal list of callback argument names). Without them
      // promisify(setTimeout) throws and promisify(dns.lookup) resolves to the wrong value.
      for (const key of Reflect.ownKeys(original)) {
        if (key === "prototype" || key === "arguments" || key === "caller" || key === skipKey) continue;
        try {
          Object.defineProperty(wrapper, key, Object.getOwnPropertyDescriptor(original, key));
        } catch (_) {}
      }
      return wrapper;
    }

    function setPromisified(wrapper, fn) {
      try {
        Object.defineProperty(wrapper, PROMISIFY_CUSTOM, { value: fn, configurable: true, writable: true });
      } catch (_) {}
    }

    function observeEmit(emitter, observer) {
      // See an emitter's events without adding listeners. A listener changes behaviour: a
      // "data" listener puts a stream into flowing mode, so the sample may miss data it reads
      // later, and an "error" listener keeps an unhandled error from being thrown.
      const original = emitter && emitter.emit;
      if (typeof original !== "function") return;
      emitter.emit = disguise(function (name) {
        const args = Array.prototype.slice.call(arguments, 1);
        safeCall(() => observer(name, args));
        return original.apply(this, arguments);
      }, original);
    }

    function firstHook(obj) {
      if (!obj || (typeof obj !== "object" && typeof obj !== "function") || hooked.has(obj)) return false;
      hooked.add(obj);
      return true;
    }

    const pid = typeof process !== "undefined" ? process.pid : 0;
    // Per-process tag, so files can't collide when Windows reuses a PID.
    const runTag = Math.random().toString(36).slice(2, 10);
    const logDir = CONFIG.logDir || os.tmpdir();
    // One log per process: large appends from several processes to one file can interleave.
    const logPath = path.join(logDir, `js_console_${pid}_${runTag}.log`);
    const bufferDir = path.join(logDir, "js_buffers");
    let logBytes = 0;
    let logCapped = false;
    // Set while the interceptor writes its own files. Node's appendFileSync calls
    // fs.writeFileSync through the hooked exports, which would log the log write.
    let selfWrite = false;
    try {
      mkdirSync(logDir, { recursive: true });
    } catch (_) {}

    function nowIso() {
      return new Date().toISOString();
    }

    function safeAppendJson(obj) {
      if (logCapped) return;
      try {
        obj.source = "js_interceptor";
        obj.pid = pid;
        let line = JSON.stringify(obj) + "\n";
        if (logBytes + line.length > CONFIG.logMaxBytes) {
          logCapped = true;
          line = JSON.stringify({ ts: nowIso(), source: "js_interceptor", pid, event: "log_limit", bytes: logBytes }) + "\n";
        }
        selfWrite = true;
        appendFileSync(logPath, line, "utf8");
        logBytes += line.length;
      } catch (_) {
      } finally {
        selfWrite = false;
      }
    }

    function safeCall(fn, fallback = null) {
      try {
        return fn();
      } catch (_) {
        return fallback;
      }
    }

    function safeToString(v) {
      if (typeof v === "string") return v;
      try {
        // An Error's name and message aren't enumerable, so JSON.stringify alone gives "{}".
        if (v instanceof Error) v = Object.assign({ name: v.name, message: v.message }, v);
        // Render Buffers as a short marker instead of the integer array JSON.stringify emits.
        const s = JSON.stringify(v, (k, val) => {
          if (typeof Buffer !== "undefined" && Buffer.isBuffer(val)) return `<Buffer ${val.length} bytes>`;
          if (val && val.type === "Buffer" && Array.isArray(val.data)) return `<Buffer ${val.data.length} bytes>`;
          return val;
        });
        return s === undefined ? String(v) : s;
      } catch (_) {
        return String(v);
      }
    }

    function truncate(s, limit = CONFIG.bodyMaxChars) {
      if (typeof s !== "string") s = safeToString(s);
      if (s.length <= limit) return { text: s, truncated: false };
      return { text: s.slice(0, limit), truncated: true };
    }

    function toBodyLog(value) {
      if (value === undefined || value === null) return null;
      if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams) value = value.toString();
      return truncate(safeToString(value));
    }

    function normalizeHeaders(headersLike) {
      try {
        if (!headersLike) return {};
        if (typeof Headers !== "undefined" && headersLike instanceof Headers) return Object.fromEntries(headersLike.entries());
        if (Array.isArray(headersLike)) return Object.fromEntries(headersLike);
        return { ...headersLike };
      } catch (_) {
        return {};
      }
    }

    function normalizeUrl(url) {
      try {
        return url.toString();
      } catch (_) {
        return String(url);
      }
    }

    function headerValue(headers, name) {
      // Case-insensitive: Node lowercases response headers, but a sample can set any case.
      if (!headers) return "";
      const want = name.toLowerCase();
      for (const k in headers) {
        if (k.toLowerCase() === want) return headers[k];
      }
      return "";
    }

    function decodeBody(buffer, encoding) {
      // Decompress by Content-Encoding so the body logs as text. The collected body may be cut
      // short, so flush what decodes instead of failing on the missing end. A body that won't
      // decode, or decodes past DECODE_MAX, logs a note: its compressed bytes aren't readable text.
      const enc = safeToString(encoding || "").toLowerCase();
      try {
        const opts = { maxOutputLength: DECODE_MAX, finishFlush: zlib.constants.Z_SYNC_FLUSH };
        if (enc.includes("gzip")) return zlib.gunzipSync(buffer, opts);
        if (enc.includes("br")) {
          return zlib.brotliDecompressSync(buffer, { maxOutputLength: DECODE_MAX, finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
        }
        if (enc.includes("deflate")) {
          try {
            return zlib.inflateSync(buffer, opts);
          } catch (_) {
            return zlib.inflateRawSync(buffer, opts);
          }
        }
      } catch (e) {
        return Buffer.from(`<${enc} body (${buffer.length} bytes) not decoded: ${(e && (e.code || e.message)) || e}>`);
      }
      return buffer;
    }

    function collector() {
      // Keeps the first RAW_BODY_MAX bytes of a body; a preview needs no more.
      const chunks = [];
      let size = 0;
      return {
        push(chunk, encoding) {
          if (chunk === undefined || chunk === null || size >= RAW_BODY_MAX) return;
          const buf = safeCall(() => (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof encoding === "string" ? encoding : undefined)));
          if (!buf) return;
          chunks.push(buf.subarray(0, RAW_BODY_MAX - size));
          size += buf.length;
        },
        get empty() {
          return chunks.length === 0;
        },
        buffer() {
          return Buffer.concat(chunks);
        },
      };
    }

    // --- TCP payloads --------------------------------------------------------------------
    let bufferSeq = 0;
    let bufferBytes = 0;
    const bufferBytesWritten = Object.create(null); // buffer file -> bytes written so far
    const streamToFile = Object.create(null); // stream name -> true once it has committed to a file

    function appendBuffer(streamName, buf) {
      // Append raw bytes to the per-stream file and return a short descriptor (stream, size,
      // offset) for the log. js_console.py hashes the finished files and uploads them as dropped
      // files; processing links events to them through the stream name.
      if (bufferBytes + buf.length > CONFIG.bufferMaxBytes) return { bytes: buf.length, dropped: "buffer_limit" };
      const full = path.join(bufferDir, streamName);
      try {
        const offset = bufferBytesWritten[full] || 0;
        selfWrite = true;
        mkdirSync(bufferDir, { recursive: true });
        appendFileSync(full, buf);
        bufferBytesWritten[full] = offset + buf.length;
        bufferBytes += buf.length;
        return { stream: streamName, bytes: buf.length, offset };
      } catch (e) {
        return { error: safeToString(e), bytes: buf.length };
      } finally {
        selfWrite = false;
      }
    }

    function isProbablyText(buf) {
      // A NUL byte, or more than 10% control characters other than \t\n\v\f\r, means binary.
      const n = buf.length;
      if (n === 0) return true;
      let suspicious = 0;
      for (let i = 0; i < n; i++) {
        const c = buf[i];
        if (c === 0) return false;
        if (c < 0x09 || (c > 0x0d && c < 0x20)) suspicious++;
      }
      return suspicious / n < 0.1;
    }

    function tcpBody(streamName, chunk) {
      // A stream direction goes to at most one file, decided per stream: once any chunk is large
      // or binary, every later chunk is appended too, so the rebuilt file is never cut short. A
      // stream that stays small and text-only never gets a file.
      if (chunk === undefined || chunk === null) return null;
      let buf;
      try {
        buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      } catch (e) {
        return { error: safeToString(e) };
      }

      const smallText = buf.length <= MAX_INLINE_BYTES && isProbablyText(buf);
      if (smallText && !streamToFile[streamName]) return truncate(buf.toString("utf8"));

      const ref = appendBuffer(streamName, buf);
      if (ref.error || ref.dropped) {
        // Not saved: keep small text inline so the payload isn't lost entirely.
        if (smallText) Object.assign(ref, truncate(buf.toString("utf8")));
        return ref;
      }
      streamToFile[streamName] = true;
      if (smallText) Object.assign(ref, truncate(buf.toString("utf8")));
      return ref;
    }

    // --- Hooks ----------------------------------------------------------------------------
    let seq = 0;

    function installTimerHooks() {
      // NODE_OPTIONS reaches every node process, npm included. A package manager races its
      // request timeout against the response, so shortened timers make every registry fetch
      // fail; leave package managers' timers alone.
      const isPackageManager = /(npm-cli|npx-cli|yarn|pnpm)\.[cm]?js$/i.test(
        (typeof process !== "undefined" && process.argv && process.argv[1]) || ""
      );
      const max = Number(CONFIG.timerMaxMs) || 0;
      if (max <= 0 || isPackageManager) return false;
      // skipKey: promisify.custom is replaced below and may be read-only on the original.
      const clamp = (fn, index, self) =>
        disguise(
          function () {
            const args = Array.prototype.slice.call(arguments);
            if (Number(args[index]) > max) args[index] = max;
            return fn.apply(self, args);
          },
          fn,
          PROMISIFY_CUSTOM
        );

      // The promise forms: timers/promises and its scheduler.wait(), and promisify(setTimeout).
      const timersPromises = safeCall(() => requireBuiltin("timers/promises"), null);
      if (timersPromises) {
        for (const name of ["setTimeout", "setInterval"]) {
          if (typeof timersPromises[name] === "function") timersPromises[name] = clamp(timersPromises[name], 0, timersPromises);
        }
        const scheduler = timersPromises.scheduler;
        if (scheduler && typeof scheduler.wait === "function") scheduler.wait = clamp(scheduler.wait, 0, scheduler);
      }
      const timers = safeCall(() => requireBuiltin("timers"), null);
      for (const name of ["setTimeout", "setInterval"]) {
        const original = globalThis[name];
        if (typeof original !== "function") continue;
        const wrapped = clamp(original, 1, globalThis);
        if (original[PROMISIFY_CUSTOM]) {
          setPromisified(wrapped, timersPromises && typeof timersPromises[name] === "function" ? timersPromises[name] : original[PROMISIFY_CUSTOM]);
        }
        globalThis[name] = wrapped;
        if (timers && typeof timers[name] === "function") timers[name] = timers[name] === original ? wrapped : clamp(timers[name], 1, globalThis);
      }
      return true;
    }

    // --- Dynamic code (js_eval_hook) ------------------------------------------------------
    const capturedSha = new Set(); // sha256 of each source already saved
    let captureSeq = 0;

    function captureSource(kind, code) {
      // The full text of code about to run, saved as a buffer file. js_console.py uploads buffer
      // files as dropped files, so CAPE's YARA and config extractors see it.
      if (!CONFIG.evalHook || typeof code !== "string" || !code) return;
      safeCall(() => {
        const buf = Buffer.from(code, "utf8");
        const sha = requireBuiltin("crypto").createHash("sha256").update(buf).digest("hex");
        if (capturedSha.has(sha)) return;
        capturedSha.add(sha);
        const ref = appendBuffer(`src_${pid}_${runTag}_${++captureSeq}`, buf);
        safeAppendJson({ ts: nowIso(), event: "script_capture", kind, body: ref });
      });
    }

    function installEvalHook() {
      // Replacing eval makes every eval() indirect: evaluated code then runs in global scope and
      // can't see local variables or a CommonJS module's require. Hence opt-in.
      const original = globalThis.eval;
      if (typeof original !== "function") return;
      globalThis.eval = disguise(function (code) {
        safeAppendJson({ ts: nowIso(), event: "eval", body: toBodyLog(code) });
        captureSource("eval", code);
        return original(code);
      }, original);
    }

    function installFunctionHook() {
      // Function(...) and new Function(...), also reached through Function.prototype.constructor
      // (fn.constructor). AsyncFunction and GeneratorFunction are not covered.
      const original = globalThis.Function;
      const sourceOf = (args) =>
        `(function anonymous(${args.slice(0, -1).map(String).join(",")}\n) {\n${args.length ? String(args[args.length - 1]) : ""}\n})`;
      const wrapped = new Proxy(original, {
        apply(target, self, args) {
          safeCall(() => captureSource("Function", sourceOf(args)));
          return Reflect.apply(target, self, args);
        },
        construct(target, args, newTarget) {
          safeCall(() => captureSource("Function", sourceOf(args)));
          return Reflect.construct(target, args, newTarget === wrapped ? target : newTarget);
        },
      });
      originals.set(wrapped, original);
      globalThis.Function = wrapped;
      original.prototype.constructor = wrapped;
    }

    function installCompileHook() {
      // A CommonJS module loaded from memory: one with no file on disk. Modules from disk are
      // already among the sample's files.
      const Module = safeCall(() => requireBuiltin("module"), null);
      const proto = Module && Module.prototype;
      if (!proto || typeof proto._compile !== "function") return;
      const original = proto._compile;
      Object.defineProperty(proto, "_compile", {
        value: disguise(function (content, filename) {
          if (!safeCall(() => fs.existsSync(filename), false)) captureSource("module", content);
          return original.apply(this, arguments);
        }, original),
        writable: true,
        configurable: true,
      });
    }

    function installImportHook() {
      // Node only: import() of a data: URL goes through the module loader, where a load hook sees the
      // source. Hooks run on their own thread, so the hook writes the source file and its event itself.
      const Module = safeCall(() => requireBuiltin("module"), null);
      if (!Module || typeof Module.register !== "function" || typeof Bun !== "undefined" || typeof Deno !== "undefined") return;
      const hooks = `
        import fs from "node:fs";
        import path from "node:path";
        let count = 0;
        export async function load(url, context, nextLoad) {
          const result = await nextLoad(url, context);
          if (!url.startsWith("data:") || result.source == null) return result;
          const text = typeof result.source === "string" ? result.source : Buffer.from(result.source).toString("utf8");
          // The hook's own module also loads through this hook: js_interceptor import hook
          if (text.includes("js_interceptor import hook")) return result;
          const bytes = Buffer.byteLength(text);
          if (bytes > ${Number(CONFIG.bufferMaxBytes) || 0}) return result;
          const stream = "src_${pid}_${runTag}_import" + (++count);
          fs.mkdirSync(${JSON.stringify(bufferDir)}, { recursive: true });
          fs.writeFileSync(path.join(${JSON.stringify(bufferDir)}, stream), text);
          const event = { ts: new Date().toISOString(), event: "script_capture", kind: "import", body: { stream, bytes }, source: "js_interceptor", pid: ${pid} };
          fs.appendFileSync(${JSON.stringify(logPath)}, JSON.stringify(event) + "\\n");
          return result;
        }
      `;
      Module.register("data:text/javascript," + encodeURIComponent(hooks));
    }

    function nodeRequestMeta(input, options) {
      let url = "";
      let method = "GET";
      let headers = {};
      try {
        if (typeof input === "string" || (typeof URL !== "undefined" && input instanceof URL)) {
          url = normalizeUrl(input);
        } else if (input && typeof input === "object") {
          method = input.method || method;
          headers = input.headers || headers;
          const protocol = input.protocol || "http:";
          const host = input.hostname || input.host || "localhost";
          const port = input.port ? `:${input.port}` : "";
          url = `${protocol}//${host}${port}${input.path || input.pathname || "/"}`;
        }
        if (options && typeof options === "object") {
          method = options.method || method;
          headers = options.headers || headers;
        }
      } catch (_) {}
      return { url, method, headers };
    }

    function installHttpLikeHook(mod, modName) {
      if (!mod || typeof mod.request !== "function" || !firstHook(mod)) return;

      const originalRequest = mod.request;
      mod.request = disguise(function (input, options, callback) {
        const request_id = ++seq;
        const meta = nodeRequestMeta(input, options);
        const started = Date.now();
        const reqBody = collector();

        safeAppendJson({
          ts: nowIso(),
          event: "http_request",
          request_id,
          method: meta.method,
          url: meta.url,
          transport: modName,
          headers: normalizeHeaders(meta.headers),
          body: null,
        });

        const req = originalRequest.apply(mod, arguments);
        const originalWrite = req.write;
        const originalEnd = req.end;

        if (typeof originalWrite === "function") {
          req.write = disguise(function (chunk, encoding) {
            reqBody.push(chunk, encoding);
            return originalWrite.apply(this, arguments);
          }, originalWrite);
        }
        if (typeof originalEnd === "function") {
          req.end = disguise(function (chunk, encoding) {
            if (typeof chunk !== "function") reqBody.push(chunk, encoding);
            if (!reqBody.empty) {
              const bodyText = decodeBody(reqBody.buffer(), headerValue(meta.headers, "content-encoding")).toString("utf8");
              safeAppendJson({ ts: nowIso(), event: "http_request_body", request_id, body: toBodyLog(bodyText) });
            }
            return originalEnd.apply(this, arguments);
          }, originalEnd);
        }

        observeEmit(req, (name, args) => {
          if (name === "error") {
            safeAppendJson({ ts: nowIso(), event: "http_error", request_id, transport: modName, elapsed_ms: Date.now() - started, error: safeToString(args[0]) });
            return;
          }
          if (name !== "response") return;
          const res = args[0];
          // Status and headers now; the body once the sample has read all of it, which it may never do.
          safeAppendJson({
            ts: nowIso(),
            event: "http_response",
            request_id,
            transport: modName,
            status: res.statusCode,
            status_text: res.statusMessage || "",
            headers: normalizeHeaders(res.headers),
            elapsed_ms: Date.now() - started,
          });
          const resBody = collector();
          observeEmit(res, (resEvent, resArgs) => {
            if (resEvent === "data") resBody.push(resArgs[0]);
            else if (resEvent === "end") {
              const text = decodeBody(resBody.buffer(), res.headers && res.headers["content-encoding"]).toString("utf8");
              safeAppendJson({ ts: nowIso(), event: "http_response_body", request_id, body: { ...truncate(text), unreadable: false } });
            }
          });
        });

        return req;
      }, originalRequest);

      if (typeof mod.get === "function") {
        const originalGet = mod.get;
        mod.get = disguise(function (...args) {
          const req = mod.request(...args);
          req.end();
          return req;
        }, originalGet);
      }
    }

    function installAxiosHook(axiosMod) {
      if (!firstHook(axiosMod)) return;

      function wrapAxiosInstance(instance) {
        if (!instance || typeof instance.request !== "function" || (instance !== axiosMod && !firstHook(instance))) return;
        const originalRequest = instance.request;
        instance.request = disguise(async function (config = {}) {
          const request_id = ++seq;
          const started = Date.now();
          safeAppendJson({
            ts: nowIso(),
            event: "http_request",
            request_id,
            method: (config.method || "get").toUpperCase(),
            url: config.url || "",
            transport: "axios",
            headers: normalizeHeaders(config.headers),
            body: toBodyLog(config.data),
          });
          try {
            const res = await originalRequest.call(instance, config);
            safeAppendJson({
              ts: nowIso(),
              event: "http_response",
              request_id,
              transport: "axios",
              status: res.status,
              status_text: res.statusText || "",
              headers: normalizeHeaders(res.headers),
              body: toBodyLog(res.data),
              elapsed_ms: Date.now() - started,
            });
            return res;
          } catch (err) {
            safeAppendJson({ ts: nowIso(), event: "http_error", request_id, transport: "axios", elapsed_ms: Date.now() - started, error: safeToString(err) });
            throw err;
          }
        }, originalRequest);
      }

      wrapAxiosInstance(axiosMod);
      if (typeof axiosMod.create === "function") {
        const originalCreate = axiosMod.create;
        axiosMod.create = disguise(function (...args) {
          const instance = originalCreate.apply(axiosMod, args);
          wrapAxiosInstance(instance);
          return instance;
        }, originalCreate);
      }
    }

    function installRequestHook(mod) {
      // The "request" package: request(uri, [options], [callback]) and request.get/post/...
      if (typeof mod !== "function" || hooked.has(mod)) return mod;

      function wrap(fn) {
        if (typeof fn !== "function" || hooked.has(fn)) return fn;
        const wrapped = disguise(function (...args) {
          const request_id = ++seq;
          const started = Date.now();
          let params = {};
          if (typeof args[0] === "string") params.url = args[0];
          else if (args[0] && typeof args[0] === "object") params = { ...args[0] };
          if (args[1] && typeof args[1] === "object") Object.assign(params, args[1]);

          safeAppendJson({
            ts: nowIso(),
            event: "http_request",
            request_id,
            method: (params.method || "GET").toUpperCase(),
            url: params.url || params.uri || "",
            transport: "request",
            headers: normalizeHeaders(params.headers),
            body: toBodyLog(params.body || params.json || null),
          });

          let cbIdx = args.length - 1;
          while (cbIdx >= 0 && typeof args[cbIdx] !== "function") cbIdx--;
          if (cbIdx !== -1) {
            const originalCb = args[cbIdx];
            args[cbIdx] = function (err, res, body) {
              if (res) {
                safeAppendJson({
                  ts: nowIso(),
                  event: "http_response",
                  request_id,
                  transport: "request",
                  status: res.statusCode,
                  status_text: res.statusMessage || "",
                  headers: normalizeHeaders(res.headers),
                  body: toBodyLog(body),
                  elapsed_ms: Date.now() - started,
                });
              }
              return originalCb.apply(this, arguments);
            };
          }
          return fn.apply(this, args);
        }, fn);
        Object.assign(wrapped, fn);
        hooked.add(wrapped);
        return wrapped;
      }

      const finalMod = wrap(mod);
      for (const m of ["get", "post", "put", "delete", "patch", "head"]) {
        if (typeof finalMod[m] === "function") finalMod[m] = wrap(finalMod[m]);
      }
      return finalMod;
    }

    function installSocketHook(socket) {
      // socket.io-client sockets: log emitted and received events.
      if (!firstHook(socket)) return;
      if (typeof socket.emit === "function") {
        const originalEmit = socket.emit;
        socket.emit = disguise(function (eventName, ...args) {
          safeAppendJson({ ts: nowIso(), event: "socket_emit", socket_event: safeToString(eventName), args: toBodyLog(args) });
          return originalEmit.call(socket, eventName, ...args);
        }, originalEmit);
      }
      if (typeof socket.on === "function") {
        const originalOn = socket.on;
        socket.on = disguise(function (eventName, handler) {
          if (typeof handler !== "function") return originalOn.call(socket, eventName, handler);
          return originalOn.call(socket, eventName, function (...cbArgs) {
            safeAppendJson({ ts: nowIso(), event: "socket_on_event", socket_event: safeToString(eventName), args: toBodyLog(cbArgs) });
            return handler.apply(this, cbArgs);
          });
        }, originalOn);
      }
    }

    function installSocketIoClientHook(ioModule) {
      if (!ioModule) return;
      const ioFn =
        (typeof ioModule === "function" && ioModule) ||
        (ioModule.default && typeof ioModule.default === "function" && ioModule.default) ||
        (ioModule.io && typeof ioModule.io === "function" && ioModule.io) ||
        null;
      if (!ioFn || !firstHook(ioFn)) return;
      const wrappedIo = disguise(function (...args) {
        const socket = ioFn(...args);
        installSocketHook(socket);
        return socket;
      }, ioFn);
      if (ioModule.io === ioFn) ioModule.io = wrappedIo;
      if (ioModule.default === ioFn) ioModule.default = wrappedIo;
    }

    function installDnsHook(dnsMod) {
      if (!firstHook(dnsMod)) return;
      // dns.promises is also require("dns/promises").
      if (dnsMod.promises) installDnsHook(dnsMod.promises);
      for (const fnName of ["lookup", "resolve", "resolve4", "resolve6"]) {
        const original = dnsMod[fnName];
        if (typeof original !== "function") continue;
        dnsMod[fnName] = disguise(function (...args) {
          const request_id = ++seq;
          const started = Date.now();
          const host = args.length ? safeToString(args[0]) : "";
          const base = { request_id, query_type: fnName, host };
          safeAppendJson({ ts: nowIso(), event: "dns_query", ...base });

          const logError = (err) => safeAppendJson({ ts: nowIso(), event: "dns_error", ...base, elapsed_ms: Date.now() - started, error: safeToString(err) });
          const logResult = (value) => safeAppendJson({ ts: nowIso(), event: "dns_result", ...base, elapsed_ms: Date.now() - started, result: toBodyLog(value) });

          if (args.length && typeof args[args.length - 1] === "function") {
            const cb = args[args.length - 1];
            args[args.length - 1] = function (err, ...rest) {
              if (err) logError(err);
              else logResult(rest);
              return cb.apply(this, [err, ...rest]);
            };
            return original.apply(dnsMod, args);
          }

          const ret = original.apply(dnsMod, args);
          if (ret && typeof ret.then === "function") {
            return ret.then(
              (value) => {
                logResult(value);
                return value;
              },
              (err) => {
                logError(err);
                throw err;
              }
            );
          }
          return ret;
        }, original);
      }
    }

    function endpointFromArgs(args, defaultProto) {
      let host = "";
      let port = "";
      let proto = defaultProto || "tcp";
      try {
        if (args.length && typeof args[0] === "object" && args[0] !== null) {
          const o = args[0];
          host = o.host || o.hostname || "";
          port = o.port || "";
          if (o.protocol) proto = safeToString(o.protocol).replace(":", "");
        } else {
          if (typeof args[0] === "number" || typeof args[0] === "string") port = args[0];
          if (typeof args[1] === "string") host = args[1];
        }
      } catch (_) {}
      return { host: safeToString(host), port: safeToString(port), proto };
    }

    function installSocketTrafficHook(socket, transport) {
      // conn_id ties every send, receive and error to this socket so processing can separate
      // concurrent connections; it is also part of the buffer file names.
      const streamId = ++bufferSeq;
      if (!CONFIG.tcpCapture || !firstHook(socket)) return streamId;
      const sendName = `sock_${pid}_${runTag}_${streamId}_send`;
      const recvName = `sock_${pid}_${runTag}_${streamId}_recv`;

      if (typeof socket.write === "function") {
        const originalWrite = socket.write;
        socket.write = disguise(function (chunk, ...rest) {
          safeAppendJson({ ts: nowIso(), event: "tcp_send", transport, conn_id: streamId, body: tcpBody(sendName, chunk) });
          return originalWrite.call(socket, chunk, ...rest);
        }, originalWrite);
      }
      observeEmit(socket, (name, args) => {
        if (name === "data") safeAppendJson({ ts: nowIso(), event: "tcp_receive", transport, conn_id: streamId, body: tcpBody(recvName, args[0]) });
        else if (name === "error") safeAppendJson({ ts: nowIso(), event: "tcp_error", transport, conn_id: streamId, error: safeToString(args[0]) });
      });
      return streamId;
    }

    function installNetLikeHook(mod, modName) {
      if (!firstHook(mod)) return;
      for (const fnName of ["connect", "createConnection"]) {
        const original = mod[fnName];
        if (typeof original !== "function") continue;
        mod[fnName] = disguise(function (...args) {
          const ep = endpointFromArgs(args, modName);
          const socket = original.apply(mod, args);
          // Hook traffic first, so conn_id is known when tcp_connect is logged.
          const connId = installSocketTrafficHook(socket, modName);
          safeAppendJson({ ts: nowIso(), event: "tcp_connect", transport: modName, conn_id: connId, host: ep.host, port: ep.port, protocol: ep.proto });
          // The real addresses are only known once connected.
          observeEmit(socket, (name) => {
            if (name !== "connect" && name !== "secureConnect") return;
            safeAppendJson({
              ts: nowIso(),
              event: "tcp_endpoints",
              transport: modName,
              conn_id: connId,
              local_address: safeCall(() => socket.localAddress, ""),
              local_port: safeCall(() => socket.localPort, ""),
              remote_address: safeCall(() => socket.remoteAddress, ""),
              remote_port: safeCall(() => socket.remotePort, ""),
            });
          });
          return socket;
        }, original);
      }
    }

    // NODE_OPTIONS and BUN_OPTIONS load the interceptor. They are taken out of this process's
    // environment, where the sample could see them, and put into the environment of every child
    // started through a hooked API.
    const loaderEnv = {};
    let childProcessHooked = false;
    // Depth of hooked child_process calls. Nested calls (Bun's child_process runs Bun.spawn/spawnSync)
    // would log the same process again.
    let inChildProcess = 0;

    function hideLoaderEnv() {
      for (const name of ["NODE_OPTIONS", "BUN_OPTIONS"]) {
        const value = safeCall(() => process.env[name], undefined);
        if (!value) continue;
        loaderEnv[name] = value;
        safeCall(() => delete process.env[name]);
      }
    }

    function withLoaderEnv(env) {
      // A child given no environment would inherit this process's, which no longer has the loader
      // variables. One given its own may leave them out or set its own NODE_OPTIONS.
      const result = Object.assign({}, env && typeof env === "object" ? env : safeCall(() => process.env, {}));
      for (const name of Object.keys(loaderEnv)) {
        const key = Object.keys(result).find((k) => k.toUpperCase() === name);
        if (key === undefined) result[name] = loaderEnv[name];
        else if (String(result[key]).indexOf(loaderEnv[name]) === -1) result[key] = `${loaderEnv[name]} ${result[key]}`;
      }
      return result;
    }

    function withDenoPreload(argv) {
      // Deno ignores NODE_OPTIONS, so a deno the sample starts loads the interceptor only through
      // --preload. Adds it to "deno eval ..." and to "deno run -A ..."; any other argv comes back as the
      // same array. Only with all permissions (eval has them): in a restricted child the interceptor's
      // env and file access would make Deno prompt, or fail the child when it is on a console.
      const path = CONFIG.interceptorPath;
      if (!path || !Array.isArray(argv) || (argv[1] !== "run" && argv[1] !== "eval")) return argv;
      if (!/(^|[\\/])deno(\.exe)?$/i.test(safeToString(argv[0]))) return argv;
      const flags = [];
      for (const a of argv.slice(2).map(safeToString)) {
        if (!a.startsWith("-")) break; // the script; what follows is its own arguments
        flags.push(a);
      }
      if (argv[1] === "run" && !flags.some((a) => a === "-A" || a === "--allow-all")) return argv;
      if (flags.some((a) => /^--preload(=|$)/.test(a))) return argv;
      return [argv[0], argv[1], "--preload", path].concat(argv.slice(2));
    }

    function withDenoPreloadCommand(command) {
      // The same for a shell command string, as exec() takes it, with the same all-permissions rule.
      if (typeof command !== "string" || !CONFIG.interceptorPath || /--preload/.test(command)) return command;
      const re = /^(\s*"?(?:[^"]*[\\/])?deno(?:\.exe)?"?\s+(run|eval))((?:\s+-\S+)*)(?=\s)/i;
      const m = re.exec(command);
      if (!m || (m[2].toLowerCase() === "run" && !/\s(-A|--allow-all)(?=\s|$)/.test(m[3]))) return command;
      return command.replace(re, `$1 --preload "${CONFIG.interceptorPath}"$3`);
    }

    function logSpawn(api, command, args, cwd) {
      safeAppendJson({
        ts: nowIso(),
        event: "process_spawn",
        api,
        command: truncate(safeToString(command)).text,
        args: (Array.isArray(args) ? args : []).map((a) => truncate(safeToString(a)).text),
        cwd: cwd ? safeToString(cwd) : null,
      });
    }

    function installChildProcessHook(cp) {
      if (!firstHook(cp)) return;
      const withArgs = { spawn: 1, spawnSync: 1, execFile: 1, execFileSync: 1, fork: 1 };
      function prepare(name, args) {
        // spawn(cmd, [args], [options]), execFile(file, [args], [options], [cb]),
        // fork(module, [args], [options]), exec(cmd, [options], [cb]). Make sure there is an
        // options object with the loader variables in its env.
        let i = 1;
        if (withArgs[name] && (Array.isArray(args[1]) || (args[1] == null && args.length > 2))) i = 2;
        if (i === 2 && Array.isArray(args[1])) {
          const argv = withDenoPreload([args[0]].concat(args[1]));
          args[0] = argv[0];
          args[1] = argv.slice(1);
        } else if (name === "exec" || name === "execSync") {
          args[0] = withDenoPreloadCommand(args[0]);
        }
        const opts = args[i];
        if (opts && typeof opts === "object") args[i] = Object.assign({}, opts, { env: withLoaderEnv(opts.env) });
        else if (opts == null && i < args.length) args[i] = { env: withLoaderEnv() };
        else args.splice(i, 0, { env: withLoaderEnv() });
        // Node's exec runs the exported execFile; log the outer call only.
        if (inChildProcess === 1) logSpawn(name, args[0], i === 2 ? args[1] : [], args[i].cwd);
        return args;
      }
      for (const name of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) {
        const original = cp[name];
        if (typeof original !== "function") continue;
        const wrapped = disguise(
          function () {
            inChildProcess++;
            try {
              return original.apply(cp, prepare(name, Array.prototype.slice.call(arguments)));
            } finally {
              inChildProcess--;
            }
          },
          original,
          PROMISIFY_CUSTOM
        );
        // promisify(exec) and promisify(execFile) call their own function, not the wrapper.
        const promisified = original[PROMISIFY_CUSTOM];
        if (typeof promisified === "function") {
          setPromisified(
            wrapped,
            disguise(function () {
              inChildProcess++;
              try {
                return promisified.apply(cp, prepare(name, Array.prototype.slice.call(arguments)));
              } finally {
                inChildProcess--;
              }
            }, promisified)
          );
        }
        cp[name] = wrapped;
      }
      childProcessHooked = true;
    }

    function installFsHook(fsMod) {
      // File activity at JavaScript level. CAPE's monitor already captures the written files;
      // this ties them to the script.
      if (!firstHook(fsMod)) return;
      const byteLength = (data) =>
        safeCall(() => (typeof data === "string" ? Buffer.byteLength(data) : data.byteLength !== undefined ? data.byteLength : data.length), null);
      const hooks = {
        writeFile: (a) => ({ event: "file_write", path: a[0], bytes: byteLength(a[1]) }),
        writeFileSync: (a) => ({ event: "file_write", path: a[0], bytes: byteLength(a[1]) }),
        appendFile: (a) => ({ event: "file_write", path: a[0], bytes: byteLength(a[1]), append: true }),
        appendFileSync: (a) => ({ event: "file_write", path: a[0], bytes: byteLength(a[1]), append: true }),
        createWriteStream: (a) => ({ event: "file_write", path: a[0], stream: true }),
        copyFile: (a) => ({ event: "file_copy", path: a[0], dest: a[1] }),
        copyFileSync: (a) => ({ event: "file_copy", path: a[0], dest: a[1] }),
        rename: (a) => ({ event: "file_move", path: a[0], dest: a[1] }),
        renameSync: (a) => ({ event: "file_move", path: a[0], dest: a[1] }),
        unlink: (a) => ({ event: "file_delete", path: a[0] }),
        unlinkSync: (a) => ({ event: "file_delete", path: a[0] }),
      };
      const wrapAll = (target, names) => {
        for (const name of names) {
          const original = target && target[name];
          if (typeof original !== "function") continue;
          target[name] = disguise(function (...args) {
            const info = selfWrite ? null : safeCall(() => hooks[name](args), null);
            if (info) {
              info.path = safeToString(info.path);
              if (info.dest !== undefined) info.dest = safeToString(info.dest);
              safeAppendJson({ ts: nowIso(), api: name, ...info });
            }
            return original.apply(target, args);
          }, original);
        }
      };
      wrapAll(fsMod, Object.keys(hooks));
      if (fsMod.promises && firstHook(fsMod.promises)) wrapAll(fsMod.promises, ["writeFile", "appendFile", "copyFile", "rename", "unlink"]);
    }

    const moduleHooks = {
      http: (m) => installHttpLikeHook(m, "http"),
      https: (m) => installHttpLikeHook(m, "https"),
      dns: installDnsHook,
      net: (m) => installNetLikeHook(m, "tcp"),
      tls: (m) => installNetLikeHook(m, "tls"),
      child_process: installChildProcessHook,
      fs: installFsHook,
      vm: installVmHook,
      worker_threads: installWorkerThreadsHook,
    };

    function installModuleLoadHook() {
      // Third-party HTTP clients are hooked when the sample loads them.
      const Module = safeCall(() => requireBuiltin("module"), null);
      if (!Module || typeof Module._load !== "function") return;
      const originalLoad = Module._load;
      Module._load = disguise(function (requestName) {
        let loaded = originalLoad.apply(this, arguments);
        try {
          const name = String(requestName).replace(/^node:/, "");
          if (moduleHooks[name]) moduleHooks[name](loaded);
          else if (name === "axios") installAxiosHook(loaded && loaded.default ? loaded.default : loaded);
          else if (name === "request") loaded = installRequestHook(loaded);
          else if (name === "socket.io-client") installSocketIoClientHook(loaded);
        } catch (_) {}
        return loaded;
      }, originalLoad);
    }

    function installConsoleHook() {
      for (const level of ["log", "info", "warn", "error", "debug"]) {
        const original = console[level];
        if (typeof original !== "function") continue;
        console[level] = disguise(function (...args) {
          const message = truncate(args.map(safeToString).join(" "));
          safeAppendJson({ ts: nowIso(), event: "console", level, message: message.text, truncated: message.truncated });
          return original.apply(console, args);
        }, original);
      }
    }

    async function readPreview(response) {
      // Read just enough of a cloned body for the log, then cancel the clone so it doesn't keep
      // buffering what the sample reads.
      const limit = CONFIG.bodyMaxChars;
      if (!response.body || typeof response.body.getReader !== "function") return truncate(await response.text());
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;
      let done = false;
      try {
        while (total < limit) {
          const step = await reader.read();
          if (step.done) {
            done = true;
            break;
          }
          chunks.push(Buffer.from(step.value));
          total += step.value.length;
        }
      } finally {
        safeCall(() => reader.cancel());
      }
      const t = truncate(Buffer.concat(chunks).toString("utf8"), limit);
      return { text: t.text, truncated: t.truncated || !done };
    }

    function installFetchHook() {
      const originalFetch = globalThis.fetch;
      if (typeof originalFetch !== "function") {
        safeAppendJson({ ts: nowIso(), event: "warning", message: "fetch not available on globalThis; fetch hook not installed" });
        return;
      }
      globalThis.fetch = disguise(function (input, init) {
        const request_id = ++seq;
        const started = Date.now();
        const isRequest = typeof Request !== "undefined" && input instanceof Request;
        const opts = init || {};
        safeAppendJson({
          ts: nowIso(),
          event: "http_request",
          request_id,
          method: String(opts.method || (isRequest ? input.method : "") || "GET").toUpperCase(),
          url: isRequest ? input.url : normalizeUrl(input),
          transport: "fetch",
          headers: normalizeHeaders(opts.headers || (isRequest ? input.headers : null)),
          body: toBodyLog(opts.body),
        });

        // Test the method, not input.body: in Deno, reading the body getter turns the body into a
        // stream, which is then sent chunked instead of with a Content-Length.
        if (isRequest && opts.body === undefined && !/^(GET|HEAD)$/i.test(input.method)) {
          // The body is inside the Request: read a copy, leaving the original for fetch.
          const preview = safeCall(() => readPreview(input.clone()), null);
          if (preview) {
            preview.then(
              (body) => safeAppendJson({ ts: nowIso(), event: "http_request_body", request_id, body }),
              () => {}
            );
          }
        }
        const result = originalFetch.apply(this, arguments);
        // The response goes back to the sample straight away; its body is logged from a clone in
        // the background. Waiting for the body here would hold back long-poll and streaming
        // responses until they ended.
        Promise.resolve(result).then(
          (response) => {
            // Status and headers now; the body when the preview is read, which on a long-poll may be never.
            safeAppendJson({
              ts: nowIso(),
              event: "http_response",
              request_id,
              transport: "fetch",
              status: response.status,
              status_text: response.statusText,
              headers: normalizeHeaders(response.headers),
              elapsed_ms: Date.now() - started,
            });
            const unreadable = () => safeAppendJson({ ts: nowIso(), event: "http_response_body", request_id, body: { text: null, truncated: false, unreadable: true } });
            const preview = safeCall(() => readPreview(response.clone()), null);
            if (!preview) return unreadable();
            preview.then((body) => safeAppendJson({ ts: nowIso(), event: "http_response_body", request_id, body: { ...body, unreadable: false } }), unreadable);
          },
          (err) => safeAppendJson({ ts: nowIso(), event: "http_error", request_id, transport: "fetch", elapsed_ms: Date.now() - started, error: safeToString(err) })
        );
        return result;
      }, originalFetch);
    }

    function payloadBody(streamName, data) {
      // WebSocket and Bun/Deno socket payloads: text inline, binary like TCP payloads.
      if (typeof data === "string") return truncate(data);
      if (typeof Blob !== "undefined" && data instanceof Blob) return { bytes: data.size };
      if (!CONFIG.tcpCapture) return { bytes: safeCall(() => data.byteLength, null) };
      const buf = safeCall(() => (ArrayBuffer.isView(data) ? Buffer.from(data.buffer, data.byteOffset, data.byteLength) : Buffer.from(data)), null);
      return buf ? tcpBody(streamName, buf) : null;
    }

    function installWebSocketHook() {
      // The WHATWG WebSocket global of Node 22+, Bun and Deno. The "ws" package isn't covered;
      // its frames show up masked in the TCP events.
      const Original = globalThis.WebSocket;
      if (typeof Original !== "function") return;
      const Wrapped = new Proxy(Original, {
        construct(target, args, newTarget) {
          const ws = Reflect.construct(target, args, newTarget === Wrapped ? target : newTarget);
          safeCall(() => watchWebSocket(ws, args[0]));
          return ws;
        },
      });
      originals.set(Wrapped, Original);
      globalThis.WebSocket = Wrapped;
    }

    function watchWebSocket(ws, url) {
      const id = ++bufferSeq;
      const sendName = `ws_${pid}_${runTag}_${id}_send`;
      const recvName = `ws_${pid}_${runTag}_${id}_recv`;
      safeAppendJson({ ts: nowIso(), event: "ws_connect", conn_id: id, url: normalizeUrl(url) });
      const originalSend = ws.send;
      if (typeof originalSend === "function") {
        ws.send = disguise(function (data) {
          safeAppendJson({ ts: nowIso(), event: "ws_send", conn_id: id, body: payloadBody(sendName, data) });
          return originalSend.apply(this, arguments);
        }, originalSend);
      }
      // EventTarget listeners, unlike stream listeners, don't change how the socket behaves.
      ws.addEventListener("message", (e) => safeAppendJson({ ts: nowIso(), event: "ws_receive", conn_id: id, body: payloadBody(recvName, e.data) }));
      ws.addEventListener("close", (e) => safeAppendJson({ ts: nowIso(), event: "ws_close", conn_id: id, code: e.code, reason: safeToString(e.reason) }));
      ws.addEventListener("error", (e) => safeAppendJson({ ts: nowIso(), event: "ws_error", conn_id: id, error: safeToString((e && (e.message || e.error)) || "error") }));
    }

    function installBunHooks() {
      if (typeof Bun === "undefined") return;
      for (const name of ["spawn", "spawnSync"]) {
        const original = Bun[name];
        if (typeof original !== "function") continue;
        Bun[name] = disguise(function (first, second) {
          // Bun.spawn(cmd[], options) or Bun.spawn({ cmd, ...options })
          const args = Array.prototype.slice.call(arguments);
          let cmd = [];
          let cwd = null;
          if (Array.isArray(first)) {
            cmd = withDenoPreload(first);
            args[0] = cmd;
            args[1] = Object.assign({}, second, { env: withLoaderEnv(second && second.env) });
            cwd = args[1].cwd;
          } else if (first && typeof first === "object") {
            cmd = Array.isArray(first.cmd) ? withDenoPreload(first.cmd) : [];
            args[0] = Object.assign({}, first, { cmd: Array.isArray(first.cmd) ? cmd : first.cmd, env: withLoaderEnv(first.env) });
            cwd = first.cwd;
          }
          if (!inChildProcess) logSpawn(`Bun.${name}`, cmd[0], cmd.slice(1), cwd);
          return original.apply(Bun, args);
        }, original);
      }
      const originalConnect = Bun.connect;
      if (typeof originalConnect === "function") {
        Bun.connect = disguise(function (options) {
          const id = ++bufferSeq;
          const o = options || {};
          safeAppendJson({ ts: nowIso(), event: "tcp_connect", transport: o.tls ? "bun-tls" : "bun", conn_id: id, host: safeToString(o.hostname || o.unix || ""), port: safeToString(o.port || "") });
          if (!CONFIG.tcpCapture || !o.socket) return originalConnect.apply(Bun, arguments);
          const handlers = Object.assign({}, o.socket);
          const onData = handlers.data;
          const onOpen = handlers.open;
          handlers.data = function (socket, data) {
            safeAppendJson({ ts: nowIso(), event: "tcp_receive", transport: "bun", conn_id: id, body: payloadBody(`sock_${pid}_${runTag}_${id}_recv`, data) });
            if (typeof onData === "function") return onData.apply(this, arguments);
          };
          handlers.open = function (socket) {
            safeCall(() => {
              const originalWrite = socket.write;
              socket.write = disguise(function (data) {
                safeAppendJson({ ts: nowIso(), event: "tcp_send", transport: "bun", conn_id: id, body: payloadBody(`sock_${pid}_${runTag}_${id}_send`, data) });
                return originalWrite.apply(this, arguments);
              }, originalWrite);
            });
            if (typeof onOpen === "function") return onOpen.apply(this, arguments);
          };
          return originalConnect.call(Bun, Object.assign({}, o, { socket: handlers }));
        }, originalConnect);
      }
    }

    function installDenoHooks() {
      if (typeof Deno === "undefined") return;
      for (const [name, transport] of [["connect", "deno"], ["connectTls", "deno-tls"]]) {
        const original = Deno[name];
        if (typeof original !== "function") continue;
        Deno[name] = disguise(function (options) {
          const id = ++bufferSeq;
          const o = options || {};
          safeAppendJson({ ts: nowIso(), event: "tcp_connect", transport, conn_id: id, host: safeToString(o.hostname || "127.0.0.1"), port: safeToString(o.port || "") });
          return Promise.resolve(original.apply(Deno, arguments)).then((conn) => {
            if (CONFIG.tcpCapture) safeCall(() => watchDenoConn(conn, id, transport));
            return conn;
          });
        }, original);
      }
      const Command = Deno.Command;
      if (typeof Command === "function") {
        const Wrapped = new Proxy(Command, {
          construct(target, args, newTarget) {
            const opts = args[1] || {};
            logSpawn("Deno.Command", args[0], opts.args, opts.cwd);
            const original = [args[0]].concat(Array.isArray(opts.args) ? opts.args : []);
            const argv = withDenoPreload(original);
            // clearEnv starts the child with only its own env, which then gets the loader variables too.
            if (argv !== original || Object.keys(loaderEnv).length) {
              const next = Object.assign({}, opts);
              if (argv !== original) next.args = argv.slice(1);
              if (Object.keys(loaderEnv).length) next.env = withLoaderEnv(opts.env || (opts.clearEnv ? {} : undefined));
              args = [args[0], next];
            }
            return Reflect.construct(target, args, newTarget === Wrapped ? target : newTarget);
          },
        });
        originals.set(Wrapped, Command);
        Deno.Command = Wrapped;
      }
      const run = Deno.run;
      if (typeof run === "function") {
        Deno.run = disguise(function (options) {
          const o = options || {};
          const cmd = Array.isArray(o.cmd) ? o.cmd : [];
          logSpawn("Deno.run", cmd[0], cmd.slice(1), o.cwd);
          const argv = withDenoPreload(cmd);
          return run.call(Deno, argv === cmd ? o : Object.assign({}, o, { cmd: argv }));
        }, run);
      }
    }

    function watchDenoConn(conn, id, transport) {
      // read()/write() only; a sample using conn.readable / conn.writable streams isn't seen.
      const originalWrite = conn.write;
      const originalRead = conn.read;
      if (typeof originalWrite === "function") {
        conn.write = disguise(function (data) {
          safeAppendJson({ ts: nowIso(), event: "tcp_send", transport, conn_id: id, body: payloadBody(`sock_${pid}_${runTag}_${id}_send`, data) });
          return originalWrite.apply(this, arguments);
        }, originalWrite);
      }
      if (typeof originalRead === "function") {
        conn.read = disguise(function (buffer) {
          return Promise.resolve(originalRead.apply(this, arguments)).then((n) => {
            if (n) safeAppendJson({ ts: nowIso(), event: "tcp_receive", transport, conn_id: id, body: payloadBody(`sock_${pid}_${runTag}_${id}_recv`, buffer.subarray(0, n)) });
            return n;
          });
        }, originalRead);
      }
    }

    function installVmHook(vm) {
      // A vm context is a new realm with its own Function.prototype.toString, which would show the
      // wrappers. Giving it the masked one keeps hooked functions looking native inside it.
      if (!firstHook(vm)) return;
      const { createContext, runInContext, runInNewContext, Script } = vm;
      const maskRealm = (context) => {
        safeCall(() => {
          // Made inside the realm, so it is that realm's function like the native one it replaces
          // (instanceof Function and its prototype chain hold there). A non-function goes to the
          // realm's native toString, so the TypeError is the realm's too.
          const realmProto = runInContext.call(vm, "Function.prototype", context);
          const make = runInContext.call(
            vm,
            "(show, native) => ({ toString() { return typeof this === 'function' ? show(this) : Reflect.apply(native, this, []); } }).toString",
            context
          );
          const realmToString = make((fn) => Reflect.apply(nativeToString, originals.get(fn) || fn, []), realmProto.toString);
          originals.set(realmToString, realmProto.toString);
          Object.defineProperty(realmProto, "toString", { value: realmToString, writable: true, configurable: true });
        });
        return context;
      };
      // runInNewContext options name the context options differently, as Node's own getContextOptions maps them.
      const optionsOf = (options) =>
        options && typeof options === "object"
          ? { name: options.contextName, origin: options.contextOrigin, codeGeneration: options.contextCodeGeneration, microtaskMode: options.microtaskMode }
          : undefined;
      vm.createContext = disguise(function (contextObject, options) {
        return maskRealm(createContext.apply(vm, arguments));
      }, createContext);
      // These don't go through the exported createContext, so the new context is made here.
      vm.runInNewContext = disguise(function (code, contextObject, options) {
        captureSource("vm", code);
        const context = vm.createContext(contextObject, optionsOf(options));
        return runInContext.call(vm, code, context, options);
      }, runInNewContext);
      // Bun makes these methods read-only, so this can't be an assignment.
      Object.defineProperty(Script.prototype, "runInNewContext", {
        value: disguise(function (contextObject, options) {
          return this.runInContext(vm.createContext(contextObject, optionsOf(options)), options);
        }, Script.prototype.runInNewContext),
        writable: true,
        configurable: true,
        enumerable: true,
      });
      if (!CONFIG.evalHook) return;
      for (const name of ["runInContext", "runInThisContext", "compileFunction"]) {
        const original = vm[name];
        if (typeof original !== "function") continue;
        vm[name] = disguise(function (code) {
          captureSource("vm", code);
          return original.apply(vm, arguments);
        }, original);
      }
      const WrappedScript = new Proxy(Script, {
        construct(target, args, newTarget) {
          captureSource("vm", args[0]);
          return Reflect.construct(target, args, newTarget === WrappedScript ? target : newTarget);
        },
      });
      originals.set(WrappedScript, Script);
      vm.Script = WrappedScript;
    }

    function dataUrlBody(spec) {
      // The text of a data: URL, or null for any other string.
      const m = /^data:([^,]*),/i.exec(spec);
      if (!m) return null;
      const body = spec.slice(m[0].length);
      return /;base64$/i.test(m[1]) ? Buffer.from(body, "base64").toString("utf8") : decodeURIComponent(body);
    }

    function wrapWorkerClass(Original) {
      // Worker threads don't get the interceptor from the environment in Bun or Deno. Bun takes a
      // preload list. Deno has none, so its code gets the interceptor in front of it. Node already
      // loads it through NODE_OPTIONS, and only the worker code is saved there.
      const Wrapped = new Proxy(Original, {
        construct(target, args, newTarget) {
          const spec = args[0];
          const isEval = !!(args[1] && args[1].eval);
          if (CONFIG.evalHook) safeCall(() => captureSource("worker", isEval ? String(spec) : dataUrlBody(String(spec))));
          if (CONFIG.interceptorPath && typeof Bun !== "undefined") {
            const opts = args[1] || {};
            args[1] = Object.assign({}, opts, { preload: [].concat(opts.preload || [], CONFIG.interceptorPath) });
          } else if (CONFIG.interceptorPath && typeof Deno !== "undefined") {
            const text = safeCall(() => String(spec), "");
            if (isEval) {
              args[0] = safeCall(() => fs.readFileSync(CONFIG.interceptorPath, "utf8") + "\n" + text, spec);
            } else if (/^[a-z][a-z0-9+.-]+:/i.test(text)) {
              // A module worker that imports the interceptor's file, then the sample's module. Only
              // absolute specifiers: a relative one resolves against the calling module.
              const fileUrl = encodeURI("file:///" + CONFIG.interceptorPath.replace(/\\/g, "/"));
              args[0] = "data:text/javascript," + encodeURIComponent(`import ${JSON.stringify(fileUrl)};\nimport ${JSON.stringify(text)};`);
            }
          }
          return Reflect.construct(target, args, newTarget === Wrapped ? target : newTarget);
        },
      });
      originals.set(Wrapped, Original);
      return Wrapped;
    }

    function installWorkerThreadsHook(mod) {
      // Node's workers already get the interceptor; wrapping them is only for Bun, Deno and the worker capture.
      if (!CONFIG.evalHook && typeof Bun === "undefined" && typeof Deno === "undefined") return;
      if (!firstHook(mod) || typeof mod.Worker !== "function") return;
      mod.Worker = wrapWorkerClass(mod.Worker);
    }

    function installGlobalWorkerHook() {
      // Bun and Deno have a global Worker, which is a different class from worker_threads.Worker.
      if (typeof globalThis.Worker === "function") globalThis.Worker = wrapWorkerClass(globalThis.Worker);
    }

    // Each installer on its own, so one that throws leaves the others in.
    const timersShortened = safeCall(installTimerHooks, false);
    safeCall(installConsoleHook);
    if (CONFIG.evalHook) {
      safeCall(installEvalHook);
      safeCall(installFunctionHook);
      safeCall(installCompileHook);
      safeCall(installImportHook);
    }
    safeCall(installModuleLoadHook);
    for (const [name, install] of Object.entries(moduleHooks)) {
      const mod = safeCall(() => requireBuiltin(name), null);
      if (mod) safeCall(() => install(mod));
    }
    for (const install of [installFetchHook, installWebSocketHook, installBunHooks, installDenoHooks, installGlobalWorkerHook]) safeCall(install);
    // Only once children get the loader variables back from the child_process hooks.
    if (childProcessHooked) hideLoaderEnv();
    // The sample could otherwise find this file among the loaded modules.
    if (typeof module !== "undefined" && module && typeof require === "function" && require.cache) {
      // Bun keys the cache by the path as given in BUN_OPTIONS, Node by the resolved path.
      const self = path.resolve(module.filename);
      for (const key of Object.keys(require.cache)) if (safeCall(() => path.resolve(key), "") === self) safeCall(() => delete require.cache[key]);
    }

    safeAppendJson({
      ts: nowIso(),
      event: "init",
      ppid: safeCall(() => process.ppid, null),
      cwd: safeCall(() => process.cwd(), null),
      exec_path: safeCall(() => process.execPath, null),
      argv: safeCall(() => (Array.isArray(process.argv) ? process.argv : null), null),
      runtime: typeof Deno !== "undefined" ? "deno" : typeof Bun !== "undefined" ? "bun" : "node",
      runtime_version: safeCall(() => (typeof Deno !== "undefined" ? Deno.version.deno : typeof Bun !== "undefined" ? Bun.version : process.version), null),
      // Whether timer delays were shortened in this process; without it the log can't tell
      // whether the timings in it are the sample's own.
      timers_shortened: timersShortened,
      eval_hook: !!CONFIG.evalHook,
      tcp_capture: !!CONFIG.tcpCapture,
    });
  })();
} catch (_) {}
