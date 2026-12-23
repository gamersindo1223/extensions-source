// The site's own API client: a route from its route table and its GET helper, which resolves to the
// response body, from the chunks next to the running entry.
//
// The client is wrapped in a Proxy whose ownKeys returns nothing, and the get trap binds its members,
// so neither enumeration nor source inspection finds it. It is therefore found by behaviour: hook
// XMLHttpRequest, call a candidate with a random path, and accept the one that issues
// `GET /api/v1<path>`. Routes are ordinary exported functions, so those are still matched by source.
(matchesRoute) => async () => {
    const FIND_TIMEOUT_MS = 15000;
    const L = (message) => { try { window.__comixLog && window.__comixLog("[site_api] " + message); } catch (e) {} };
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$";

    // Records the next request any candidate issues.
    // Hooked once, on `send`, because the site's own client re-wraps `open` but not `send`:
    // its axios adapter calls `q.open(...)` then `q.send()`, so a `send` hook still sees the
    // URL the client set on the instance.
    if (!window.__comixProbeInstalled) {
        window.__comixProbeInstalled = true;
        const originalSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.send = function () {
            try {
                window.__comixProbeSeen = { method: "GET", url: String(this.__comixProbeUrl || "") };
            } catch (e) {}
            return originalSend.apply(this, arguments);
        };
        const originalOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function (method, url) {
            try {
                this.__comixProbeUrl = String(url || "");
                window.__comixProbeSeen = { method: String(method), url: String(url || "") };
            } catch (e) {}
            return originalOpen.apply(this, arguments);
        };
    }

    const issuesGet = async (owner, key) => {
        const path = "/__comix_probe_" + Math.random().toString(36).slice(2);
        window.__comixProbeSeen = null;
        try {
            await owner[key](path);
        } catch (e) {
            // The 404 this path asks for is the expected outcome.
        }
        const request = window.__comixProbeSeen;
        if (!request) return false;
        const url = request.url;
        return request.method === "GET" && (url === "/api/v1" + path || url.endsWith("/api/v1" + path));
    };

    const isRoute = (value) => typeof value === "function" && matchesRoute(value);

    let announced = false;
    let scanned = 0;
    const find = async () => {
        const scripts = performance.getEntriesByType("resource")
            .map((entry) => entry.name)
            .filter((url) => /\/assets\/.*\.js$/.test(url));
        const entry = scripts.find((url) => /\/main-[^/]+\.js$/.test(url));
        if (!entry) return null;
        if (!announced) {
            announced = true;
            L("entry " + entry.split("/").pop() + ", " + scripts.length + " chunk scripts");
        }
        const directory = entry.slice(0, entry.lastIndexOf("/") + 1);
        for (const url of new Set(scripts.filter((url) => url.startsWith(directory)))) {
            scanned++;
            let moduleExports;
            try {
                moduleExports = await import(url);
            } catch (e) {
                // One failed chunk shouldn't hide the client that lives elsewhere
                L("chunk failed: " + url.split("/").pop());
                continue;
            }
            const values = Object.values(moduleExports).filter((value) => value && typeof value === "object");
            const members = values.flatMap((value) => Object.values(value));

            const route = members.find(isRoute);
            if (!route) continue;

            // Direct members first (fast path), then the Proxy-wrapped client by probing names.
            for (const value of values) {
                for (const key of Object.keys(value)) {
                    if (typeof value[key] !== "function") continue;
                    if (await issuesGet(value, key)) {
                        L("get client found in " + url.split("/").pop() + " after " + scanned + " chunks");
                        return (id, params) => value[key](route(id), { params });
                    }
                }
            }
            for (const value of values) {
                for (let i = 0; i < chars.length; i++) {
                    const single = chars[i];
                    if (typeof value[single] === "function" && await issuesGet(value, single)) {
                        L("get client (probed '" + single + "') in " + url.split("/").pop() + " after " + scanned + " chunks");
                        return (id, params) => value[single](route(id), { params });
                    }
                    for (let j = 0; j < chars.length; j++) {
                        const pair = single + chars[j];
                        if (typeof value[pair] === "function" && await issuesGet(value, pair)) {
                            L("get client (probed '" + pair + "') in " + url.split("/").pop() + " after " + scanned + " chunks");
                            return (id, params) => value[pair](route(id), { params });
                        }
                    }
                }
            }
        }
        return null;
    };

    // The site's chunks keep loading after the page's load event
    const deadline = Date.now() + FIND_TIMEOUT_MS;
    for (;;) {
        const api = await find();
        if (api || Date.now() >= deadline) {
            if (!api) L("no api found within " + FIND_TIMEOUT_MS / 1000 + "s");
            return api;
        }
        await new Promise((resolve) => setTimeout(resolve, 250));
    }
}
