(siteApi, chapterId, pass, reject) => {
    const OVERALL_TIMEOUT_MS = 90000;
    const L = (message) => { try { window.__comixLog && window.__comixLog("[pages] " + message); } catch (e) {} };
    const findChapter = siteApi((route) => typeof route === "function" &&
        /^\(?[\w$]+\)?=>`\/chapters\/\$\{[\w$]+\}`$/.test(String(route)));
    const isPages = (value) => value &&
        Array.isArray(value.items) &&
        value.items.length > 0 &&
        value.items.every((item) => item && typeof item.url === "string");
    const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    const read = async () => {
        const deadline = Date.now() + OVERALL_TIMEOUT_MS;
        // The reader page's chunks keep loading after the page's load event
        let chapter = null;
        let finds = 0;
        while (!chapter && Date.now() < deadline) {
            chapter = await findChapter();
            finds++;
            if (!chapter && finds === 1) L("site api not up yet, retrying");
            if (!chapter) await wait(1000);
        }
        if (!chapter) return reject("Could not find the site's chapter API");
        L("site api found after " + finds + " tries");

        let result = null;
        let failure = null;
        let calls = 0;
        while (result === null && Date.now() < deadline) {
            try {
                result = await chapter(chapterId);
                L("chapters call ok (attempt " + (calls + 1) + ")");
            } catch (e) {
                failure = e;
                calls++;
                L("chapters call failed (attempt " + calls + "): " + (e && (e.message || e)));
                await wait(2500);
            }
        }
        if (result === null) {
            const status = failure && failure.response && failure.response.status;
            return reject(`Chapter pages failed: ${status ? `HTTP ${status}` : failure && failure.message || failure}`);
        }

        // The site's reader takes the pages either as an object or as a bare array
        const pages = [result, ...Object.values(result || {})]
            .map((value) => Array.isArray(value) ? { items: value } : value)
            .find(isPages);
        if (!pages) return reject("Chapter pages came back in a shape the extension doesn't recognise");
        L("pages: " + pages.items.length + " items");
        pass(JSON.stringify(pages));
    };

    read().catch((e) => reject(`Chapter pages failed: ${e && e.message || e}`));
}
