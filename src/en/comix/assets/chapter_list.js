// Reads the chapter rows rendered on the current title page.
//
// The API answers with an encrypted envelope (`{"e": "..."}`) that only the site's own bundle
// can decrypt, and the client that does it is a Proxy-wrapped object that cannot be found by
// name or source. So the list is read from the DOM the bundle renders.
//
// Paging is driven by the caller: the site's own pager is a URL parameter, and loading
// `?page=N` renders page N. That is faster and more reliable than tapping a button that a
// sticky header can cover.
//
// Called as: (passPayloadName)
(pass) => {
    const SECTION_TIMEOUT_MS = 45000;
    const L = (message) => { try { window.__comixLog && window.__comixLog("[chapters] " + message); } catch (e) {} };
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const section = () => document.querySelector(".mpage__chapters");

    // One rendered row -> the API's chapter shape. The row is:
    //   <div class="mchap-row">
    //     <a class="mchap-row__primary" href="/title/<slug>/<id>-chapter-<num>">
    //       <span class="mchap-row__ch">Ch.311.2</span><span class="mchap-row__title">Return</span>
    //     </a>
    //     <div class="mchap-row__secondary">
    //       <a class="mchap-row__uploader"><span>Omniscient_One</span></a>
    //       <span class="mchap-row__likes">259</span> · 6d ago
    //     </div>
    //   </div>
    const readRow = (row) => {
        try {
            const link = row.querySelector("a.mchap-row__primary") || row.querySelector("a[href*='-chapter-']");
            if (!link) return null;
            const href = link.getAttribute("href") || "";
            const match = href.match(/\/title\/([^/]+)\/(\d+)-chapter-([\d.]+)/);
            if (!match) return null;
            const id = Number(match[2]);
            const number = Number(match[3]);
            if (!Number.isFinite(id) || !Number.isFinite(number)) return null;

            // Attribution is inconsistent in the site's own markup: most rows carry an
            // uploader link, but official rows often render the publisher as plain text and
            // some community rows have no uploader element at all. Falling back to the row's
            // secondary block (minus the vote count and the date) recovers those, instead of
            // reporting "Unknown" for a row that visibly names a group.
            const uploaderEl = row.querySelector(".mchap-row__uploader span") ||
                row.querySelector(".mchap-row__uploader") ||
                row.querySelector("a[href^='/u/']") ||
                row.querySelector("a[href^='/group']");
            let groupName = uploaderEl ? (uploaderEl.innerText || "").trim() : "";
            if (!groupName) {
                const secondaryEl = row.querySelector(".mchap-row__secondary");
                if (secondaryEl) {
                    groupName = (secondaryEl.innerText || "")
                        // Date first: stripping digits first turns "6d ago" into "d ago"
                        // and leaves that garbage as the group name.
                        .replace(/\d+\s*(?:s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|day|days|w|wk|wks|weeks?|mo|mos|month|months?|y|yr|yrs|years?)\s*ago/gi, " ")
                        .replace(/\d[\d,]*\s*(?:likes?|votes?)?/gi, " ")
                        .replace(/·/g, " ")
                        .replace(/\s+/g, " ")
                        .trim();
                    // A lone separator or leftover noise is not a group name.
                    if (groupName.length < 2 || /^[\s·.,-]*$/.test(groupName)) groupName = "";
                }
            }
            const likesText = row.querySelector(".mchap-row__likes")?.innerText?.trim() || "";
            const votes = Number((likesText.match(/\d+/) || ["0"])[0]);
            const secondary = row.querySelector(".mchap-row__secondary")?.innerText || "";
            const dateText = (secondary.match(/(\d+\s*[a-z]+\s*ago)/i) || [""])[0];
            const official = /official/i.test(groupName) || row.querySelector(".mchap-row__official") != null;

            return {
                id,
                url: href,
                number,
                name: (row.querySelector(".mchap-row__title")?.innerText || "").trim(),
                votes,
                createdAtFormatted: dateText,
                group: groupName ? { id: null, name: groupName } : null,
                isOfficial: official,
            };
        } catch (e) {
            return null;
        }
    };

    const activePage = () => {
        const active = section()?.querySelector(".npager__num.is-active");
        return active ? Number(active.textContent.trim()) : null;
    };

    const lastPage = () => {
        const numbers = [...(section()?.querySelectorAll(".npager__num") || [])]
            .map((b) => Number(b.textContent.trim()))
            .filter((n) => Number.isFinite(n));
        return numbers.length ? Math.max(...numbers) : null;
    };

    const read = async () => {
        const deadline = Date.now() + SECTION_TIMEOUT_MS;
        while (Date.now() < deadline) {
            const container = section();
            if (container && container.querySelector(".mchap-row, .uempty")) break;
            await sleep(200);
        }
        const container = section();
        if (!container) return { chapters: [], complete: false, error: "The chapter list didn't load" };

        const chapters = [];
        for (const row of container.querySelectorAll(".mchap-row")) {
            const chapter = readRow(row);
            if (chapter) chapters.push(chapter);
        }
        const page = activePage();
        const last = lastPage();
        L("page " + page + "/" + last + ": " + chapters.length + " rows");
        pass(JSON.stringify({
            chapters,
            complete: last != null && page != null && page >= last,
            page: page,
            lastPage: last,
            error: chapters.length === 0 ? "No chapter rows on the page" : null,
        }));
    };

    read().catch((e) => pass(JSON.stringify({
        chapters: [],
        complete: false,
        page: null,
        lastPage: null,
        error: (e && e.message) || String(e),
    })));
}
