export async function fetchAttestation(url, authorization, timeout) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
        const response = await fetch(url, {
            headers: { Authorization: authorization },
            credentials: 'omit', cache: 'no-store',
            referrerPolicy: 'no-referrer', signal: controller.signal,
        });
        const body = new Uint8Array(await response.arrayBuffer());
        return { ok: response.ok, headers: Array.from(response.headers), body };
    } finally {
        clearTimeout(timer);
        controller.abort();
    }
}
