export async function fetchAttestation(url, authorization, signal, timeout) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    if (signal?.aborted) throw new Error('Attestation cancelled');
    signal?.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(abort, timeout);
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
        signal?.removeEventListener('abort', abort);
        controller.abort();
    }
}
