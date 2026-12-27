export function startAttestation(timeout) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort('timeout'), timeout);
    return {
        signal: controller.signal,
        dispose() {
            clearTimeout(timer);
            controller.abort();
        },
    };
}

export async function fetchAttestation(handle, url, authorization) {
    const { signal } = handle;
    try {
        const options = authorization === undefined ? {} : {
            headers: { Authorization: authorization },
            credentials: 'omit', cache: 'no-store',
            referrerPolicy: 'no-referrer',
        };
        const response = await fetch(url, { ...options, signal });
        handle.response = response;
        return { status: response.status, headers: Array.from(response.headers) };
    } catch {
        throw signal.reason ?? 'network';
    }
}

export async function readAttestation({ response, signal }) {
    try {
        const bytes = await response.arrayBuffer();
        if (signal.aborted) throw signal.reason;
        return new Uint8Array(bytes);
    } catch {
        throw signal.reason ?? 'interrupted';
    }
}

export function disposeAttestation(handle) { handle.dispose(); }
