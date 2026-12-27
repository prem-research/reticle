// Browser IO bridge; framing, encryption, and authentication remain in Rust.

// Rust converts Fetch failures to IO errors, losing the original Response.
const gatewayErrors = new WeakMap();
const failedStreams = new WeakSet();

export function ohttpFetchClient(client) {
    return async (input, init) => {
        const request = new Request(input, init);
        if (init?.gatewayErrors !== true) return client.make_request(request);
        const gateway = {};
        gatewayErrors.set(request, gateway);
        try {
            return await client.make_request(request);
        } catch (error) {
            throw gateway.response ?? error;
        }
    };
}

export function ohttpReadable(source) {
    let disposed = false;
    const dispose = () => {
        if (!disposed) {
            disposed = true;
            source.cancel();
            source.free();
        }
    };
    try {
        const stream = new ReadableStream({
            async pull(controller) {
                try {
                    const chunk = await source.next();
                    if (disposed) return;
                    if (chunk === undefined) {
                        controller.close();
                        dispose();
                    } else {
                        controller.enqueue(chunk);
                    }
                } catch (error) {
                    if (!disposed) {
                        failedStreams.add(stream);
                        controller.error(error);
                        dispose();
                    }
                }
            },
            cancel: dispose,
        }, { highWaterMark: 0 });
        return stream;
    } catch (error) {
        dispose();
        throw error;
    }
}

async function bufferBody(body, signal) {
    const reader = body.getReader();
    const abort = () => reader.cancel().catch(() => {});
    signal.addEventListener('abort', abort, { once: true });
    try {
        const chunks = [];
        let length = 0;
        for (;;) {
            if (signal.aborted) throw signal.reason;
            const { done, value } = await reader.read();
            if (signal.aborted) throw signal.reason;
            if (done) break;
            chunks.push(value);
            length += value.byteLength;
        }
        const result = new Uint8Array(length);
        let offset = 0;
        for (const chunk of chunks) {
            result.set(chunk, offset);
            offset += chunk.byteLength;
        }
        return result;
    } finally {
        signal.removeEventListener('abort', abort);
        await reader.cancel().catch(() => {});
        reader.releaseLock();
    }
}

export function ohttpFetch(url, body, request, headers, streamingUploads = false) {
    if (streamingUploads) {
        let duplexRead = false;
        const probe = new Request(url, {
            method: 'POST', body: new ReadableStream(),
            get duplex() { duplexRead = true; return 'half'; },
        });
        if (!duplexRead || probe.headers.has('Content-Type')) {
            throw new TypeError('This browser does not support streaming Fetch uploads');
        }
    }
    const gateway = gatewayErrors.get(request);
    const controller = new AbortController();
    const abort = () => controller.abort(request.signal.reason);
    request.signal.addEventListener('abort', abort, { once: true });
    if (request.signal.aborted) abort();
    // An opted-in error body can outlive the Rust fetch guard.
    const signal = gateway
        ? AbortSignal.any?.([request.signal, controller.signal]) ?? request.signal
        : controller.signal;
    let failure;
    const dispose = () => {
        request.signal.removeEventListener('abort', abort);
        if (!gateway?.response) controller.abort();
        ohttpCancelStream(body);
    };

    async function send() {
        // Fetch errors cannot tell us whether a POST is safe to replay.
        const upload = streamingUploads ? body : await bufferBody(body, controller.signal);
        let response;
        try {
            response = await fetch(url, {
                method: 'POST', body: upload,
                ...(streamingUploads ? { duplex: 'half' } : {}),
                headers,
                redirect: 'error', credentials: 'omit', cache: 'no-store',
                referrerPolicy: 'no-referrer', signal,
            });
        } catch (error) {
            if (!failedStreams.has(body)) failure = 'network';
            throw error;
        }
        if (gateway && response.url === url && !response.redirected &&
            response.status >= 400 && response.status <= 599) {
            gateway.response = response;
            throw new TypeError('OHTTP gateway rejected the request');
        }
        return response;
    }

    return {
        response: send(), dispose,
        get failure() { return request.signal.aborted ? 'cancelled' : failure; },
    };
}

export function ohttpFetchPromise(handle) { return handle.response; }
export function ohttpFetchFailure(handle) { return handle.failure; }
export function ohttpAbortFetch(handle) { handle.dispose(); }
export function ohttpCancelStream(stream) { stream.cancel().catch(() => {}); }
export function ohttpGetReader(stream) { return stream.getReader(); }
export async function ohttpRead(reader) {
    const result = await reader.read();
    return result.done ? undefined : result.value;
}
export function ohttpReleaseReader(reader) {
    reader.cancel().catch(() => {});
    reader.releaseLock();
}
export function ohttpRequestBody(request) { return request.body; }
export function ohttpResponseBody(response) { return response.body; }
export function ohttpResponse(body, status, headers) {
    return new Response(body, { status, headers });
}
