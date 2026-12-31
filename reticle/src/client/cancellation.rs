use libattest::error::AttestationError;
use thiserror::Error;
use wasm_bindgen::prelude::*;

use web_sys::{AbortSignal, js_sys::Function};

#[wasm_bindgen]
#[derive(Error, Debug, Clone)]
#[error("The future has been aborted by an AbortSignal")]
/// Re-defined Aborted futures type for
/// javascript error matching
pub struct Aborted;

pub(super) async fn with_abort<T>(
    signal: Option<AbortSignal>,
    future: impl Future<Output = Result<T, AttestationError>>,
) -> Result<T, AttestationError> {
    let Some(signal) = signal else {
        return future.await;
    };

    // The browser does not replay abort events for newly attached listeners.
    if signal.aborted() {
        return Err(AttestationError::with_root(Aborted));
    }

    let (future, handle) = futures::future::abortable(future);
    let closure = Closure::<dyn Fn()>::new(move || handle.abort());
    let callback = closure.as_ref().unchecked_ref();
    let _guard = CallbackGuard::register(&signal, callback);

    future
        .await
        .map_err(|_| AttestationError::with_root(Aborted))?
}

struct CallbackGuard<'a> {
    callback: &'a Function,
    signal: &'a AbortSignal,
}

impl<'a> CallbackGuard<'a> {
    pub fn register(signal: &'a AbortSignal, callback: &'a Function) -> Self {
        signal
            .add_event_listener_with_callback("abort", callback)
            .ok();

        Self { signal, callback }
    }
}

impl<'a> Drop for CallbackGuard<'a> {
    fn drop(&mut self) {
        self.signal
            .remove_event_listener_with_callback("abort", self.callback)
            .ok();
    }
}
