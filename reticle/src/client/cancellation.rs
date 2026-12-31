use thiserror::Error;
use wasm_bindgen::prelude::*;

use web_sys::{AbortSignal, js_sys::Function};

#[wasm_bindgen]
#[derive(Error, Debug, Clone)]
#[error("The future has been aborted by an AbortSignal")]
/// Re-defined Aborted futures type for
/// javascript error matching
pub struct Aborted;

pub struct Aborter {
    signal: AbortSignal,
}

impl Aborter {
    pub fn new(signal: AbortSignal) -> Self {
        Self { signal }
    }

    pub async fn run<T>(&self, future: impl Future<Output = T>) -> Result<T, Aborted> {
        // browser doesn't reply events so we check
        // if it already is aborted before starting
        if self.signal.aborted() {
            return Err(Aborted);
        }

        let (fut, handle) = futures::future::abortable(future);

        let closure = Closure::<dyn Fn()>::new(move || handle.abort());
        let closure = closure.as_ref().unchecked_ref();

        let _guard = CallbackGuard::register(&self.signal, &closure);
        fut.await.map_err(|_| Aborted)
    }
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
