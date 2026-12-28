use async_once_cell::OnceCell;
use attestation_protocol::report::CvmNonce;
use libattest::{bail, error::Context};
use reqwest::Url;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Request,
    js_sys::{self, Promise},
};

use crate::{Client, ClientBuilder};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = globalThis, js_name = fetch)]
    fn js_fetch(input: &Request) -> Promise;

    #[wasm_bindgen(js_namespace = globalThis, js_name = fetch)]
    fn js_fetch_with_init(input: &Request, init: &JsValue) -> Promise;
}

static FETCH_CLIENT: OnceCell<Client> = OnceCell::new();

#[wasm_bindgen(js_name = fetch)]
pub async fn fetch(input: JsValue, init: Option<JsValue>) -> Result<JsValue, JsValue> {
    let request = if let Some(url) = input.as_string() {
        Request::new_with_str(&url)?
    } else {
        input
            .dyn_into::<Request>()
            .map_err(|_| js_sys::TypeError::new("expected a URL or Request"))?
    };

    let origin = fetch_origin(&request)?;
    let client = FETCH_CLIENT
        .get_or_try_init(async { ClientBuilder::new(origin.as_str()).build().await })
        .await?;
    let nonce = CvmNonce::generate();
    let response = client
        .fetch_attestation(&origin, &nonce, client.timeout)
        .await?;
    client.verify_report(&response.report, nonce).await?;

    let promise = match init {
        None => js_fetch(&request),
        Some(init) => js_fetch_with_init(&request, &init),
    };

    JsFuture::from(promise).await
}

fn fetch_origin(request: &Request) -> libattest::Result<Url> {
    let url = Url::parse(&request.url()).context("failed parsing url from fetch request")?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!(exposed: "fetch requires an HTTP(S) URL");
    }
    Ok(url.join("/")?)
}
