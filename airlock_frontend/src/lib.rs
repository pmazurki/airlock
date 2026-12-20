pub mod crypto;
pub mod keygen;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};
use web_sys::{
    CredentialCreationOptions, CredentialRequestOptions, EventSource, MessageEvent, Notification,
    NotificationPermission, Request, RequestCache, RequestInit, RequestMode, Response,
};

// --- 1. DATA CONVERSION ---

fn to_uint8array(_window: &web_sys::Window, val: &JsValue) -> Result<js_sys::Uint8Array, JsValue> {
    if js_sys::Array::is_array(val) {
        return Ok(js_sys::Uint8Array::from(val.clone()));
    }

    if let Some(s) = val.as_string() {
        match URL_SAFE_NO_PAD.decode(s.as_bytes()) {
            Ok(bytes) => {
                let js_arr = js_sys::Uint8Array::from(&bytes[..]);
                Ok(js_arr)
            }
            Err(e) => {
                web_sys::console::error_1(&JsValue::from_str(&format!(
                    "Base64 decode error: {:?}",
                    e
                )));
                Err(JsValue::from_str("Base64 challenge decode error"))
            }
        }
    } else {
        Err(JsValue::from_str(
            "Unsupported data format (expected Array or Base64String)",
        ))
    }
}

fn buf_to_base64url(val: &JsValue) -> String {
    let arr = js_sys::Uint8Array::new(val);
    let mut bytes = vec![0u8; arr.length() as usize];
    arr.copy_to(&mut bytes);
    URL_SAFE_NO_PAD.encode(&bytes)
}

// --- 2. STRUCTURE FIXER ---

fn fix_binary_fields(window: &web_sys::Window, obj: &JsValue) -> Result<(), JsValue> {
    let chall_key = JsValue::from_str("challenge");
    if js_sys::Reflect::has(obj, &chall_key)? {
        let val = js_sys::Reflect::get(obj, &chall_key)?;
        let fixed = to_uint8array(window, &val)?;
        js_sys::Reflect::set(obj, &chall_key, &fixed)?;
    }

    let user_key = JsValue::from_str("user");
    if js_sys::Reflect::has(obj, &user_key)? {
        let user_obj = js_sys::Reflect::get(obj, &user_key)?;
        let id_key = JsValue::from_str("id");
        if js_sys::Reflect::has(&user_obj, &id_key)? {
            let val = js_sys::Reflect::get(&user_obj, &id_key)?;
            let fixed = to_uint8array(window, &val)?;
            js_sys::Reflect::set(&user_obj, &id_key, &fixed)?;
        }
    }

    for list_name in ["allowCredentials", "excludeCredentials"] {
        let list_key = JsValue::from_str(list_name);
        if js_sys::Reflect::has(obj, &list_key)? {
            let list_val = js_sys::Reflect::get(obj, &list_key)?;
            if js_sys::Array::is_array(&list_val) {
                let list = js_sys::Array::from(&list_val);
                let id_key = JsValue::from_str("id");
                for item in list.iter() {
                    if js_sys::Reflect::has(&item, &id_key)? {
                        let val = js_sys::Reflect::get(&item, &id_key)?;
                        let fixed = to_uint8array(window, &val)?;
                        js_sys::Reflect::set(&item, &id_key, &fixed)?;
                    }
                }
            }
        }
    }

    // Fix extensions.prf.eval.first (base64url → Uint8Array required by WebAuthn API).
    if let Ok(ext) = js_sys::Reflect::get(obj, &JsValue::from_str("extensions")) {
        if let Ok(prf) = js_sys::Reflect::get(&ext, &JsValue::from_str("prf")) {
            if let Ok(eval) = js_sys::Reflect::get(&prf, &JsValue::from_str("eval")) {
                let first_key = JsValue::from_str("first");
                if let Ok(val) = js_sys::Reflect::get(&eval, &first_key) {
                    if val.as_string().is_some() {
                        if let Ok(fixed) = to_uint8array(window, &val) {
                            let _ = js_sys::Reflect::set(&eval, &first_key, &fixed);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

// --- 3. MAIN LOGIC ---

#[wasm_bindgen(start)]
pub async fn run() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("window"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("document"))?;
    // Render into the #app card (keeps the page shell / brand header); fall back to body.
    let body: web_sys::HtmlElement = document
        .get_element_by_id("app")
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        .or_else(|| document.body())
        .ok_or_else(|| JsValue::from_str("app or body"))?;
    let res = run_inner(window, document.clone(), body.clone()).await;
    if let Err(e) = &res {
        web_sys::console::error_1(e);
        // Do not overwrite a sheet that shows its own error message.
        if document.get_element_by_id("overlay").is_none() {
            set_html(&body, &error_card("Something went wrong", e, false));
        }
    }
    res
}

async fn run_inner(
    window: web_sys::Window,
    document: web_sys::Document,
    body: web_sys::HtmlElement,
) -> Result<(), JsValue> {
    set_html(
        &body,
        "<div class='center'><div class='spinner'></div><p class='lead'>Connecting…</p></div>",
    );

    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);

    take_bridge_token(&window);
    let ch_headers = web_sys::Headers::new()?;
    add_bridge_token(&ch_headers)?;
    opts.set_headers(&ch_headers);
    let request = Request::new_with_str_and_init("/challenge", &opts)?;
    let raw: Response = JsFuture::from(window.fetch_with_request(&request))
        .await?
        .dyn_into()?;
    if raw.status() == 403 {
        // One-shot bridge without the code from the link (e.g. a bookmark instead of the terminal link).
        let (title, lead) = if prefers_polish(&window) {
            (
                "Otwórz link z terminala",
                "Ta strona potrzebuje jednorazowego kodu, który jest w linku wypisanym przez airlock w terminalu.",
            )
        } else {
            (
                "Open the link from the terminal",
                "This page needs the one-time code included in the link airlock printed in the terminal.",
            )
        };
        set_html(
            &body,
            &format!(
                "<div class='center'><div class='big-ico bad'><i class='ic ic-lock'></i></div>\
                 <h2>{title}</h2><p class='lead'>{lead}</p></div>"
            ),
        );
        return Ok(());
    }
    let resp = ensure_ok(raw.into()).await?;
    let json = JsFuture::from(resp.json()?).await?;

    let mode = js_sys::Reflect::get(&json, &JsValue::from_str("mode"))?
        .as_string()
        .unwrap_or_default();

    // Listen mode: persistent approval bridge — no challenge yet, just wait for events.
    if mode == "listen" {
        return run_listen_mode(window, document, body).await;
    }

    let pk_key = JsValue::from_str("publicKey");
    let options = if js_sys::Reflect::has(&json, &pk_key)? {
        js_sys::Reflect::get(&json, &pk_key)?
    } else {
        json.clone()
    };

    if let Err(e) = fix_binary_fields(&window, &options) {
        web_sys::console::error_1(&e);
        set_html(&body, "<div class='center'><div class='big-ico bad'><i class='ic ic-x'></i></div><h2 class='t-danger'>Decode error</h2></div>");
        return Err(e);
    }

    // Seal mode: full crypto stays in browser — agent never sees plaintext.
    if mode == "seal" {
        return run_seal_mode(&window, &document, &body, &json, options, "/verify", None).await;
    }

    // Unseal mode: PRF → unwrap DEK → decrypt values → SalsaBox → daemon.
    if mode == "unseal" {
        return run_unseal_mode(&window, &document, &body, &json, options, None).await;
    }

    // Migrate mode: Tier A plaintext → PRF re-seal → Tier C.
    if mode == "migrate" {
        return run_migrate_mode(&window, &document, &body, &json, options).await;
    }

    // Recover mode: recovery code → unwrap DEK → re-seal under new PRF passkey.
    if mode == "recover" {
        return run_recover_mode(&window, &document, &body, &json, options).await;
    }

    // Add PRF wrap: two sequential Touch IDs → add second passkey wrap.
    if mode == "add_prf_wrap" {
        return run_add_prf_wrap_mode(&window, &document, &body, &json, options).await;
    }

    // Another passkey: a clear warning and an explicit button before the request for an
    // existing passkey — so it cannot be mistaken for a login.
    if mode == "register-auth" {
        let alias = js_sys::Reflect::get(&json, &JsValue::from_str("data"))
            .ok()
            .and_then(|d| js_sys::Reflect::get(&d, &JsValue::from_str("alias")).ok())
            .and_then(|a| a.as_string())
            .unwrap_or_default();
        let alias = html_escape(&alias);
        let (title, lead, warn, btn) = if prefers_polish(&window) {
            (
                "Dodać nowy passkey?",
                "Ktoś na tym komputerze chce dodać do Airlocka passkey o nazwie",
                "Nowy passkey będzie mógł zatwierdzać prośby i odblokowywać sekrety. \
                 Jeśli to nie Ty, zamknij tę kartę.",
                "Potwierdź obecnym passkeyem — Touch ID",
            )
        } else {
            (
                "Add a new passkey?",
                "Someone on this computer wants to add a passkey to Airlock named",
                "The new passkey will be able to approve requests and unlock secrets. \
                 If this wasn't you, close this tab.",
                "Confirm with your current passkey — Touch ID",
            )
        };
        set_html(
            &body,
            &format!(
                "<div class='card'><div class='center'><div class='big-ico bad'><i class='ic ic-key'></i></div>\
                 <h2>{title}</h2><p class='lead'>{lead} <b>{alias}</b>.</p>\
                 <p class='lead t-danger'>{warn}</p>\
                 <button id='register-auth-go' class='btn'>{btn}</button></div></div>"
            ),
        );
        wait_choice(&document, &["register-auth-go"]).await?;
    }

    set_html(
        &body,
        "<div class='center'><div class='spinner'></div><p class='lead'>Use Touch ID</p></div>",
    );

    let navigator = window.navigator();
    let credentials = navigator.credentials();
    let user_key = JsValue::from_str("user");
    let is_reg = js_sys::Reflect::has(&options, &user_key)?;

    let cred = if is_reg {
        let opts = CredentialCreationOptions::new();
        opts.set_public_key(&options.unchecked_into());
        JsFuture::from(credentials.create_with_options(&opts)?).await?
    } else {
        let opts = CredentialRequestOptions::new();
        opts.set_public_key(&options.unchecked_into());
        JsFuture::from(credentials.get_with_options(&opts)?).await?
    };

    // After registration, detect PRF support from authenticator extension results.
    let prf_capable = if mode == "register-prf" {
        let get_ext_val =
            js_sys::Reflect::get(&cred, &JsValue::from_str("getClientExtensionResults"))?;
        if !get_ext_val.is_undefined() && !get_ext_val.is_null() {
            let f: js_sys::Function = get_ext_val.unchecked_into();
            match f.call0(&cred) {
                Ok(ext) => {
                    let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))
                        .unwrap_or(JsValue::UNDEFINED);
                    if !prf.is_undefined() && !prf.is_null() {
                        js_sys::Reflect::get(&prf, &JsValue::from_str("enabled"))
                            .ok()
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    } else {
                        false
                    }
                }
                Err(_) => false,
            }
        } else {
            false
        }
    } else {
        false
    };

    let raw_id = js_sys::Reflect::get(&cred, &JsValue::from_str("rawId"))?;
    let id = js_sys::Reflect::get(&cred, &JsValue::from_str("id"))?
        .as_string()
        .unwrap_or_default();
    let type_ = js_sys::Reflect::get(&cred, &JsValue::from_str("type"))?
        .as_string()
        .unwrap_or_default();
    let response = js_sys::Reflect::get(&cred, &JsValue::from_str("response"))?;

    let mut response_map = serde_json::Map::new();

    let client_data = js_sys::Reflect::get(&response, &JsValue::from_str("clientDataJSON"))?;
    response_map.insert(
        "clientDataJSON".to_string(),
        serde_json::json!(buf_to_base64url(&client_data)),
    );

    let att_obj_key = JsValue::from_str("attestationObject");
    if js_sys::Reflect::has(&response, &att_obj_key)? {
        let att_obj = js_sys::Reflect::get(&response, &att_obj_key)?;
        response_map.insert(
            "attestationObject".to_string(),
            serde_json::json!(buf_to_base64url(&att_obj)),
        );
    }

    let auth_data_key = JsValue::from_str("authenticatorData");
    if js_sys::Reflect::has(&response, &auth_data_key)? {
        let auth_data = js_sys::Reflect::get(&response, &auth_data_key)?;
        let signature = js_sys::Reflect::get(&response, &JsValue::from_str("signature"))?;

        response_map.insert(
            "authenticatorData".to_string(),
            serde_json::json!(buf_to_base64url(&auth_data)),
        );
        response_map.insert(
            "signature".to_string(),
            serde_json::json!(buf_to_base64url(&signature)),
        );

        let user_handle_key = JsValue::from_str("userHandle");
        if js_sys::Reflect::has(&response, &user_handle_key)? {
            let uh = js_sys::Reflect::get(&response, &user_handle_key)?;
            if !uh.is_null() {
                response_map.insert(
                    "userHandle".to_string(),
                    serde_json::json!(buf_to_base64url(&uh)),
                );
            }
        }
    }

    let mut payload = serde_json::json!({
        "id": id,
        "rawId": buf_to_base64url(&raw_id),
        "type": type_,
        "response": response_map,
    });
    if prf_capable {
        payload["prf_capable"] = serde_json::json!(true);
    }

    let req_opts = RequestInit::new();
    req_opts.set_method("POST");
    req_opts.set_mode(RequestMode::Cors);
    req_opts.set_body(&JsValue::from_str(&payload.to_string()));

    let headers = web_sys::Headers::new()?;
    headers.set("Content-Type", "application/json")?;
    add_bridge_token(&headers)?;
    req_opts.set_headers(&headers);

    let request = Request::new_with_str_and_init("/verify", &req_opts)?;
    ensure_ok(JsFuture::from(window.fetch_with_request(&request)).await?).await?;

    set_html(&body, "<div class='center'><div class='big-ico ok'><i class='ic ic-check'></i></div><h2 class='t-ok'>Done</h2><p class='lead'>You can close this tab.</p></div>");
    Ok(())
}

// --- SEAL MODE: enter the secret in the browser, PRF + encryption on the JS side ---

async fn run_seal_mode(
    window: &web_sys::Window,
    document: &web_sys::Document,
    body: &web_sys::HtmlElement,
    json: &JsValue,
    options: JsValue,
    submit_path: &str,
    daemon_token: Option<String>,
) -> Result<(), JsValue> {
    use zeroize::Zeroizing;

    // Read SealChallengeData injected at root of challenge JSON.
    let data_val = js_sys::Reflect::get(json, &JsValue::from_str("data"))?;
    let prf_eval_salt_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("prf_eval_salt"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_id_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("credential_id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();

    let data_str = |name: &str| {
        js_sys::Reflect::get(&data_val, &JsValue::from_str(name))
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default()
    };
    // `generate` = the value is generated here instead of typed in (`admin generate`).
    let gen_kind = Some(data_str("generate")).filter(|k| !k.is_empty());
    if let Some(kind) = &gen_kind {
        if keygen::random_len(kind).is_none() {
            return Err(JsValue::from_str(&format!("unknown key kind: {kind}")));
        }
    }
    let gen_alias = data_str("alias");
    let gen_key = data_str("key");
    let gen_request = js_sys::Reflect::get(&data_val, &JsValue::from_str("request_id"))
        .ok()
        .and_then(|v| v.as_f64())
        .map(|n| format!(" · request #{n}"))
        .unwrap_or_default();

    // Value form. In listener mode (sheet) there is also a "Cancel" button.
    let cancel = if daemon_token.is_some() {
        "<button id=\"seal-cancel\" class=\"btn secondary\">Cancel</button>"
    } else {
        ""
    };
    let manual_value: Option<Zeroizing<String>> = if let Some(kind) = &gen_kind {
        set_html(
            body,
            &format!(
                r#"<h2>Generate secret?</h2>
  <p class="lead">New <code>{kind}</code> key for <code>{alias}</code> → <code>{key}</code>{req}.</p>
  <p class="hint">The value is created on this device and immediately encrypted under your passkey. Neither you, the agent nor the daemon will ever see it — only the public part is shown on screen.</p>
  <div class="btn-row">{cancel}<button id="submit-btn" class="btn">Generate — Touch ID</button></div>"#,
                kind = html_escape(kind),
                alias = html_escape(&gen_alias),
                key = html_escape(&gen_key),
                req = html_escape(&gen_request),
            ),
        );
        if wait_choice(document, &["submit-btn", "seal-cancel"]).await? == "seal-cancel" {
            close_overlay(document);
            return Ok(());
        }
        None
    } else {
        set_html(
            body,
            &format!(
                r#"<h2>Secret value</h2>
  <p class="lead">It will be encrypted on this device. The agent and the daemon will not see it.</p>
  <input type="password" id="secret-input" class="input" placeholder="Value…" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" autofocus>
  <p class="hint t-danger" id="seal-err" hidden>The value cannot be empty.</p>
  <div class="btn-row">{cancel}<button id="submit-btn" class="btn">Encrypt — Touch ID</button></div>"#
            ),
        );

        // Loop until the value is non-empty. After the click NOTHING waits on the network before get() (iOS).
        let v: Zeroizing<String> = loop {
            if wait_choice(document, &["submit-btn", "seal-cancel"]).await? == "seal-cancel" {
                close_overlay(document);
                return Ok(());
            }
            let input = document
                .get_element_by_id("secret-input")
                .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok());
            let v = Zeroizing::new(input.as_ref().map(|i| i.value()).unwrap_or_default());
            if !v.is_empty() {
                // The value does not stay in the DOM (the copy in the JS string disappears with GC).
                if let Some(i) = input {
                    i.set_value("");
                }
                break v;
            }
            if let Some(e) = document.get_element_by_id("seal-err") {
                let _ = e.remove_attribute("hidden");
            }
        };
        Some(v)
    };

    set_html(
        body,
        "<div class='center'><div class='spinner'></div><p class='lead'>Touch ID…</p></div>",
    );

    // WebAuthn get() — options already have prf.eval.first converted to Uint8Array.
    let req_opts = CredentialRequestOptions::new();
    req_opts.set_public_key(&options.unchecked_into());
    let cred = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts)?,
    )
    .await?;

    // Read PRF output: cred.getClientExtensionResults().prf.results.first
    let prf_output_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf_output_arr.length() != 32 {
        return Err(JsValue::from_str(
            "PRF output must be 32 bytes — is this a PRF-capable passkey?",
        ));
    }
    let mut prf_output = Zeroizing::new([0u8; 32]);
    prf_output_arr.copy_to(prf_output.as_mut());

    // Value: typed in or generated now (only in WASM memory, never in the DOM).
    let (secret_value, public): (Zeroizing<String>, Option<String>) = match manual_value {
        Some(v) => (v, None),
        None => {
            let kind = gen_kind.as_deref().unwrap_or_default();
            let n =
                keygen::random_len(kind).ok_or_else(|| JsValue::from_str("unknown key kind"))?;
            let mut rnd = Zeroizing::new(vec![0u8; n]);
            crypto::fill_random(rnd.as_mut_slice())?;
            let g = keygen::generate(kind, &gen_alias, &rnd).map_err(|e| JsValue::from_str(&e))?;
            (g.value, Some(g.public))
        }
    };

    // --- Envelope encryption ---
    let mut dek = Zeroizing::new([0u8; 32]);
    crypto::fill_random(dek.as_mut())?;

    let (value_iv, value_ct) = crypto::aes_gcm_seal(&dek, secret_value.as_bytes())?;

    // PRF wrap
    let mut hkdf_salt = [0u8; 32];
    crypto::fill_random(&mut hkdf_salt)?;
    let kwk = crypto::hkdf_kwk(&*prf_output, &hkdf_salt, crypto::PRF_KWK_INFO);
    let (wrap_iv, wrapped_dek_bytes) = crypto::aes_gcm_seal(&kwk, &*dek)?;
    drop(kwk);

    // Recovery wrap
    let mut rec_bytes = Zeroizing::new([0u8; 20]);
    crypto::fill_random(rec_bytes.as_mut())?;
    let rec_code = URL_SAFE_NO_PAD.encode(rec_bytes.as_ref());
    let mut rec_salt = [0u8; 32];
    crypto::fill_random(&mut rec_salt)?;
    let kwk_rec = crypto::hkdf_kwk(rec_bytes.as_ref(), &rec_salt, crypto::RECOVERY_KWK_INFO);
    let (rec_wrap_iv, rec_wrapped_dek) = crypto::aes_gcm_seal(&kwk_rec, &*dek)?;
    drop(kwk_rec);
    drop(rec_bytes);
    drop(dek);

    // Build WebAuthn assertion
    let raw_id = js_sys::Reflect::get(&cred, &JsValue::from_str("rawId"))?;
    let cred_id = js_sys::Reflect::get(&cred, &JsValue::from_str("id"))?
        .as_string()
        .unwrap_or_default();
    let cred_type = js_sys::Reflect::get(&cred, &JsValue::from_str("type"))?
        .as_string()
        .unwrap_or_default();
    let resp = js_sys::Reflect::get(&cred, &JsValue::from_str("response"))?;
    let client_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("clientDataJSON"),
    )?);
    let auth_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("authenticatorData"),
    )?);
    let sig_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("signature"),
    )?);

    let seal_submit = serde_json::json!({
        "public": public,
        "value_iv":  URL_SAFE_NO_PAD.encode(value_iv),
        "value_ct":  URL_SAFE_NO_PAD.encode(&value_ct),
        "wraps": [
            {
                "method": "prf",
                "credential_id": cred_id_b64,
                "prf_eval_salt": prf_eval_salt_b64,
                "hkdf_salt": URL_SAFE_NO_PAD.encode(hkdf_salt),
                "iv": URL_SAFE_NO_PAD.encode(wrap_iv),
                "wrapped_dek": URL_SAFE_NO_PAD.encode(&wrapped_dek_bytes),
                "label": "primary"
            },
            {
                "method": "recovery",
                "credential_id": null,
                "prf_eval_salt": null,
                "hkdf_salt": URL_SAFE_NO_PAD.encode(rec_salt),
                "iv": URL_SAFE_NO_PAD.encode(rec_wrap_iv),
                "wrapped_dek": URL_SAFE_NO_PAD.encode(&rec_wrapped_dek),
                "label": "recovery"
            }
        ],
        "assertion": {
            "id": cred_id,
            "rawId": buf_to_base64url(&raw_id),
            "type": cred_type,
            "response": {
                "clientDataJSON": client_data_b64,
                "authenticatorData": auth_data_b64,
                "signature": sig_b64
            }
        }
    });

    // POST SealSubmit. Listener path wraps with daemon_token; ephemeral path sends raw.
    let post_body = match &daemon_token {
        Some(tok) => serde_json::json!({
            "daemon_token": tok,
            "seal_submit": seal_submit.to_string(),
        })
        .to_string(),
        None => seal_submit.to_string(),
    };
    let post_init = RequestInit::new();
    post_init.set_method("POST");
    post_init.set_mode(RequestMode::Cors);
    post_init.set_body(&JsValue::from_str(&post_body));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post_init.set_headers(&hdrs);
    ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init(submit_path, &post_init)?),
        )
        .await?,
    )
    .await?;

    // Show recovery code — only time it will ever be displayed.
    // In listener mode add a button to return to the live view (no page reload).
    let back = if daemon_token.is_some() {
        "<button id=\"back-to-listen\" class=\"btn\">Done — back to listening</button>"
    } else {
        "<p class=\"status\">You can close this tab.</p>"
    };
    let public_html = public
        .as_deref()
        .map(|p| {
            format!(
                r#"<p class="lead tight">Public part (to copy):</p>
  <code class="public">{}</code>"#,
                html_escape(p)
            )
        })
        .unwrap_or_default();
    set_html(
        body,
        &format!(
            r#"<div class="center"><div class="big-ico ok"><i class="ic ic-lock"></i></div><h2 class="t-ok">Secret sealed</h2></div>
  {public_html}
  <div class="recovery">
    <strong><i class="ic ic-alert"></i> Recovery code — save it NOW</strong>
    <p class="lead tight">We will not show it again. Required if you lose your passkey.</p>
    <code>{rec_code}</code>
  </div>
  {back}"#
        ),
    );

    Ok(())
}

/// Unseal-for-run: Touch ID → PRF → unwrap DEK for each secret → SalsaBox → POST UnsealSubmit.
/// Plaintext values are NEVER sent in clear; they travel encrypted inside a NaCl box.
async fn run_unseal_mode(
    window: &web_sys::Window,
    document: &web_sys::Document,
    body: &web_sys::HtmlElement,
    json: &JsValue,
    options: JsValue,
    daemon_token: Option<String>,
) -> Result<(), JsValue> {
    use crypto_box::{
        aead::{Aead, AeadCore, OsRng},
        PublicKey, SalsaBox, SecretKey,
    };
    use zeroize::Zeroizing;

    // Parse UnsealChallengeData from json.data.
    let data_val = js_sys::Reflect::get(json, &JsValue::from_str("data"))?;
    let daemon_pub_b64 =
        js_sys::Reflect::get(&data_val, &JsValue::from_str("daemon_ephemeral_pub"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("missing daemon_ephemeral_pub"))?;

    let items_js = js_sys::Reflect::get(&data_val, &JsValue::from_str("items"))?;
    let items_arr = items_js
        .dyn_ref::<js_sys::Array>()
        .ok_or_else(|| JsValue::from_str("items must be an array"))?;

    if items_arr.length() == 0 {
        return Err(JsValue::from_str("no items to unseal"));
    }

    set_html(body, "<div class='center'><div class='spinner'></div><p class='lead'>Touch ID — unlocking secrets</p></div>");

    let req_opts = CredentialRequestOptions::new();
    req_opts.set_public_key(&options.unchecked_into());
    let cred = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts)?,
    )
    .await?;

    // Extract PRF output.
    let prf_output_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf_output_arr.length() != 32 {
        return Err(JsValue::from_str("PRF output must be 32 bytes"));
    }
    let mut prf_output = Zeroizing::new([0u8; 32]);
    prf_output_arr.copy_to(prf_output.as_mut());

    // Decrypt each secret item.
    let mut plaintext_map = std::collections::HashMap::<String, Zeroizing<String>>::new();
    for i in 0..items_arr.length() {
        let item = items_arr.get(i);
        let key = js_sys::Reflect::get(&item, &JsValue::from_str("key"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("item missing key"))?;

        let decode_field = |field: &str| -> Result<Vec<u8>, JsValue> {
            let b64 = js_sys::Reflect::get(&item, &JsValue::from_str(field))
                .ok()
                .and_then(|v| v.as_string())
                .ok_or_else(|| JsValue::from_str(field))?;
            URL_SAFE_NO_PAD
                .decode(&b64)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        };

        let hkdf_salt = decode_field("hkdf_salt")?;
        let wrap_iv = decode_field("wrap_iv")?;
        let wrapped_dek = decode_field("wrapped_dek")?;
        let value_iv = decode_field("value_iv")?;
        let value_ct = decode_field("value_ct")?;

        // Derive KWK and unwrap DEK.
        let kwk = crypto::hkdf_kwk(&*prf_output, &hkdf_salt, crypto::PRF_KWK_INFO);
        let dek_bytes = crypto::aes_gcm_open(&kwk, &wrap_iv, &wrapped_dek)?;
        let dek: [u8; 32] = dek_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("DEK must be 32 bytes"))?;
        let dek = Zeroizing::new(dek);

        // Decrypt secret value.
        let value_bytes = crypto::aes_gcm_open(&dek, &value_iv, &value_ct)?;
        let value =
            String::from_utf8(value_bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
        plaintext_map.insert(key, Zeroizing::new(value));
    }
    drop(prf_output);

    // Build WebAuthn assertion (without PRF output).
    let raw_id = js_sys::Reflect::get(&cred, &JsValue::from_str("rawId"))?;
    let cred_id = js_sys::Reflect::get(&cred, &JsValue::from_str("id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_type = js_sys::Reflect::get(&cred, &JsValue::from_str("type"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let resp = js_sys::Reflect::get(&cred, &JsValue::from_str("response"))?;
    let client_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("clientDataJSON"),
    )?);
    let auth_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("authenticatorData"),
    )?);
    let sig_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("signature"),
    )?);

    // SalsaBox seal: browser ephemeral X25519 + daemon public key.
    let daemon_pub_bytes: Vec<u8> = URL_SAFE_NO_PAD
        .decode(&daemon_pub_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let daemon_pub_arr: [u8; 32] = daemon_pub_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("daemon_ephemeral_pub must be 32 bytes"))?;
    let daemon_pub = PublicKey::from(daemon_pub_arr);

    let browser_secret = SecretKey::generate(&mut OsRng);
    let browser_pub = browser_secret.public_key().clone();
    let salsa = SalsaBox::new(&daemon_pub, &browser_secret);

    let plaintext_json = Zeroizing::new(
        serde_json::to_string(
            &plaintext_map
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<std::collections::HashMap<_, _>>(),
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    plaintext_map.clear(); // Zeroizing<String> clears values on drop

    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = salsa
        .encrypt(&nonce, plaintext_json.as_bytes())
        .map_err(|e| JsValue::from_str(&format!("SalsaBox encrypt: {e}")))?;

    let unseal_submit = serde_json::json!({
        "nonce": URL_SAFE_NO_PAD.encode(nonce.as_slice()),
        "ct": URL_SAFE_NO_PAD.encode(&ct),
        "browser_ephemeral_pub": URL_SAFE_NO_PAD.encode(browser_pub.as_bytes()),
        "assertion": {
            "id": cred_id,
            "rawId": buf_to_base64url(&raw_id),
            "type": cred_type,
            "response": {
                "clientDataJSON": client_data_b64,
                "authenticatorData": auth_data_b64,
                "signature": sig_b64
            }
        }
    });

    // POST UnsealSubmit to bridge /verify.
    // Persistent bridge (listen mode) needs the daemon_token wrapper; the ephemeral
    // bridge accepts the raw UnsealSubmit.
    let post_body = match &daemon_token {
        Some(tok) => serde_json::json!({
            "daemon_token": tok,
            "unseal_submit": unseal_submit.to_string(),
        })
        .to_string(),
        None => unseal_submit.to_string(),
    };
    let post_init = RequestInit::new();
    post_init.set_method("POST");
    post_init.set_mode(RequestMode::Cors);
    post_init.set_body(&JsValue::from_str(&post_body));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post_init.set_headers(&hdrs);
    ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init("/verify", &post_init)?),
        )
        .await?,
    )
    .await?;

    set_html(
        body,
        "<div class='center'><div class='big-ico ok'><i class='ic ic-check'></i></div><h2 class='t-ok'>Decrypted</h2>\
         <p class='lead'>Secrets delivered to the process.</p></div>",
    );

    let _ = document; // used via items_arr / cred above
    Ok(())
}

// --- LISTEN MODE: persistent approval listener (SSE + Notification) ---

/// Build the PublicKeyCredential assertion JSON the daemon's finish_authentication expects.
fn build_assertion_json(cred: &JsValue) -> Result<serde_json::Value, JsValue> {
    let raw_id = js_sys::Reflect::get(cred, &JsValue::from_str("rawId"))?;
    let id = js_sys::Reflect::get(cred, &JsValue::from_str("id"))?
        .as_string()
        .unwrap_or_default();
    let type_ = js_sys::Reflect::get(cred, &JsValue::from_str("type"))?
        .as_string()
        .unwrap_or_default();
    let response = js_sys::Reflect::get(cred, &JsValue::from_str("response"))?;

    let mut response_map = serde_json::Map::new();
    let client_data = js_sys::Reflect::get(&response, &JsValue::from_str("clientDataJSON"))?;
    response_map.insert(
        "clientDataJSON".to_string(),
        serde_json::json!(buf_to_base64url(&client_data)),
    );
    let auth_data = js_sys::Reflect::get(&response, &JsValue::from_str("authenticatorData"))?;
    let signature = js_sys::Reflect::get(&response, &JsValue::from_str("signature"))?;
    response_map.insert(
        "authenticatorData".to_string(),
        serde_json::json!(buf_to_base64url(&auth_data)),
    );
    response_map.insert(
        "signature".to_string(),
        serde_json::json!(buf_to_base64url(&signature)),
    );
    let user_handle_key = JsValue::from_str("userHandle");
    if js_sys::Reflect::has(&response, &user_handle_key)? {
        let uh = js_sys::Reflect::get(&response, &user_handle_key)?;
        if !uh.is_null() {
            response_map.insert(
                "userHandle".to_string(),
                serde_json::json!(buf_to_base64url(&uh)),
            );
        }
    }
    Ok(serde_json::json!({
        "id": id,
        "rawId": buf_to_base64url(&raw_id),
        "type": type_,
        "response": response_map,
    }))
}

// --- UI: helpers ---

thread_local! {
    /// Access code of the one-shot bridge (from `#t=` in the link printed in the terminal).
    static BRIDGE_TOKEN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Takes the code from the URL fragment and removes it from the address bar (history,
/// screenshots). Accepts only 22-character base64url.
fn take_bridge_token(window: &web_sys::Window) {
    let loc = window.location();
    let hash = loc.hash().unwrap_or_default();
    let Some(t) = hash.strip_prefix("#t=") else {
        return;
    };
    if t.len() == 22
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        BRIDGE_TOKEN.with(|b| *b.borrow_mut() = Some(t.to_string()));
    }
    if let (Ok(h), Ok(path)) = (window.history(), loc.pathname()) {
        let _ = h.replace_state_with_url(&JsValue::NULL, "", Some(&path));
    }
}

/// Adds the bridge code (if any) to the request headers.
fn add_bridge_token(headers: &web_sys::Headers) -> Result<(), JsValue> {
    let token = BRIDGE_TOKEN.with(|b| b.borrow().clone());
    if let Some(t) = token {
        headers.set("X-Airlock-Bridge", &t)?;
    }
    Ok(())
}

/// Whether the device's first supported language is Polish (otherwise English).
fn prefers_polish(window: &web_sys::Window) -> bool {
    let langs = window.navigator().languages();
    for l in langs.iter() {
        let base = l.as_string().unwrap_or_default().to_lowercase();
        let base = base.split('-').next().unwrap_or_default().to_string();
        match base.as_str() {
            "pl" => return true,
            "en" => return false,
            _ => {}
        }
    }
    false
}

/// Biometrics label: on iPhone/iPad the passkey is unlocked by Face ID, on a Mac by Touch ID.
/// iPadOS identifies itself as "Macintosh" — the touch screen tells it apart.
fn auth_label() -> &'static str {
    let Some(w) = web_sys::window() else {
        return "Touch ID";
    };
    let nav = w.navigator();
    let ua = nav.user_agent().unwrap_or_default();
    let ios = ua.contains("iPhone")
        || ua.contains("iPad")
        || (ua.contains("Macintosh") && nav.max_touch_points() > 1);
    if ios {
        "Face ID"
    } else {
        "Touch ID"
    }
}

/// The ONLY place HTML is inserted. Content from the agent (alias, command) must go
/// through `html_escape` before the call.
fn set_html(el: &web_sys::Element, html: &str) {
    match auth_label() {
        "Touch ID" => el.set_inner_html(html),
        label => el.set_inner_html(&html.replace("Touch ID", label)),
    }
}

/// The HTTP response must have a 2xx status, otherwise it is an error (without this the UI showed
/// "success" and a recovery code when the daemon rejected the write).
async fn ensure_ok(v: JsValue) -> Result<Response, JsValue> {
    let resp: Response = v.dyn_into()?;
    if resp.ok() {
        return Ok(resp);
    }
    let status = resp.status();
    let text = match resp.text() {
        Ok(p) => JsFuture::from(p)
            .await
            .ok()
            .and_then(|t| t.as_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    let text: String = text.chars().take(160).collect();
    Err(JsValue::from_str(&format!("HTTP {status} {text}")))
}

/// Human-readable error description (DOMException from WebAuthn, String from our code).
fn err_text(e: &JsValue) -> String {
    if let Some(s) = e.as_string() {
        return s;
    }
    let name = js_sys::Reflect::get(e, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    if name == "NotAllowedError" {
        return "Cancelled, or the passkey confirmation timed out.".to_string();
    }
    js_sys::Reflect::get(e, &JsValue::from_str("message"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_else(|| format!("{e:?}"))
}

fn error_card(title: &str, e: &JsValue, close_btn: bool) -> String {
    let msg = html_escape(&err_text(e));
    let title = html_escape(title);
    let btn = if close_btn {
        "<button id='sheet-close' class='btn secondary'>Close</button>"
    } else {
        ""
    };
    format!(
        "<div class='center'><div class='big-ico bad'><i class='ic ic-x'></i></div><h2 class='t-danger'>{title}</h2>\
         <p class='lead'>{msg}</p></div>{btn}"
    )
}

fn spinner(text: &str) -> String {
    format!("<div class='center'><div class='spinner'></div><p class='lead'>{text}</p></div>")
}

/// Waits for one of the buttons to be clicked; returns its id.
async fn wait_choice(document: &web_sys::Document, ids: &[&str]) -> Result<String, JsValue> {
    let doc = document.clone();
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    let promise = js_sys::Promise::new(&mut move |resolve: js_sys::Function, _| {
        for id in &ids {
            let Some(btn) = doc.get_element_by_id(id) else {
                continue;
            };
            let (resolve, id) = (resolve.clone(), id.clone());
            let cb = Closure::once(move || {
                let _ = resolve.call1(&JsValue::NULL, &JsValue::from_str(&id));
            });
            let _ = btn.add_event_listener_with_callback("click", cb.as_ref().unchecked_ref());
            cb.forget();
        }
    });
    Ok(JsFuture::from(promise)
        .await?
        .as_string()
        .unwrap_or_default())
}

fn input_value(document: &web_sys::Document, id: &str) -> String {
    document
        .get_element_by_id(id)
        .and_then(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
        .map(|i| i.value())
        .unwrap_or_default()
}

/// alias: letters/digits and `._-`, up to 64 characters (goes into URLs and names in the daemon database).
fn valid_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// POSIX environment variable name: `[A-Za-z_][A-Za-z0-9_]*`, up to 64 characters.
fn valid_env(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.len() <= 64
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// --- Login to the bridge (passkey → session) ---

/// Challenge fetched BEFORE the user clicks: Safari on iOS requires
/// `credentials.get()` to be called inside the gesture handler, without waiting on the network.
struct LoginChallenge {
    daemon_token: String,
    options: JsValue,
}

async fn login_challenge(window: &web_sys::Window) -> Result<LoginChallenge, JsValue> {
    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);
    let req = Request::new_with_str_and_init("/login/challenge", &opts)?;
    let resp = ensure_ok(JsFuture::from(window.fetch_with_request(&req)).await?).await?;
    let json = JsFuture::from(resp.json()?).await?;
    let daemon_token = js_sys::Reflect::get(&json, &JsValue::from_str("daemon_token"))?
        .as_string()
        .ok_or_else(|| JsValue::from_str("missing daemon_token"))?;
    let pk_key = JsValue::from_str("publicKey");
    let options = if js_sys::Reflect::has(&json, &pk_key)? {
        js_sys::Reflect::get(&json, &pk_key)?
    } else {
        json.clone()
    };
    fix_binary_fields(window, &options)?;
    Ok(LoginChallenge {
        daemon_token,
        options,
    })
}

/// Passkey (first `await` = `credentials.get()`, inside the gesture) → `/login/verify` → session.
async fn login_finish(window: &web_sys::Window, ch: LoginChallenge) -> Result<String, JsValue> {
    let req_opts = CredentialRequestOptions::new();
    req_opts.set_public_key(&ch.options.unchecked_into());
    let cred = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts)?,
    )
    .await?;
    let assertion = build_assertion_json(&cred)?;
    let body = serde_json::json!({
        "daemon_token": ch.daemon_token,
        "assertion": assertion.to_string(),
    })
    .to_string();
    let post = RequestInit::new();
    post.set_method("POST");
    post.set_mode(RequestMode::Cors);
    post.set_body(&JsValue::from_str(&body));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post.set_headers(&hdrs);
    let resp = ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init("/login/verify", &post)?),
        )
        .await?,
    )
    .await?;
    let json = JsFuture::from(resp.json()?).await?;
    js_sys::Reflect::get(&json, &JsValue::from_str("session"))?
        .as_string()
        .ok_or_else(|| JsValue::from_str("missing session"))
}

thread_local! {
    /// Login challenge prepared for the "Unlock" button on the Secrets tab.
    static SECRETS_LOGIN: std::cell::RefCell<Option<LoginChallenge>> =
        const { std::cell::RefCell::new(None) };
}

// --- Approving an agent request ---

/// Sheet with the FULL command and tier → only "Approve" triggers the passkey.
/// The challenge is fetched earlier, so `credentials.get()` runs in the click handler.
async fn run_approve_ceremony(
    window: web_sys::Window,
    document: web_sys::Document,
    session: String,
    request_id: u64,
    alias: String,
    command: String,
) -> Result<(), JsValue> {
    let sheet = open_overlay(&document).ok_or_else(|| JsValue::from_str("overlay"))?;
    set_html(&sheet, &spinner("Fetching request…"));

    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);
    let session_enc: String = js_sys::encode_uri_component(&session).into();
    let url = format!("/approve/{request_id}?session={session_enc}");
    let request = Request::new_with_str_and_init(&url, &opts)?;
    let resp = ensure_ok(JsFuture::from(window.fetch_with_request(&request)).await?).await?;
    let json = JsFuture::from(resp.json()?).await?;

    let daemon_token = js_sys::Reflect::get(&json, &JsValue::from_str("daemon_token"))
        .ok()
        .and_then(|v| v.as_string());
    let mode = js_sys::Reflect::get(&json, &JsValue::from_str("mode"))?
        .as_string()
        .unwrap_or_default();
    let pk_key = JsValue::from_str("publicKey");
    let options = if js_sys::Reflect::has(&json, &pk_key)? {
        js_sys::Reflect::get(&json, &pk_key)?
    } else {
        json.clone()
    };
    fix_binary_fields(&window, &options)?;

    // `admin generate`: the confirmation screen (alias, kind, #N) is drawn by run_seal_mode;
    // there is a click there too → get() without waiting on the network (iOS).
    if mode == "seal" {
        run_seal_mode(
            &window,
            &document,
            &sheet,
            &json,
            options,
            "/seal/submit",
            daemon_token,
        )
        .await?;
        // The request card stays in history; the daemon removes the request after the seal is written.
        return Ok(());
    }

    let (badge, tier_txt) = match mode.as_str() {
        "unseal" => (
            "<span class='badge c'>Tier C</span>",
            "The secret is decrypted on this device and delivered to the process encrypted with a one-time key.",
        ),
        "authenticate" => (
            "<span class='badge a'>Tier A</span>",
            "You approve with your passkey — the daemon decrypts the secret itself.",
        ),
        other => {
            return Err(JsValue::from_str(&format!(
                "unknown approval mode: {other}"
            )))
        }
    };
    let alias_e = html_escape(&alias);
    let cmd_e = if command.is_empty() {
        "<span class='muted'>(none)</span>".to_string()
    } else {
        html_escape(&command)
    };
    set_html(
        &sheet,
        &format!(
            "<div class='sheet-head'><span class='ico'><i class='ic ic-key'></i></span><div>\
             <h2>Approve access?</h2><p class='lead tight'>Agent request #{request_id}</p></div></div>\
             <div class='kv'><span class='k'>Secret</span><span class='v'><b>{alias_e}</b> {badge}</span></div>\
             <div class='kv'><span class='k'>Command</span></div>\
             <pre class='cmdfull'>{cmd_e}</pre>\
             <p class='hint'>{tier_txt} You are approving exactly this command — if you do not recognize it, cancel.</p>\
             <div class='btn-row'><button id='approve-cancel' class='btn secondary'>Cancel</button>\
             <button id='approve-go' class='btn'>Approve — Touch ID</button></div>"
        ),
    );
    if wait_choice(&document, &["approve-go", "approve-cancel"]).await? != "approve-go" {
        close_overlay(&document);
        return Ok(());
    }

    if mode == "unseal" {
        run_unseal_mode(&window, &document, &sheet, &json, options, daemon_token).await?;
    } else {
        // Tier A: approval by passkey alone; get() as the first await after the click.
        let req_opts = CredentialRequestOptions::new();
        req_opts.set_public_key(&options.unchecked_into());
        let cred = JsFuture::from(
            window
                .navigator()
                .credentials()
                .get_with_options(&req_opts)?,
        )
        .await?;
        set_html(&sheet, &spinner("Sending approval…"));
        let assertion = build_assertion_json(&cred)?;
        let body = serde_json::json!({
            "daemon_token": daemon_token,
            "credential": assertion,
        })
        .to_string();
        let post = RequestInit::new();
        post.set_method("POST");
        post.set_mode(RequestMode::Cors);
        post.set_body(&JsValue::from_str(&body));
        let hdrs = web_sys::Headers::new()?;
        hdrs.set("Content-Type", "application/json")?;
        add_bridge_token(&hdrs)?;
        post.set_headers(&hdrs);
        ensure_ok(
            JsFuture::from(
                window.fetch_with_request(&Request::new_with_str_and_init("/verify", &post)?),
            )
            .await?,
        )
        .await?;
    }
    close_overlay(&document);
    mark_request_done(&document, request_id);
    set_status(&document, &format!("Approved #{request_id} ({alias_e})"));
    Ok(())
}

/// Escape untrusted strings (alias/key/command) before inserting via set_html.
/// alias/command are agent-controlled — without this they are an XSS → session-theft vector.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const EMPTY_REQS: &str =
    "<div class='empty'><div class='big-ico soft'><i class='ic ic-shield'></i></div>No requests — waiting for an agent…</div>";
const LOCKED_SECRETS: &str =
    "<div class='empty'><div class='big-ico soft'><i class='ic ic-lock'></i></div>The list is locked.<br>\
     Every visit requires Touch ID; it is cleared from memory when you leave the tab.\
     <button id='unlock-secrets' class='btn'>Unlock — Touch ID</button></div>";

/// Listener shell: tabs (bottom bar on phones), request list, secrets.
fn render_listener(body: &web_sys::HtmlElement, status: &str) {
    set_html(
        body,
        &format!(
            r#"<nav class="tabs" role="tablist">
    <button class="tab active" data-tab="appr" role="tab"><i class="tab-ico ic ic-bell"></i><span class="tab-lbl">Requests</span><span class="count" id="pending-count"></span></button>
    <button class="tab" data-tab="sec" role="tab"><i class="tab-ico ic ic-key"></i><span class="tab-lbl">Secrets</span></button>
  </nav>
  <section id="view-appr" class="tabview active">
    <div class="head"><h2>Agent requests</h2><button class="link" id="clear-hist">clear</button></div>
    <p class="lead">Tap a request, check the command and approve with Touch ID.</p>
    <div id="reqs">{EMPTY_REQS}</div>
  </section>
  <section id="view-sec" class="tabview">
    <div class="head"><h2>Secrets</h2><button id="add-open" class="btn small"><i class="ic ic-plus"></i> Add</button></div>
    <p class="lead">Values are never shown — encryption happens on this device.</p>
    <div id="secrets-list">{LOCKED_SECRETS}</div>
  </section>
  <footer class="status" id="status"><span class="pulse"></span><span id="status-txt">{status}</span>
    <button class="link" id="notif-on" hidden><i class="ic ic-bell"></i> notifications</button>
    <button class="link" id="logout">log out</button></footer>"#
        ),
    );
}

fn set_status(document: &web_sys::Document, text: &str) {
    if let Some(s) = document.get_element_by_id("status-txt") {
        set_html(&s, text);
    }
}

/// Counter of pending requests on the tab and in the page title.
fn update_count(document: &web_sys::Document) {
    let n = document
        .query_selector_all(".req:not(.done)")
        .map(|l| l.length())
        .unwrap_or(0);
    if let Some(c) = document.get_element_by_id("pending-count") {
        let txt = n.to_string();
        c.set_text_content(if n == 0 { None } else { Some(&txt) });
    }
    document.set_title(&if n == 0 {
        "Airlock".to_string()
    } else {
        format!("({n}) Airlock")
    });
}

/// Modal (a bottom sheet on phones) over the listener — tabs and history stay underneath.
fn open_overlay(document: &web_sys::Document) -> Option<web_sys::HtmlElement> {
    close_overlay(document);
    let div = document.create_element("div").ok()?;
    div.set_id("overlay");
    let _ = div.set_attribute("class", "overlay");
    set_html(
        &div,
        "<div class=\"sheet\" id=\"ceremony\" role=\"dialog\" aria-modal=\"true\"></div>",
    );
    document.body()?.append_child(&div).ok()?;
    document
        .get_element_by_id("ceremony")
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
}
fn close_overlay(document: &web_sys::Document) {
    if let Some(o) = document.get_element_by_id("overlay") {
        o.remove();
    }
}
/// Mark a request card as approved in the history list.
fn mark_request_done(document: &web_sys::Document, id: u64) {
    if let Ok(Some(el)) = document.query_selector(&format!(".req[data-id=\"{id}\"]")) {
        let _ = el.set_attribute("class", "req done");
        if let Ok(Some(go)) = el.query_selector(".go") {
            let _ = go.set_attribute("class", "go ic ic-check");
        }
    }
    update_count(document);
}

fn storage(window: &web_sys::Window) -> Option<web_sys::Storage> {
    window.local_storage().ok().flatten()
}
fn stored_session(window: &web_sys::Window) -> Option<String> {
    storage(window).and_then(|s| s.get_item("airlock_session").ok().flatten())
}
fn store_session(window: &web_sys::Window, session: &str) {
    if let Some(s) = storage(window) {
        let _ = s.set_item("airlock_session", session);
    }
}
fn clear_stored_session(window: &web_sys::Window) {
    if let Some(s) = storage(window) {
        let _ = s.remove_item("airlock_session");
    }
}
/// Returns true if the stored session is still valid on the bridge.
async fn session_check(window: &web_sys::Window, session: &str) -> bool {
    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);
    let session_enc: String = js_sys::encode_uri_component(session).into();
    let url = format!("/session/check?session={session_enc}");
    let Ok(req) = Request::new_with_str_and_init(&url, &opts) else {
        return false;
    };
    let Ok(rv) = JsFuture::from(window.fetch_with_request(&req)).await else {
        return false;
    };
    rv.dyn_into::<Response>().map(|r| r.ok()).unwrap_or(false)
}

/// System notifications: only when the API exists (on iOS it is absent outside a PWA).
/// `window.airlockPush.attach(session)` from app.js: notification button + subscription refresh.
fn push_attach(window: &web_sys::Window, session: &str) {
    let Ok(push) = js_sys::Reflect::get(window, &JsValue::from_str("airlockPush")) else {
        return;
    };
    let Ok(f) = js_sys::Reflect::get(&push, &JsValue::from_str("attach")) else {
        return;
    };
    if let Ok(f) = f.dyn_into::<js_sys::Function>() {
        let _ = f.call1(&push, &JsValue::from_str(session));
    }
}

fn push_on(window: &web_sys::Window) -> bool {
    js_sys::Reflect::get(window, &JsValue::from_str("airlockPushOn"))
        .map(|v| v.is_truthy())
        .unwrap_or(false)
}

fn notifications_available(window: &web_sys::Window) -> bool {
    js_sys::Reflect::has(window, &JsValue::from_str("Notification")).unwrap_or(false)
}

async fn run_listen_mode(
    window: web_sys::Window,
    document: web_sys::Document,
    body: web_sys::HtmlElement,
) -> Result<(), JsValue> {
    // A saved session survives a reload and a bridge restart — no passkey needed while it is valid.
    if let Some(sess) = stored_session(&window) {
        if session_check(&window, &sess).await {
            return setup_listener(window, document, body, sess).await;
        }
        clear_stored_session(&window);
    }

    let mut retry = false;
    loop {
        // Challenge BEFORE the click — the passkey must start inside the gesture handler (iOS).
        let ch = match login_challenge(&window).await {
            Ok(c) => c,
            Err(e) => {
                set_html(&body, &error_card("Bridge unavailable", &e, false));
                return Err(e);
            }
        };
        let note = if retry {
            "<p class='lead t-danger'>Login failed — please try again.</p>"
        } else {
            ""
        };
        set_html(
            &body,
            &format!(
                "<div class='card login'><div class='center'><div class='big-ico accent'><i class='ic ic-lock'></i></div>\
                 <h2>Sign in</h2><p class='lead'>Your passkey unlocks agent requests and secret management. \
                 Nothing leaves the local network.</p>{note}\
                 <button id='login-btn' class='btn'>Sign in — Touch ID</button></div></div>"
            ),
        );
        wait_choice(&document, &["login-btn"]).await?;
        set_html(&body, &spinner("Touch ID…"));
        match login_finish(&window, ch).await {
            Ok(session) => {
                store_session(&window, &session);
                return setup_listener(window, document, body, session).await;
            }
            Err(e) => {
                web_sys::console::error_1(&e);
                retry = true;
            }
        }
    }
}

async fn setup_listener(
    window: web_sys::Window,
    document: web_sys::Document,
    body: web_sys::HtmlElement,
    session: String,
) -> Result<(), JsValue> {
    render_listener(&body, "Connecting…");
    push_attach(&window, &session);

    let session_enc: String = js_sys::encode_uri_component(&session).into();
    let es = EventSource::new(&format!("/events?session={session_enc}"))?;

    let doc_open = document.clone();
    let onopen = Closure::<dyn FnMut()>::new(move || {
        if let Some(st) = doc_open.get_element_by_id("status") {
            let _ = st.class_list().remove_1("off");
        }
        set_status(&doc_open, "Listening");
    });
    es.set_onopen(Some(onopen.as_ref().unchecked_ref()));
    onopen.forget();

    // CONNECTING = the browser retries on its own; CLOSED = rejected (e.g. 403, session expired).
    let doc_err = document.clone();
    let win_err = window.clone();
    let es_err = es.clone();
    let onerror = Closure::<dyn FnMut()>::new(move || {
        let closed = es_err.ready_state() == EventSource::CLOSED;
        if closed {
            clear_stored_session(&win_err);
        }
        if let Some(st) = doc_err.get_element_by_id("status") {
            let _ = st.class_list().add_1("off");
        }
        set_status(
            &doc_err,
            if closed {
                "Listener closed — reload and sign in again"
            } else {
                "Connection lost — reconnecting…"
            },
        );
    });
    es.set_onerror(Some(onerror.as_ref().unchecked_ref()));
    onerror.forget();

    // iOS suspends a PWA in the background and drops the EventSource. On return: closed stream → reload
    // (the session is in localStorage, so no passkey if it is still valid).
    let doc_vis = document.clone();
    let win_vis = window.clone();
    let es_vis = es.clone();
    let onvis = Closure::<dyn FnMut()>::new(move || {
        if !doc_vis.hidden() && es_vis.ready_state() == EventSource::CLOSED {
            let _ = win_vis.location().reload();
        }
    });
    document
        .add_event_listener_with_callback("visibilitychange", onvis.as_ref().unchecked_ref())?;
    onvis.forget();

    // New request → notification + card. Agent content: only via html_escape
    // or attributes/textContent.
    let doc_msg = document.clone();
    let win_msg = window.clone();
    let onmessage = Closure::<dyn FnMut(MessageEvent)>::new(move |ev: MessageEvent| {
        let data = ev.data().as_string().unwrap_or_default();
        let v: serde_json::Value =
            serde_json::from_str(&data).unwrap_or_else(|_| serde_json::json!({}));
        let id = v.get("request_id").and_then(|x| x.as_u64()).unwrap_or(0);
        let alias = v.get("alias").and_then(|x| x.as_str()).unwrap_or("");
        let command = v.get("command").and_then(|x| x.as_str()).unwrap_or("");
        if id == 0 {
            return;
        }
        // The bridge replays fresh requests after reconnecting — skip those already shown.
        if doc_msg
            .query_selector(&format!(".req[data-id=\"{id}\"]"))
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }
        // Local notification only when Web Push is disabled (otherwise there would be two).
        // Number only — the alias and command are visible only inside the app.
        if !push_on(&win_msg)
            && notifications_available(&win_msg)
            && Notification::permission() == NotificationPermission::Granted
        {
            let _ = Notification::new(&format!("Airlock: new request #{id}"));
        }
        let Some(reqs) = doc_msg.get_element_by_id("reqs") else {
            return;
        };
        if reqs.query_selector(".empty").ok().flatten().is_some() {
            reqs.set_inner_html("");
        }
        let Ok(btn) = doc_msg.create_element("button") else {
            return;
        };
        let _ = btn.set_attribute("class", "req");
        let _ = btn.set_attribute("data-id", &id.to_string());
        // setAttribute does not interpret HTML — raw values for the confirmation sheet.
        let _ = btn.set_attribute("data-alias", alias);
        let _ = btn.set_attribute("data-cmd", command);
        let alias_e = html_escape(alias);
        let cmd_e = html_escape(command);
        set_html(
            &btn,
            &format!(
                "<span class=\"ico\"><i class=\"ic ic-key\"></i></span><span class=\"meta\"><b>{alias_e} <span class=\"muted\">#{id}</span></b>\
                 <span class=\"cmd\">{cmd_e}</span></span><i class=\"go ic ic-chev\"></i>"
            ),
        );
        let _ = reqs.prepend_with_node_1(&btn);
        update_count(&doc_msg);
    });
    es.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    onmessage.forget();

    // ONE delegated click handler (survives re-renders).
    let win_d = window.clone();
    let doc_d = document.clone();
    let sess_d = session.clone();
    let onclick = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
        let Some(t) = ev.target() else { return };
        let Ok(el) = t.dyn_into::<web_sys::Element>() else {
            return;
        };
        let hit = |sel: &str| el.closest(sel).ok().flatten();

        if let Some(tab) = hit(".tab") {
            let which = tab.get_attribute("data-tab").unwrap_or_default();
            if let Ok(tabs) = doc_d.query_selector_all(".tab") {
                for i in 0..tabs.length() {
                    if let Some(e) = tabs
                        .item(i)
                        .and_then(|n| n.dyn_into::<web_sys::Element>().ok())
                    {
                        let _ = e.class_list().toggle_with_force("active", e == tab);
                    }
                }
            }
            let sec = which == "sec";
            if let Some(v) = doc_d.get_element_by_id("view-sec") {
                let _ = v.class_list().toggle_with_force("active", sec);
            }
            if let Some(v) = doc_d.get_element_by_id("view-appr") {
                let _ = v.class_list().toggle_with_force("active", !sec);
            }
            if let Some(list) = doc_d.get_element_by_id("secrets-list") {
                // Always locked when switching tabs — the list disappears from the DOM and memory.
                set_html(&list, LOCKED_SECRETS);
            }
            SECRETS_LOGIN.with(|c| c.borrow_mut().take());
            if sec {
                let w = win_d.clone();
                spawn_local(async move {
                    match login_challenge(&w).await {
                        Ok(ch) => SECRETS_LOGIN.with(|c| *c.borrow_mut() = Some(ch)),
                        Err(e) => web_sys::console::error_1(&e),
                    }
                });
            }
            return;
        }

        if hit("#unlock-secrets").is_some() {
            let Some(ch) = SECRETS_LOGIN.with(|c| c.borrow_mut().take()) else {
                set_status(&doc_d, "One moment — preparing login, try again shortly");
                let w = win_d.clone();
                spawn_local(async move {
                    if let Ok(ch) = login_challenge(&w).await {
                        SECRETS_LOGIN.with(|c| *c.borrow_mut() = Some(ch));
                    }
                });
                return;
            };
            let (w, d) = (win_d.clone(), doc_d.clone());
            spawn_local(async move {
                if let Err(e) = load_secrets(w.clone(), d.clone(), ch).await {
                    web_sys::console::error_1(&e);
                    if let Some(list) = d.get_element_by_id("secrets-list") {
                        set_html(&list, LOCKED_SECRETS);
                    }
                    set_status(&d, &html_escape(&err_text(&e)));
                    if let Ok(ch) = login_challenge(&w).await {
                        SECRETS_LOGIN.with(|c| *c.borrow_mut() = Some(ch));
                    }
                }
            });
            return;
        }

        if hit("#clear-hist").is_some() {
            if let Some(reqs) = doc_d.get_element_by_id("reqs") {
                set_html(&reqs, EMPTY_REQS);
            }
            update_count(&doc_d);
            return;
        }

        if hit("#logout").is_some() {
            clear_stored_session(&win_d);
            let _ = win_d.location().reload();
            return;
        }

        // #notif-on is handled by app.js (window.airlockPush) — consent must be requested inside the gesture itself.

        if let Some(req) = hit(".req") {
            if req.class_list().contains("done") {
                return;
            }
            let Some(id) = req
                .get_attribute("data-id")
                .and_then(|s| s.parse::<u64>().ok())
            else {
                return;
            };
            let alias = req.get_attribute("data-alias").unwrap_or_default();
            let command = req.get_attribute("data-cmd").unwrap_or_default();
            let (w, d, s) = (win_d.clone(), doc_d.clone(), sess_d.clone());
            spawn_local(async move {
                if let Err(e) = run_approve_ceremony(w, d.clone(), s, id, alias, command).await {
                    web_sys::console::error_1(&e);
                    show_sheet_error(&d, "Not approved", &e);
                }
            });
            return;
        }

        if hit("#add-open").is_some() {
            if let Some(sheet) = open_overlay(&doc_d) {
                set_html(
                    &sheet,
                    "<h2>New secret</h2>\
                     <p class='lead'>You will enter the value in the next step — this device will encrypt it, \
                     and neither the agent nor the daemon will see it.</p>\
                     <label class='fld'><span>Alias</span><input id='seal-alias' class='input' placeholder='e.g. my-server-idrac' \
                     autocomplete='off' autocapitalize='off' autocorrect='off' spellcheck='false' maxlength='64'></label>\
                     <label class='fld'><span>Environment variable</span><input id='seal-key' class='input mono' placeholder='e.g. IDRAC_PASS' \
                     autocomplete='off' autocapitalize='characters' autocorrect='off' spellcheck='false' maxlength='64'></label>\
                     <fieldset class='fld'><span>Value</span>\
                     <label class='radio'><input type='radio' name='seal-gen' value='' checked> I will type it</label>\
                     <label class='radio'><input type='radio' name='seal-gen' value='ssh-ed25519'> generate an SSH ed25519 key</label>\
                     <label class='radio'><input type='radio' name='seal-gen' value='token32'> generate a token (32 B)</label>\
                     </fieldset>\
                     <p class='hint t-danger' id='add-err' hidden></p>\
                     <div class='btn-row'><button id='sheet-close' class='btn secondary'>Cancel</button>\
                     <button id='add-secret-btn' class='btn'>Next</button></div>",
                );
                if let Some(a) = doc_d
                    .get_element_by_id("seal-alias")
                    .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let _ = a.focus();
                }
            }
            return;
        }

        if hit("#add-secret-btn").is_some() {
            let alias = input_value(&doc_d, "seal-alias").trim().to_string();
            let key = input_value(&doc_d, "seal-key").trim().to_string();
            let generate = doc_d
                .query_selector("input[name='seal-gen']:checked")
                .ok()
                .flatten()
                .and_then(|e| e.get_attribute("value"))
                .filter(|v| keygen::KINDS.contains(&v.as_str()));
            let problem = if !valid_alias(&alias) {
                Some("Alias: letters, digits and . _ - (up to 64 characters).")
            } else if !valid_env(&key) {
                Some("Variable: letters, digits and _, must not start with a digit.")
            } else {
                None
            };
            if let Some(msg) = problem {
                if let Some(e) = doc_d.get_element_by_id("add-err") {
                    e.set_text_content(Some(msg));
                    let _ = e.remove_attribute("hidden");
                }
                return;
            }
            let (w, d, s) = (win_d.clone(), doc_d.clone(), sess_d.clone());
            spawn_local(async move {
                if let Err(e) = run_listener_seal(w, d.clone(), s, alias, key, generate).await {
                    web_sys::console::error_1(&e);
                    show_sheet_error(&d, "Secret not saved", &e);
                }
            });
            return;
        }

        if hit("#sheet-close").is_some() {
            close_overlay(&doc_d);
            return;
        }

        if hit("#back-to-listen").is_some() {
            close_overlay(&doc_d);
            set_status(&doc_d, "Secret added");
        }
    });
    document.add_event_listener_with_callback("click", onclick.as_ref().unchecked_ref())?;
    onclick.forget();

    std::mem::forget(es);
    Ok(())
}

/// Error in an open sheet (with a "Close" button); without a sheet — in the status bar.
fn show_sheet_error(document: &web_sys::Document, title: &str, e: &JsValue) {
    match document.get_element_by_id("ceremony") {
        Some(sheet) => set_html(&sheet, &error_card(title, e, true)),
        None => set_status(document, &html_escape(&err_text(e))),
    }
}

/// Seal a new secret from inside the live listener (no page reload, no re-login).
async fn run_listener_seal(
    window: web_sys::Window,
    document: web_sys::Document,
    session: String,
    alias: String,
    key: String,
    generate: Option<String>,
) -> Result<(), JsValue> {
    let sheet = document
        .get_element_by_id("ceremony")
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        .or_else(|| open_overlay(&document))
        .ok_or_else(|| JsValue::from_str("overlay"))?;
    set_html(&sheet, &spinner("Preparing…"));
    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);
    let alias_enc: String = js_sys::encode_uri_component(&alias).into();
    let key_enc: String = js_sys::encode_uri_component(&key).into();
    let session_enc: String = js_sys::encode_uri_component(&session).into();
    let generate_q = generate
        .map(|g| {
            format!(
                "&generate={}",
                String::from(js_sys::encode_uri_component(&g))
            )
        })
        .unwrap_or_default();
    let url = format!(
        "/seal/challenge?session={session_enc}&alias={alias_enc}&key={key_enc}&secret_type=EnvVar{generate_q}"
    );
    let request = Request::new_with_str_and_init(&url, &opts)?;
    let resp = ensure_ok(JsFuture::from(window.fetch_with_request(&request)).await?).await?;
    let json = JsFuture::from(resp.json()?).await?;
    let daemon_token = js_sys::Reflect::get(&json, &JsValue::from_str("daemon_token"))
        .ok()
        .and_then(|v| v.as_string());
    let pk_key = JsValue::from_str("publicKey");
    let options = if js_sys::Reflect::has(&json, &pk_key)? {
        js_sys::Reflect::get(&json, &pk_key)?
    } else {
        json.clone()
    };
    fix_binary_fields(&window, &options)?;
    // run_seal_mode draws in the sheet; #back-to-listen closes it.
    run_seal_mode(
        &window,
        &document,
        &sheet,
        &json,
        options,
        "/seal/submit",
        daemon_token,
    )
    .await
}

/// Secrets tab: fresh passkey on every visit, the list is never cached.
async fn load_secrets(
    window: web_sys::Window,
    document: web_sys::Document,
    ch: LoginChallenge,
) -> Result<(), JsValue> {
    // get() as the first await — still inside the "Unlock" click handler.
    let session = login_finish(&window, ch).await?;
    if let Some(list) = document.get_element_by_id("secrets-list") {
        set_html(&list, &spinner("Fetching list…"));
    }
    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_cache(RequestCache::NoStore);
    let session_enc: String = js_sys::encode_uri_component(&session).into();
    let req = Request::new_with_str_and_init(&format!("/secrets?session={session_enc}"), &opts)?;
    let resp = ensure_ok(JsFuture::from(window.fetch_with_request(&req)).await?).await?;
    let json = JsFuture::from(resp.json()?).await?;
    let arr = js_sys::Reflect::get(&json, &JsValue::from_str("secrets"))?;
    let arr = js_sys::Array::from(&arr);
    let mut html = String::new();
    for i in 0..arr.length() {
        let it = arr.get(i);
        let field = |k: &str| {
            js_sys::Reflect::get(&it, &JsValue::from_str(k))
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_default()
        };
        let (alias, prot, ty) = (field("alias"), field("protection"), field("type"));
        let (badge_cls, badge_txt) = if prot == "prf" {
            ("c", "Tier C")
        } else {
            ("a", "Tier A")
        };
        let alias_e = html_escape(&alias);
        let ty_e = html_escape(&ty);
        html.push_str(&format!(
            "<div class=\"secret-row\"><span class=\"ico\"><i class=\"ic ic-key\"></i></span><span class=\"meta\"><b>{alias_e}</b><span>{ty_e}</span></span><span class=\"badge {badge_cls}\">{badge_txt}</span></div>"
        ));
    }
    if html.is_empty() {
        html = "<div class='empty'>No secrets</div>".to_string();
    }
    // The user may have switched tabs in the meantime — then show nothing.
    let still_here = document
        .get_element_by_id("view-sec")
        .map(|v| v.class_list().contains("active"))
        .unwrap_or(false);
    if let (true, Some(list)) = (still_here, document.get_element_by_id("secrets-list")) {
        set_html(&list, &html);
    }
    Ok(())
}

// --- MIGRATE MODE: Tier A plaintext → PRF envelope re-seal → Tier C ---
async fn run_migrate_mode(
    window: &web_sys::Window,
    _document: &web_sys::Document,
    body: &web_sys::HtmlElement,
    json: &JsValue,
    options: JsValue,
) -> Result<(), JsValue> {
    use zeroize::Zeroizing;

    let data_val = js_sys::Reflect::get(json, &JsValue::from_str("data"))?;
    let prf_eval_salt_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("prf_eval_salt"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing prf_eval_salt"))?;
    let cred_id_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("credential_id"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing credential_id"))?;
    let secrets_obj = js_sys::Reflect::get(&data_val, &JsValue::from_str("secrets"))?;
    let types_obj = js_sys::Reflect::get(&data_val, &JsValue::from_str("secret_types"))?;

    let keys_arr = js_sys::Object::keys(secrets_obj.unchecked_ref::<js_sys::Object>());
    let n = keys_arr.length();
    if n == 0 {
        return Err(JsValue::from_str("no secrets to migrate"));
    }

    set_html(body, &format!(
        "<div class='center'><div class='spinner'></div><p class='lead'>Migrating {} secrets… Touch ID</p></div>",
        n
    ));

    let req_opts = CredentialRequestOptions::new();
    req_opts.set_public_key(&options.unchecked_into());
    let cred = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts)?,
    )
    .await?;

    let prf_output_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf_output_arr.length() != 32 {
        return Err(JsValue::from_str("PRF output must be 32 bytes"));
    }
    let mut prf_output = Zeroizing::new([0u8; 32]);
    prf_output_arr.copy_to(prf_output.as_mut());

    // Shared recovery code for all secrets in this alias.
    let mut rec_bytes = Zeroizing::new([0u8; 20]);
    crypto::fill_random(rec_bytes.as_mut())?;
    let rec_code = URL_SAFE_NO_PAD.encode(rec_bytes.as_ref());

    let mut items: Vec<serde_json::Value> = Vec::new();
    for i in 0..n {
        let key_js = keys_arr.get(i);
        let key = key_js
            .as_string()
            .ok_or_else(|| JsValue::from_str("key not a string"))?;
        let value = js_sys::Reflect::get(&secrets_obj, &key_js)
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("secret value not a string"))?;
        let secret_type = js_sys::Reflect::get(&types_obj, &key_js)
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_else(|| "EnvVar".to_string());

        let mut dek = Zeroizing::new([0u8; 32]);
        crypto::fill_random(dek.as_mut())?;

        let (value_iv, value_ct) = crypto::aes_gcm_seal(&dek, value.as_bytes())?;

        let mut hkdf_salt = [0u8; 32];
        crypto::fill_random(&mut hkdf_salt)?;
        let kwk = crypto::hkdf_kwk(&*prf_output, &hkdf_salt, crypto::PRF_KWK_INFO);
        let (wrap_iv, wrapped_dek_bytes) = crypto::aes_gcm_seal(&kwk, &*dek)?;
        drop(kwk);

        let mut rec_salt = [0u8; 32];
        crypto::fill_random(&mut rec_salt)?;
        let kwk_rec = crypto::hkdf_kwk(rec_bytes.as_ref(), &rec_salt, crypto::RECOVERY_KWK_INFO);
        let (rec_wrap_iv, rec_wrapped_dek) = crypto::aes_gcm_seal(&kwk_rec, &*dek)?;
        drop(kwk_rec);
        drop(dek);

        items.push(serde_json::json!({
            "key": key,
            "secret_type": secret_type,
            "value_iv": URL_SAFE_NO_PAD.encode(value_iv),
            "value_ct": URL_SAFE_NO_PAD.encode(&value_ct),
            "wraps": [
                {
                    "method": "prf",
                    "credential_id": cred_id_b64,
                    "prf_eval_salt": prf_eval_salt_b64,
                    "hkdf_salt": URL_SAFE_NO_PAD.encode(hkdf_salt),
                    "iv": URL_SAFE_NO_PAD.encode(wrap_iv),
                    "wrapped_dek": URL_SAFE_NO_PAD.encode(&wrapped_dek_bytes),
                    "label": "primary"
                },
                {
                    "method": "recovery",
                    "credential_id": null,
                    "prf_eval_salt": null,
                    "hkdf_salt": URL_SAFE_NO_PAD.encode(rec_salt),
                    "iv": URL_SAFE_NO_PAD.encode(rec_wrap_iv),
                    "wrapped_dek": URL_SAFE_NO_PAD.encode(&rec_wrapped_dek),
                    "label": "recovery"
                }
            ]
        }));
    }
    drop(prf_output);

    let raw_id = js_sys::Reflect::get(&cred, &JsValue::from_str("rawId"))?;
    let cred_id = js_sys::Reflect::get(&cred, &JsValue::from_str("id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_type = js_sys::Reflect::get(&cred, &JsValue::from_str("type"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let resp = js_sys::Reflect::get(&cred, &JsValue::from_str("response"))?;
    let client_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("clientDataJSON"),
    )?);
    let auth_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("authenticatorData"),
    )?);
    let sig_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("signature"),
    )?);

    let migrate_submit = serde_json::json!({
        "items": items,
        "assertion": {
            "id": cred_id,
            "rawId": buf_to_base64url(&raw_id),
            "type": cred_type,
            "response": { "clientDataJSON": client_data_b64, "authenticatorData": auth_data_b64, "signature": sig_b64 }
        }
    });

    let post_init = RequestInit::new();
    post_init.set_method("POST");
    post_init.set_mode(RequestMode::Cors);
    post_init.set_body(&JsValue::from_str(&migrate_submit.to_string()));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post_init.set_headers(&hdrs);
    ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init("/verify", &post_init)?),
        )
        .await?,
    )
    .await?;

    set_html(
        body,
        &format!(
            r#"<div class="center"><div class="big-ico ok"><i class="ic ic-lock"></i></div><h2 class="t-ok">Migration complete</h2></div>
  <div class="recovery">
    <strong><i class="ic ic-alert"></i> Recovery code — save it NOW</strong>
    <p class="lead tight">One code for all secrets under this alias. We will not show it again.</p>
    <code>{rec_code}</code>
  </div>
  <p class="status">You can close this tab.</p>"#
        ),
    );
    Ok(())
}

// --- RECOVER MODE: recovery code → unwrap DEK → re-seal under the new passkey ---
async fn run_recover_mode(
    window: &web_sys::Window,
    document: &web_sys::Document,
    body: &web_sys::HtmlElement,
    json: &JsValue,
    options: JsValue,
) -> Result<(), JsValue> {
    use zeroize::Zeroizing;

    let data_val = js_sys::Reflect::get(json, &JsValue::from_str("data"))?;
    let prf_eval_salt_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("prf_eval_salt"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing prf_eval_salt"))?;
    let cred_id_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("credential_id"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing credential_id"))?;
    let items_js = js_sys::Reflect::get(&data_val, &JsValue::from_str("items"))?;
    let items_arr = items_js
        .dyn_ref::<js_sys::Array>()
        .ok_or_else(|| JsValue::from_str("items must be an array"))?;
    if items_arr.length() == 0 {
        return Err(JsValue::from_str("no items to recover"));
    }

    set_html(
        body,
        r#"<h2>Recovery PRF</h2>
  <p class="lead">Enter the recovery code saved when the secret was created.</p>
  <input type="password" id="rec-input" class="input mono" placeholder="Recovery code (base64url)…"
    autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" autofocus>
  <button id="submit-btn" class="btn">Next — Touch ID</button>"#,
    );

    let doc_clone = document.clone();
    let click_promise = js_sys::Promise::new(&mut move |resolve: js_sys::Function, _| {
        let btn = match doc_clone.get_element_by_id("submit-btn") {
            Some(b) => b,
            None => return,
        };
        let resolve_once = resolve.clone();
        let closure = Closure::once(move || {
            let _ = resolve_once.call0(&JsValue::null());
        });
        let _ = btn
            .unchecked_ref::<web_sys::EventTarget>()
            .add_event_listener_with_callback("click", closure.as_ref().unchecked_ref());
        closure.forget();
    });
    JsFuture::from(click_promise).await?;

    let rec_code_input = document
        .get_element_by_id("rec-input")
        .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok())
        .map(|inp| inp.value())
        .unwrap_or_default();
    if rec_code_input.trim().is_empty() {
        set_html(body, "<div class='center'><div class='big-ico bad'><i class='ic ic-x'></i></div><h2 class='t-danger'>Enter the recovery code</h2></div>");
        return Err(JsValue::from_str("empty recovery code"));
    }
    let rec_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(rec_code_input.trim().as_bytes())
            .map_err(|e| JsValue::from_str(&format!("invalid recovery code: {e}")))?,
    );

    set_html(body, "<div class='center'><div class='spinner'></div><p class='lead'>Touch ID — new passkey…</p></div>");

    let req_opts = CredentialRequestOptions::new();
    req_opts.set_public_key(&options.unchecked_into());
    let cred = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts)?,
    )
    .await?;

    let prf_output_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf_output_arr.length() != 32 {
        return Err(JsValue::from_str("PRF output must be 32 bytes"));
    }
    let mut prf_output = Zeroizing::new([0u8; 32]);
    prf_output_arr.copy_to(prf_output.as_mut());

    // New shared recovery code.
    let mut new_rec_bytes = Zeroizing::new([0u8; 20]);
    crypto::fill_random(new_rec_bytes.as_mut())?;
    let new_rec_code = URL_SAFE_NO_PAD.encode(&new_rec_bytes);

    let mut new_prf_wraps: Vec<serde_json::Value> = Vec::new();
    let mut new_rec_wraps: Vec<serde_json::Value> = Vec::new();

    for i in 0..items_arr.length() {
        let item = items_arr.get(i);
        let key = js_sys::Reflect::get(&item, &JsValue::from_str("key"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("item missing key"))?;

        let decode_field = |field: &str| -> Result<Vec<u8>, JsValue> {
            let b64 = js_sys::Reflect::get(&item, &JsValue::from_str(field))
                .ok()
                .and_then(|v| v.as_string())
                .ok_or_else(|| JsValue::from_str(field))?;
            URL_SAFE_NO_PAD
                .decode(&b64)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        };

        let hkdf_salt = decode_field("hkdf_salt")?;
        let wrap_iv_bytes = decode_field("wrap_iv")?;
        let wrapped_dek_bytes = decode_field("wrapped_dek")?;

        // Unwrap DEK using recovery KWK.
        let kwk_rec = crypto::hkdf_kwk(&rec_bytes, &hkdf_salt, crypto::RECOVERY_KWK_INFO);
        let dek_vec =
            crypto::aes_gcm_open(&kwk_rec, &wrap_iv_bytes, &wrapped_dek_bytes).map_err(|_| {
                JsValue::from_str("recovery unwrap failed — wrong code or corrupted wrap")
            })?;
        drop(kwk_rec);
        let dek_arr: [u8; 32] = dek_vec
            .try_into()
            .map_err(|_| JsValue::from_str("DEK must be 32 bytes"))?;
        let dek = Zeroizing::new(dek_arr);

        // New PRF wrap.
        let mut new_hkdf_salt = [0u8; 32];
        crypto::fill_random(&mut new_hkdf_salt)?;
        let kwk2 = crypto::hkdf_kwk(&*prf_output, &new_hkdf_salt, crypto::PRF_KWK_INFO);
        let (new_wrap_iv, new_wrapped_dek) = crypto::aes_gcm_seal(&kwk2, &*dek)?;
        drop(kwk2);

        // New recovery wrap.
        let mut new_rec_salt = [0u8; 32];
        crypto::fill_random(&mut new_rec_salt)?;
        let kwk_rec2 = crypto::hkdf_kwk(
            new_rec_bytes.as_ref(),
            &new_rec_salt,
            crypto::RECOVERY_KWK_INFO,
        );
        let (new_rec_wrap_iv, new_rec_wrapped_dek) = crypto::aes_gcm_seal(&kwk_rec2, &*dek)?;
        drop(kwk_rec2);
        drop(dek);

        new_prf_wraps.push(serde_json::json!({
            "method": "prf",
            "credential_id": cred_id_b64,
            "prf_eval_salt": prf_eval_salt_b64,
            "hkdf_salt": URL_SAFE_NO_PAD.encode(new_hkdf_salt),
            "iv": URL_SAFE_NO_PAD.encode(new_wrap_iv),
            "wrapped_dek": URL_SAFE_NO_PAD.encode(&new_wrapped_dek),
            "label": key
        }));
        new_rec_wraps.push(serde_json::json!({
            "method": "recovery",
            "credential_id": null,
            "prf_eval_salt": null,
            "hkdf_salt": URL_SAFE_NO_PAD.encode(new_rec_salt),
            "iv": URL_SAFE_NO_PAD.encode(new_rec_wrap_iv),
            "wrapped_dek": URL_SAFE_NO_PAD.encode(&new_rec_wrapped_dek),
            "label": key
        }));
    }
    drop(prf_output);

    let raw_id = js_sys::Reflect::get(&cred, &JsValue::from_str("rawId"))?;
    let cred_id = js_sys::Reflect::get(&cred, &JsValue::from_str("id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_type = js_sys::Reflect::get(&cred, &JsValue::from_str("type"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let resp = js_sys::Reflect::get(&cred, &JsValue::from_str("response"))?;
    let client_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("clientDataJSON"),
    )?);
    let auth_data_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("authenticatorData"),
    )?);
    let sig_b64 = buf_to_base64url(&js_sys::Reflect::get(
        &resp,
        &JsValue::from_str("signature"),
    )?);

    let recover_submit = serde_json::json!({
        "new_prf_wraps": new_prf_wraps,
        "new_rec_wraps": new_rec_wraps,
        "assertion": {
            "id": cred_id,
            "rawId": buf_to_base64url(&raw_id),
            "type": cred_type,
            "response": { "clientDataJSON": client_data_b64, "authenticatorData": auth_data_b64, "signature": sig_b64 }
        }
    });

    let post_init = RequestInit::new();
    post_init.set_method("POST");
    post_init.set_mode(RequestMode::Cors);
    post_init.set_body(&JsValue::from_str(&recover_submit.to_string()));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post_init.set_headers(&hdrs);
    ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init("/verify", &post_init)?),
        )
        .await?,
    )
    .await?;

    set_html(
        body,
        &format!(
            r#"<div class="center"><div class="big-ico ok"><i class="ic ic-lock"></i></div><h2 class="t-ok">Recovery complete</h2></div>
  <div class="recovery">
    <strong><i class="ic ic-alert"></i> New recovery code — save it NOW</strong>
    <p class="lead tight">The old code no longer works. We will not show the new one again.</p>
    <code>{new_rec_code}</code>
  </div>
  <p class="status">You can close this tab.</p>"#
        ),
    );
    Ok(())
}

// --- ADD_PRF_WRAP MODE: two sequential Touch IDs → add a wrap under the second passkey ---
async fn run_add_prf_wrap_mode(
    window: &web_sys::Window,
    _document: &web_sys::Document,
    body: &web_sys::HtmlElement,
    json: &JsValue,
    options: JsValue,
) -> Result<(), JsValue> {
    use zeroize::Zeroizing;

    let data_val = js_sys::Reflect::get(json, &JsValue::from_str("data"))?;
    let options2_str = js_sys::Reflect::get(&data_val, &JsValue::from_str("options2"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing options2"))?;
    let new_prf_eval_salt_b64 =
        js_sys::Reflect::get(&data_val, &JsValue::from_str("new_prf_eval_salt"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("missing new_prf_eval_salt"))?;
    let new_cred_id_b64 = js_sys::Reflect::get(&data_val, &JsValue::from_str("new_credential_id"))
        .ok()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsValue::from_str("missing new_credential_id"))?;
    let items_js = js_sys::Reflect::get(&data_val, &JsValue::from_str("items"))?;
    let items_arr = items_js
        .dyn_ref::<js_sys::Array>()
        .ok_or_else(|| JsValue::from_str("items must be an array"))?;
    if items_arr.length() == 0 {
        return Err(JsValue::from_str("no items to wrap"));
    }

    // Step 1: Touch ID with existing passkey → PRF1 → unwrap DEKs.
    set_html(body, "<div class='center'><div class='spinner'></div><p class='lead'>Step 1/2: Touch ID (existing passkey)…</p></div>");
    let req_opts1 = CredentialRequestOptions::new();
    req_opts1.set_public_key(&options.unchecked_into());
    let cred1 = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts1)?,
    )
    .await?;

    let prf1_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred1, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred1)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf1_arr.length() != 32 {
        return Err(JsValue::from_str("PRF1 output must be 32 bytes"));
    }
    let mut prf1 = Zeroizing::new([0u8; 32]);
    prf1_arr.copy_to(prf1.as_mut());

    // Unwrap all DEKs with PRF1.
    let mut deks: Vec<(String, Zeroizing<[u8; 32]>)> = Vec::new();
    for i in 0..items_arr.length() {
        let item = items_arr.get(i);
        let key = js_sys::Reflect::get(&item, &JsValue::from_str("key"))
            .ok()
            .and_then(|v| v.as_string())
            .ok_or_else(|| JsValue::from_str("item missing key"))?;

        let decode_field = |field: &str| -> Result<Vec<u8>, JsValue> {
            let b64 = js_sys::Reflect::get(&item, &JsValue::from_str(field))
                .ok()
                .and_then(|v| v.as_string())
                .ok_or_else(|| JsValue::from_str(field))?;
            URL_SAFE_NO_PAD
                .decode(&b64)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        };

        let hkdf_salt = decode_field("hkdf_salt")?;
        let wrap_iv = decode_field("wrap_iv")?;
        let wrapped_dek = decode_field("wrapped_dek")?;

        let kwk1 = crypto::hkdf_kwk(&*prf1, &hkdf_salt, crypto::PRF_KWK_INFO);
        let dek_vec = crypto::aes_gcm_open(&kwk1, &wrap_iv, &wrapped_dek).map_err(|_| {
            JsValue::from_str("PRF1 unwrap failed — wrong passkey or corrupted wrap")
        })?;
        drop(kwk1);
        let dek_arr: [u8; 32] = dek_vec
            .try_into()
            .map_err(|_| JsValue::from_str("DEK must be 32 bytes"))?;
        deks.push((key, Zeroizing::new(dek_arr)));
    }
    drop(prf1);

    // Build assertion1.
    let raw_id1 = js_sys::Reflect::get(&cred1, &JsValue::from_str("rawId"))?;
    let cred_id1 = js_sys::Reflect::get(&cred1, &JsValue::from_str("id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_type1 = js_sys::Reflect::get(&cred1, &JsValue::from_str("type"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let resp1 = js_sys::Reflect::get(&cred1, &JsValue::from_str("response"))?;
    let assertion1 = serde_json::json!({
        "id": cred_id1,
        "rawId": buf_to_base64url(&raw_id1),
        "type": cred_type1,
        "response": {
            "clientDataJSON": buf_to_base64url(&js_sys::Reflect::get(&resp1, &JsValue::from_str("clientDataJSON"))?),
            "authenticatorData": buf_to_base64url(&js_sys::Reflect::get(&resp1, &JsValue::from_str("authenticatorData"))?),
            "signature": buf_to_base64url(&js_sys::Reflect::get(&resp1, &JsValue::from_str("signature"))?)
        }
    });

    // Step 2: parse options2, inject prf.eval.first, Touch ID with new passkey → PRF2.
    set_html(body, "<div class='center'><div class='spinner'></div><p class='lead'>Step 2/2: Touch ID (new passkey)…</p></div>");

    let options2_json = js_sys::JSON::parse(&options2_str)
        .map_err(|_| JsValue::from_str("invalid options2 JSON"))?;
    let pk_key = JsValue::from_str("publicKey");
    let options2 = if js_sys::Reflect::has(&options2_json, &pk_key)? {
        js_sys::Reflect::get(&options2_json, &pk_key)?
    } else {
        options2_json.clone()
    };

    // Inject prf.eval.first for second passkey.
    let ext2_obj = js_sys::Object::new();
    let prf2_obj = js_sys::Object::new();
    let eval2_obj = js_sys::Object::new();
    js_sys::Reflect::set(
        &eval2_obj,
        &JsValue::from_str("first"),
        &JsValue::from_str(&new_prf_eval_salt_b64),
    )?;
    js_sys::Reflect::set(&prf2_obj, &JsValue::from_str("eval"), &eval2_obj)?;
    js_sys::Reflect::set(&ext2_obj, &JsValue::from_str("prf"), &prf2_obj)?;
    js_sys::Reflect::set(&options2, &JsValue::from_str("extensions"), &ext2_obj)?;
    fix_binary_fields(window, &options2)?;

    let req_opts2 = CredentialRequestOptions::new();
    req_opts2.set_public_key(&options2.unchecked_into());
    let cred2 = JsFuture::from(
        window
            .navigator()
            .credentials()
            .get_with_options(&req_opts2)?,
    )
    .await?;

    let prf2_arr = {
        let get_ext_fn =
            js_sys::Reflect::get(&cred2, &JsValue::from_str("getClientExtensionResults"))?;
        let ext = get_ext_fn
            .unchecked_ref::<js_sys::Function>()
            .call0(&cred2)?;
        let prf = js_sys::Reflect::get(&ext, &JsValue::from_str("prf"))?;
        let results = js_sys::Reflect::get(&prf, &JsValue::from_str("results"))?;
        let first = js_sys::Reflect::get(&results, &JsValue::from_str("first"))?;
        js_sys::Uint8Array::new(&first)
    };
    if prf2_arr.length() != 32 {
        return Err(JsValue::from_str("PRF2 output must be 32 bytes"));
    }
    let mut prf2 = Zeroizing::new([0u8; 32]);
    prf2_arr.copy_to(prf2.as_mut());

    // Wrap each DEK with PRF2.
    let mut new_wraps: Vec<serde_json::Value> = Vec::new();
    for (key, dek) in &deks {
        let mut new_hkdf_salt = [0u8; 32];
        crypto::fill_random(&mut new_hkdf_salt)?;
        let kwk2 = crypto::hkdf_kwk(&*prf2, &new_hkdf_salt, crypto::PRF_KWK_INFO);
        let (new_wrap_iv, new_wrapped_dek) = crypto::aes_gcm_seal(&kwk2, dek.as_ref())?;
        drop(kwk2);

        new_wraps.push(serde_json::json!({
            "key": key,
            "credential_id": new_cred_id_b64,
            "prf_eval_salt": new_prf_eval_salt_b64,
            "hkdf_salt": URL_SAFE_NO_PAD.encode(new_hkdf_salt),
            "iv": URL_SAFE_NO_PAD.encode(new_wrap_iv),
            "wrapped_dek": URL_SAFE_NO_PAD.encode(&new_wrapped_dek)
        }));
    }
    drop(prf2);
    // Drop all DEKs.
    deks.clear();

    let raw_id2 = js_sys::Reflect::get(&cred2, &JsValue::from_str("rawId"))?;
    let cred_id2 = js_sys::Reflect::get(&cred2, &JsValue::from_str("id"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let cred_type2 = js_sys::Reflect::get(&cred2, &JsValue::from_str("type"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let resp2 = js_sys::Reflect::get(&cred2, &JsValue::from_str("response"))?;
    let assertion2 = serde_json::json!({
        "id": cred_id2,
        "rawId": buf_to_base64url(&raw_id2),
        "type": cred_type2,
        "response": {
            "clientDataJSON": buf_to_base64url(&js_sys::Reflect::get(&resp2, &JsValue::from_str("clientDataJSON"))?),
            "authenticatorData": buf_to_base64url(&js_sys::Reflect::get(&resp2, &JsValue::from_str("authenticatorData"))?),
            "signature": buf_to_base64url(&js_sys::Reflect::get(&resp2, &JsValue::from_str("signature"))?)
        }
    });

    let add_wrap_submit = serde_json::json!({
        "new_wraps": new_wraps,
        "assertion1": assertion1,
        "assertion2": assertion2
    });

    let post_init = RequestInit::new();
    post_init.set_method("POST");
    post_init.set_mode(RequestMode::Cors);
    post_init.set_body(&JsValue::from_str(&add_wrap_submit.to_string()));
    let hdrs = web_sys::Headers::new()?;
    hdrs.set("Content-Type", "application/json")?;
    add_bridge_token(&hdrs)?;
    post_init.set_headers(&hdrs);
    ensure_ok(
        JsFuture::from(
            window.fetch_with_request(&Request::new_with_str_and_init("/verify", &post_init)?),
        )
        .await?,
    )
    .await?;

    set_html(body,
        "<div class='center'><div class='big-ico ok'><i class='ic ic-check'></i></div><h2 class='t-ok'>Second passkey added</h2>\
         <p class='lead'>DEK wrapped under the new passkey. You can close this tab.</p></div>",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_validation() {
        assert!(valid_alias("srv-idrac"));
        assert!(valid_alias("cf.m_prod-2"));
        assert!(!valid_alias(""));
        assert!(!valid_alias("bad alias"));
        assert!(!valid_alias("a/b"));
        assert!(!valid_alias("<img>"));
        assert!(!valid_alias(&"a".repeat(65)));
    }

    #[test]
    fn env_validation() {
        assert!(valid_env("IDRAC_PASS"));
        assert!(valid_env("_X1"));
        assert!(!valid_env(""));
        assert!(!valid_env("9X"));
        assert!(!valid_env("A-B"));
        assert!(!valid_env("A B"));
        assert!(!valid_env(&"A".repeat(65)));
    }

    #[test]
    fn escape_blocks_markup() {
        assert_eq!(
            html_escape("<a href='x'>\"&"),
            "&lt;a href=&#39;x&#39;&gt;&quot;&amp;"
        );
    }
}
