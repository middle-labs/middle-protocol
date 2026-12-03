//! Minimal, safe-wrapped Node-API v8 native addon for `@untethered-router/transport`.
//! Runs attested AWS Nitro TLS 1.3 requests on a shared Tokio runtime via
//! `napi_threadsafe_function` (never blocking Node's libuv worker pool), with
//! `catch_unwind` FFI guards, strict status checks, and input size ceilings.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::OnceLock;
use std::time::Duration;

use untethered_nitro::client::{
    attested_http_request_with_evidence, probe_attested_endpoint, AttestedEndpointConfig,
    AttestedHttpExchange, AttestedHttpRequest,
};
use untethered_nitro::framing::MAX_BODY;
use untethered_protocol::{decode_manifest, hash_manifest};

type napi_env = *mut c_void;
type napi_value = *mut c_void;
type napi_callback_info = *mut c_void;
type napi_deferred = *mut c_void;
type napi_threadsafe_function = *mut c_void;
type napi_status = i32;

const NAPI_OK: napi_status = 0;
const NAPI_TSFN_BLOCKING: i32 = 1;
const NAPI_TSFN_RELEASE: i32 = 0;

const MAX_JS_STRING_BYTES: usize = 1024 * 1024;
const NATIVE_CALL_TIMEOUT: Duration = Duration::from_secs(135);

type napi_callback = unsafe extern "C" fn(env: napi_env, info: napi_callback_info) -> napi_value;
type napi_threadsafe_function_call_js = unsafe extern "C" fn(
    env: napi_env,
    js_callback: napi_value,
    context: *mut c_void,
    data: *mut c_void,
);
type napi_finalize =
    unsafe extern "C" fn(env: napi_env, finalize_data: *mut c_void, finalize_hint: *mut c_void);

extern "C" {
    fn napi_create_function(
        env: napi_env,
        utf8name: *const c_char,
        length: usize,
        cb: napi_callback,
        data: *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_set_named_property(
        env: napi_env,
        object: napi_value,
        utf8name: *const c_char,
        value: napi_value,
    ) -> napi_status;
    fn napi_get_cb_info(
        env: napi_env,
        cbinfo: napi_callback_info,
        argc: *mut usize,
        argv: *mut napi_value,
        this_arg: *mut napi_value,
        data: *mut *mut c_void,
    ) -> napi_status;
    fn napi_get_value_string_utf8(
        env: napi_env,
        value: napi_value,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> napi_status;
    fn napi_create_string_utf8(
        env: napi_env,
        str_: *const c_char,
        length: usize,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_create_uint32(env: napi_env, value: u32, result: *mut napi_value) -> napi_status;
    fn napi_create_object(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_create_error(
        env: napi_env,
        code: napi_value,
        msg: napi_value,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_throw_error(env: napi_env, code: *const c_char, msg: *const c_char) -> napi_status;
    fn napi_get_buffer_info(
        env: napi_env,
        value: napi_value,
        data: *mut *mut c_void,
        length: *mut usize,
    ) -> napi_status;
    fn napi_create_buffer_copy(
        env: napi_env,
        length: usize,
        data: *const c_void,
        result_data: *mut *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_create_promise(
        env: napi_env,
        deferred: *mut napi_deferred,
        promise: *mut napi_value,
    ) -> napi_status;
    fn napi_resolve_deferred(
        env: napi_env,
        deferred: napi_deferred,
        resolution: napi_value,
    ) -> napi_status;
    fn napi_reject_deferred(
        env: napi_env,
        deferred: napi_deferred,
        rejection: napi_value,
    ) -> napi_status;
    fn napi_create_threadsafe_function(
        env: napi_env,
        func: napi_value,
        async_resource: napi_value,
        async_resource_name: napi_value,
        max_queue_size: usize,
        initial_thread_count: usize,
        thread_finalize_data: *mut c_void,
        thread_finalize_cb: Option<napi_finalize>,
        context: *mut c_void,
        call_js_cb: napi_threadsafe_function_call_js,
        result: *mut napi_threadsafe_function,
    ) -> napi_status;
    fn napi_call_threadsafe_function(
        func: napi_threadsafe_function,
        data: *mut c_void,
        is_blocking: i32,
    ) -> napi_status;
    fn napi_release_threadsafe_function(func: napi_threadsafe_function, mode: i32) -> napi_status;
}

fn runtime() -> Result<&'static tokio::runtime::Runtime, &'static str> {
    static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|_| "Failed to initialize native Tokio runtime")
}

unsafe fn read_js_string(
    env: napi_env,
    value: napi_value,
    max_len: usize,
) -> Result<String, &'static str> {
    let mut len: usize = 0;
    if napi_get_value_string_utf8(env, value, ptr::null_mut(), 0, &mut len) != NAPI_OK {
        return Err("expected string argument");
    }
    if len > max_len {
        return Err("string argument exceeds maximum allowed length");
    }
    let Some(alloc_len) = len.checked_add(1) else {
        return Err("string argument length overflow");
    };
    let mut buf = vec![0u8; alloc_len];
    let mut copied: usize = 0;
    if napi_get_value_string_utf8(
        env,
        value,
        buf.as_mut_ptr().cast::<c_char>(),
        buf.len(),
        &mut copied,
    ) != NAPI_OK
    {
        return Err("failed to read string argument");
    }
    buf.truncate(copied.min(len));
    String::from_utf8(buf).map_err(|_| "invalid UTF-8 string argument")
}

unsafe fn read_js_buffer(
    env: napi_env,
    value: napi_value,
    max_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut data: *mut c_void = ptr::null_mut();
    let mut len: usize = 0;
    if napi_get_buffer_info(env, value, &mut data, &mut len) != NAPI_OK {
        return Err("expected Buffer argument");
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() {
        return Err("invalid Buffer pointer");
    }
    if len > max_len {
        return Err("Buffer argument exceeds maximum allowed length");
    }
    Ok(std::slice::from_raw_parts(data.cast::<u8>(), len).to_vec())
}

unsafe fn make_js_string(env: napi_env, text: &str) -> Result<napi_value, &'static str> {
    let mut out: napi_value = ptr::null_mut();
    if napi_create_string_utf8(env, text.as_ptr().cast::<c_char>(), text.len(), &mut out) != NAPI_OK
        || out.is_null()
    {
        return Err("failed to allocate JS string");
    }
    Ok(out)
}

unsafe fn make_js_error(env: napi_env, message: &str) -> Result<napi_value, &'static str> {
    let msg = make_js_string(env, message)?;
    let mut err: napi_value = ptr::null_mut();
    if napi_create_error(env, ptr::null_mut(), msg, &mut err) != NAPI_OK || err.is_null() {
        return Err("failed to allocate JS error");
    }
    Ok(err)
}

unsafe fn reject_deferred_with_msg(env: napi_env, deferred: napi_deferred, message: &str) {
    if let Ok(err) = make_js_error(env, message) {
        let _ = napi_reject_deferred(env, deferred, err);
    }
}

unsafe fn throw_js_error(env: napi_env, message: &str) -> napi_value {
    if let Ok(cmsg) = CString::new(message) {
        let _ = napi_throw_error(env, ptr::null(), cmsg.as_ptr());
    }
    ptr::null_mut()
}

struct SendTsfn(napi_threadsafe_function);
unsafe impl Send for SendTsfn {}

struct SendDeferred(napi_deferred);
unsafe impl Send for SendDeferred {}

enum NativeCompletion {
    Probe(Result<String, String>),
    Http(Result<AttestedHttpExchange, String>),
}

struct CompletionPayload {
    deferred: napi_deferred,
    outcome: NativeCompletion,
}

unsafe extern "C" fn deliver_completion_js(
    env: napi_env,
    _js_callback: napi_value,
    _context: *mut c_void,
    data: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() {
            return;
        }
        let payload = Box::from_raw(data.cast::<CompletionPayload>());
        // When Node is shutting down, `env` may be null.
        if env.is_null() {
            return;
        }
        match payload.outcome {
            NativeCompletion::Probe(Ok(json)) => match make_js_string(env, &json) {
                Ok(val) => {
                    let _ = napi_resolve_deferred(env, payload.deferred, val);
                }
                Err(_) => reject_deferred_with_msg(
                    env,
                    payload.deferred,
                    "Attested HTTPS transport failed",
                ),
            },
            NativeCompletion::Probe(Err(msg)) => {
                reject_deferred_with_msg(env, payload.deferred, &msg);
            }
            NativeCompletion::Http(Ok(exchange)) => {
                let build_res = (|| -> Result<napi_value, &'static str> {
                    let resp = &exchange.response;
                    let headers_json = serde_json::to_string(&resp.headers)
                        .map_err(|_| "failed to serialize response headers")?;
                    let headers_val = make_js_string(env, &headers_json)?;
                    let evidence_json = serde_json::to_string(&exchange.evidence)
                        .map_err(|_| "failed to serialize attestation evidence")?;
                    let evidence_val = make_js_string(env, &evidence_json)?;
                    let mut obj: napi_value = ptr::null_mut();
                    let mut status_val: napi_value = ptr::null_mut();
                    let mut body_val: napi_value = ptr::null_mut();
                    let mut body_ptr: *mut c_void = ptr::null_mut();
                    if napi_create_object(env, &mut obj) != NAPI_OK || obj.is_null() {
                        return Err("failed to allocate response object");
                    }
                    if napi_create_uint32(env, u32::from(resp.status), &mut status_val) != NAPI_OK
                        || status_val.is_null()
                    {
                        return Err("failed to allocate status");
                    }
                    let src_ptr = if resp.body.is_empty() {
                        ptr::null()
                    } else {
                        resp.body.as_ptr().cast::<c_void>()
                    };
                    if napi_create_buffer_copy(
                        env,
                        resp.body.len(),
                        src_ptr,
                        &mut body_ptr,
                        &mut body_val,
                    ) != NAPI_OK
                        || body_val.is_null()
                    {
                        return Err("failed to allocate response buffer");
                    }
                    if napi_set_named_property(env, obj, c"status".as_ptr(), status_val) != NAPI_OK
                        || napi_set_named_property(env, obj, c"headersJson".as_ptr(), headers_val)
                            != NAPI_OK
                        || napi_set_named_property(env, obj, c"body".as_ptr(), body_val) != NAPI_OK
                        || napi_set_named_property(env, obj, c"evidenceJson".as_ptr(), evidence_val)
                            != NAPI_OK
                    {
                        return Err("failed to populate response object");
                    }
                    Ok(obj)
                })();
                match build_res {
                    Ok(obj) => {
                        let _ = napi_resolve_deferred(env, payload.deferred, obj);
                    }
                    Err(_) => reject_deferred_with_msg(
                        env,
                        payload.deferred,
                        "Attested HTTPS transport failed",
                    ),
                }
            }
            NativeCompletion::Http(Err(msg)) => {
                reject_deferred_with_msg(env, payload.deferred, &msg);
            }
        }
    }));
}

unsafe fn spawn_tsfn_task<F>(env: napi_env, resource_name: &str, fut: F) -> napi_value
where
    F: std::future::Future<Output = NativeCompletion> + Send + 'static,
{
    let rt = match runtime() {
        Ok(rt) => rt,
        Err(msg) => return throw_js_error(env, msg),
    };
    let mut deferred: napi_deferred = ptr::null_mut();
    let mut promise: napi_value = ptr::null_mut();
    if napi_create_promise(env, &mut deferred, &mut promise) != NAPI_OK
        || deferred.is_null()
        || promise.is_null()
    {
        return throw_js_error(env, "Failed to create promise");
    }

    let name_val = match make_js_string(env, resource_name) {
        Ok(v) => v,
        Err(msg) => {
            reject_deferred_with_msg(env, deferred, msg);
            return promise;
        }
    };

    let mut tsfn: napi_threadsafe_function = ptr::null_mut();
    if napi_create_threadsafe_function(
        env,
        ptr::null_mut(),
        ptr::null_mut(),
        name_val,
        1,
        1,
        ptr::null_mut(),
        None,
        ptr::null_mut(),
        deliver_completion_js,
        &mut tsfn,
    ) != NAPI_OK
        || tsfn.is_null()
    {
        reject_deferred_with_msg(env, deferred, "Failed to create async completion channel");
        return promise;
    }

    let tsfn_send = SendTsfn(tsfn);
    let deferred_send = SendDeferred(deferred);
    rt.spawn(async move {
        let tsfn = tsfn_send;
        let deferred = deferred_send;
        let outcome = fut.await;
        let payload = Box::into_raw(Box::new(CompletionPayload {
            deferred: deferred.0,
            outcome,
        }));
        let status =
            napi_call_threadsafe_function(tsfn.0, payload.cast::<c_void>(), NAPI_TSFN_BLOCKING);
        if status != NAPI_OK {
            let _ = Box::from_raw(payload);
        }
        let _ = napi_release_threadsafe_function(tsfn.0, NAPI_TSFN_RELEASE);
    });

    promise
}

unsafe extern "C" fn js_probe_attested_endpoint(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    catch_unwind(AssertUnwindSafe(|| {
        let mut argc: usize = 1;
        let mut argv: [napi_value; 1] = [ptr::null_mut()];
        if napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != NAPI_OK
            || argc < 1
        {
            return throw_js_error(env, "probeAttestedEndpoint expects 1 argument");
        }
        let cfg_json = match read_js_string(env, argv[0], MAX_JS_STRING_BYTES) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let config: AttestedEndpointConfig = match serde_json::from_str(&cfg_json) {
            Ok(c) => c,
            Err(_) => return throw_js_error(env, "Invalid attested endpoint config"),
        };

        spawn_tsfn_task(env, "untethered_probe_attested_endpoint", async move {
            let outcome =
                tokio::time::timeout(NATIVE_CALL_TIMEOUT, probe_attested_endpoint(&config)).await;
            NativeCompletion::Probe(match outcome {
                Ok(Ok(ev)) => {
                    serde_json::to_string(&ev).map_err(|_| "Attested HTTPS transport failed".into())
                }
                _ => Err("Attested HTTPS transport failed".into()),
            })
        })
    }))
    .unwrap_or_else(|_| throw_js_error(env, "Internal native transport error"))
}

unsafe extern "C" fn js_attested_http_request(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    catch_unwind(AssertUnwindSafe(|| {
        let mut argc: usize = 5;
        let mut argv: [napi_value; 5] = [ptr::null_mut(); 5];
        if napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != NAPI_OK
            || argc < 5
        {
            return throw_js_error(env, "attestedHttpRequest expects 5 arguments");
        }
        let cfg_json = match read_js_string(env, argv[0], MAX_JS_STRING_BYTES) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let method = match read_js_string(env, argv[1], 32) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let path = match read_js_string(env, argv[2], 16 * 1024) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let headers_json = match read_js_string(env, argv[3], 64 * 1024) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let body = match read_js_buffer(env, argv[4], MAX_BODY) {
            Ok(b) => b,
            Err(msg) => return throw_js_error(env, msg),
        };
        let config: AttestedEndpointConfig = match serde_json::from_str(&cfg_json) {
            Ok(c) => c,
            Err(_) => return throw_js_error(env, "Invalid attested endpoint config"),
        };
        let headers: Vec<(String, String)> = match serde_json::from_str(&headers_json) {
            Ok(h) => h,
            Err(_) => return throw_js_error(env, "Invalid headers JSON"),
        };
        let request = AttestedHttpRequest {
            method,
            path,
            headers,
            body,
        };

        spawn_tsfn_task(env, "untethered_attested_http_request", async move {
            let outcome = tokio::time::timeout(
                NATIVE_CALL_TIMEOUT,
                attested_http_request_with_evidence(&config, &request),
            )
            .await;
            NativeCompletion::Http(match outcome {
                Ok(Ok(exchange)) => Ok(exchange),
                _ => Err("Attested HTTPS transport failed".into()),
            })
        })
    }))
    .unwrap_or_else(|_| throw_js_error(env, "Internal native transport error"))
}

unsafe extern "C" fn js_hash_manifest(env: napi_env, info: napi_callback_info) -> napi_value {
    catch_unwind(AssertUnwindSafe(|| {
        let mut argc: usize = 1;
        let mut argv: [napi_value; 1] = [ptr::null_mut()];
        if napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != NAPI_OK
            || argc < 1
        {
            return throw_js_error(env, "hashManifest expects 1 argument");
        }
        let raw = match read_js_string(env, argv[0], MAX_JS_STRING_BYTES) {
            Ok(s) => s,
            Err(msg) => return throw_js_error(env, msg),
        };
        let val: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => return throw_js_error(env, "Invalid manifest JSON"),
        };
        let manifest = match decode_manifest(&val) {
            Ok(m) => m,
            Err(e) => return throw_js_error(env, &e.to_string()),
        };
        let hash = match hash_manifest(&manifest) {
            Ok(h) => h,
            Err(e) => return throw_js_error(env, &e.to_string()),
        };
        let mut hex_out = String::with_capacity(64);
        for b in hash {
            use std::fmt::Write;
            let _ = write!(&mut hex_out, "{b:02x}");
        }
        match make_js_string(env, &hex_out) {
            Ok(s) => s,
            Err(msg) => throw_js_error(env, msg),
        }
    }))
    .unwrap_or_else(|_| throw_js_error(env, "Internal native transport error"))
}

/// Node-API module entrypoint invoked by the Node.js runtime when loading the `.node` addon.
///
/// # Safety
/// Must only be called by the Node.js N-API loader with valid `env` and `exports` handles.
#[no_mangle]
pub unsafe extern "C" fn napi_register_module_v1(env: napi_env, exports: napi_value) -> napi_value {
    catch_unwind(AssertUnwindSafe(|| {
        let fns: [(&std::ffi::CStr, napi_callback); 3] = [
            (c"probeAttestedEndpoint", js_probe_attested_endpoint),
            (c"attestedHttpRequest", js_attested_http_request),
            (c"hashManifest", js_hash_manifest),
        ];
        for (name, cb) in fns {
            let mut func: napi_value = ptr::null_mut();
            if napi_create_function(
                env,
                name.as_ptr(),
                name.to_bytes().len(),
                cb,
                ptr::null_mut(),
                &mut func,
            ) == NAPI_OK
                && !func.is_null()
            {
                let _ = napi_set_named_property(env, exports, name.as_ptr(), func);
            }
        }
        exports
    }))
    .unwrap_or(exports)
}

#[cfg(test)]
mod tests {
    use untethered_nitro::AttestationEvidence;

    #[test]
    fn attestation_evidence_json_serializes_expected_napi_fields() {
        let ev = AttestationEvidence {
            evidence_hash: "aa".repeat(32),
            quote_sha256: "bb".repeat(32),
            tls_peer_key_sha256: "cc".repeat(32),
            pcr0: "dd".repeat(48),
            pcr3: "ee".repeat(48),
            quote_base64: Some("AQID".into()),
            timestamp_ms: 1_796_000_000_000,
        };
        let json = serde_json::to_string(&ev).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["evidenceHash"], "aa".repeat(32));
        assert_eq!(parsed["quoteSha256"], "bb".repeat(32));
        assert_eq!(parsed["tlsPeerKeySha256"], "cc".repeat(32));
        assert_eq!(parsed["pcr0"], "dd".repeat(48));
        assert_eq!(parsed["pcr3"], "ee".repeat(48));
        assert_eq!(parsed["quoteBase64"], "AQID");
        assert_eq!(parsed["timestampMs"], 1_796_000_000_000i64);

        let without_quote = AttestationEvidence {
            quote_base64: None,
            ..ev
        };
        let parsed_no_quote: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&without_quote).unwrap()).unwrap();
        assert!(parsed_no_quote.get("quoteBase64").is_none());
    }
}
