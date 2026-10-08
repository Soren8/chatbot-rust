//! `Idempotency-Key` replay for thread POSTs that create work: a retried
//! request with the same key and body gets the first response back instead of
//! starting a second turn, thread, terminal, push or pull request.

use std::sync::Mutex;

use axum::{
    body::{self, Body},
    http::{Method, Request, Response, StatusCode},
    middleware::Next,
    response::IntoResponse,
};
use chatbot_core::operation_receipt::{Receipt, ReceiptClock, ReceiptOutcome, SystemReceiptClock};
use serde_json::Value;

use super::routes::{authorized, mutation_context};
use crate::{
    http_error::api_error,
    idempotency::{operation_request, replay, reused, InFlightOperations, OwnerReceipts},
    services::AppServices,
};

const MAX_REQUEST: usize = 64 * 1024;
const MAX_RESPONSE: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub struct ThreadReceipts {
    receipts: Mutex<OwnerReceipts<()>>,
    flights: InFlightOperations,
}

pub async fn receipts(request: Request<Body>, next: Next) -> Response<Body> {
    if request.method() != Method::POST || !request.headers().contains_key("idempotency-key") {
        return next.run(request).await;
    }
    let services = AppServices::from_extensions(request.extensions());
    let owner = {
        let Ok(data) = mutation_context(&services, request.headers()) else {
            return next.run(request).await;
        };
        let Ok(verified) = authorized(&services, &data) else {
            return next.run(request).await;
        };
        verified.username().to_owned()
    };
    let (parts, body) = request.into_parts();
    let Ok(bytes) = body::to_bytes(body, MAX_REQUEST).await else {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "thread_body_too_large").into_response();
    };
    let semantic = serde_json::from_slice::<Value>(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    let operation = match operation_request(&parts.headers, parts.uri.path(), &semantic) {
        Ok(Some(operation)) => operation,
        Ok(None) => return next.run(Request::from_parts(parts, Body::from(bytes))).await,
        Err(err) => return err.into_response(),
    };
    let store = services.thread_receipts();
    let _flight = store.flights.acquire(&owner, &operation.id).await;
    {
        let receipts = store.receipts.lock().unwrap_or_else(|e| e.into_inner());
        match receipts.get(&owner, &operation.id, SystemReceiptClock.now_secs()) {
            Some((receipt, _)) if !receipt.matches(&operation) => return reused().into_response(),
            Some((receipt, _)) => {
                return replay(receipt).unwrap_or_else(IntoResponse::into_response);
            }
            None => {}
        }
    }
    let response = next.run(Request::from_parts(parts, Body::from(bytes))).await;
    let status = response.status();
    if status.is_server_error() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let Ok(bytes) = body::to_bytes(body, MAX_RESPONSE).await else {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_response_too_large")
            .into_response();
    };
    let outcome = if status.is_success() {
        ReceiptOutcome::Applied
    } else {
        ReceiptOutcome::Rejected
    };
    let receipt = Receipt::new(
        &operation,
        outcome,
        status.as_u16(),
        bytes.to_vec(),
        SystemReceiptClock.now_secs(),
    );
    store
        .receipts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(&owner, receipt, ());
    Response::from_parts(parts, Body::from(bytes))
}
