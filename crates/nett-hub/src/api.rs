//! The Hub's HTTP interface (design/hub.md section 4): link, receive site, status;
//! `/node/v1/connect` is the node gateway.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Request, State as AxumState};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Router, body::Bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nett_mesh::config::MAX_DESIRED_BYTES;
use nett_proto::api::{
    BackupStatus, CONNECT_PATH, EVENTS_PATH, Event, LINK_PATH, LINKS_STREAM_PATH, LinkRequest,
    LinkResponse, MachineStatus, Problem, PushResponse, SITE_PATH, STATUS_PATH, StatusResponse,
    UPDATES_PATH,
};
use nett_site::state::State;
use nett_trust::anchors::{TrustAnchors, TrustAnchorsDoc};

use crate::hub::{Hub, MAX_LINK_REQUESTS, PushError};
use crate::{now, random, sha256};

/// The largest link request. It holds the one-time secret and the trust anchor list, and a signed
/// payload, the one that updates the list among them, is no larger than this.
pub const MAX_LINK_BYTES: usize = nett_trust::canonical::MAX_DOCUMENT_BYTES;

/// How long the Hub waits for the body of a link request.
const LINK_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The two routes that read a body each take what theirs holds (protocol.md section 11).
pub fn router(hub: Arc<Hub>) -> Router {
    let site_bytes = usize::try_from(MAX_DESIRED_BYTES).unwrap_or(usize::MAX);
    Router::new()
        .route(
            LINK_PATH,
            post(link).layer(DefaultBodyLimit::max(MAX_LINK_BYTES)),
        )
        .route(
            SITE_PATH,
            put(push).layer(DefaultBodyLimit::max(site_bytes)),
        )
        .route(STATUS_PATH, get(status))
        .route(UPDATES_PATH, get(updates))
        .route(EVENTS_PATH, get(events))
        .route(LINKS_STREAM_PATH, get(links_stream))
        .route(CONNECT_PATH, get(crate::gateway::connect))
        .with_state(hub)
}

fn problem(status: StatusCode, title: &str, detail: impl Into<String>) -> Response {
    let body = Problem {
        title: title.to_owned(),
        detail: detail.into(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        serde_json::to_vec(&body).unwrap_or_default(),
    )
        .into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "request failed");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal error",
        "the Hub could not complete the request",
    )
}

/// Compares two byte strings in constant time (hard rule 10).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The site's owner: a handler that takes this runs only for a request with the site's owner
/// token. The token is in the headers, so a request without it is refused before the Hub reads
/// its body.
pub(crate) struct Owner;

impl FromRequestParts<Arc<Hub>> for Owner {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, hub: &Arc<Hub>) -> Result<Self, Response> {
        let Some(token) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return Err(problem(
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "a site token is needed",
            ));
        };
        let stored = match hub.db.hub().await {
            Ok(row) => row.and_then(|h| h.owner_token_hash),
            Err(e) => return Err(internal(e)),
        };
        match stored {
            Some(hash) if same(&hash, &sha256(token.as_bytes())) => Ok(Self),
            _ => Err(problem(
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "the site token is not valid",
            )),
        }
    }
}

/// Links the site to this Hub with the one-time secret from the link code, and pins the site's
/// trust anchor list (design/hub.md section 3.1). Returns the site's owner token, once.
///
/// The Hub reads this request before it knows who sent it, so it reads few at a time, takes no
/// more than a link request holds and waits for it only so long (design/hub.md section 4).
#[utoipa::path(
    post, path = "/api/v1/link", tag = "site",
    request_body = LinkRequest,
    responses(
        (status = 200, description = "Linked", body = LinkResponse),
        (status = 400, description = "Not a link request, or its trust anchor list is not valid", body = Problem),
        (status = 403, description = "The link code is wrong, expired or used", body = Problem),
        (status = 408, description = "The request did not arrive in time", body = Problem),
        (status = 413, description = "Larger than a link request", body = Problem),
        (status = 503, description = "As many link requests as the Hub reads at a time are in progress", body = Problem),
    ),
    extensions(("x-nett-scope" = json!("link code")), ("x-nett-risk" = json!("high"))),
)]
pub(crate) async fn link(AxumState(hub): AxumState<Arc<Hub>>, request: Request) -> Response {
    let Ok(_reading) = hub.links.try_acquire() else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many link requests",
            format!("the Hub reads {MAX_LINK_REQUESTS} link requests at a time; try again"),
        );
    };
    let body =
        match tokio::time::timeout(LINK_READ_TIMEOUT, Bytes::from_request(request, &())).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => return problem(e.status(), "Link request not read", e.body_text()),
            Err(_) => {
                return problem(
                    StatusCode::REQUEST_TIMEOUT,
                    "Link request not read",
                    format!(
                        "the request did not arrive within {} seconds",
                        LINK_READ_TIMEOUT.as_secs()
                    ),
                );
            }
        };
    let req: LinkRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => return problem(StatusCode::BAD_REQUEST, "Bad link request", e.to_string()),
    };
    drop(body);
    let anchors: TrustAnchorsDoc = match serde_json::from_value(req.trust_anchors) {
        Ok(a) => a,
        Err(e) => return problem(StatusCode::BAD_REQUEST, "Bad trust anchors", e.to_string()),
    };
    if let Err(e) = TrustAnchors::from_doc(&anchors) {
        return problem(StatusCode::BAD_REQUEST, "Bad trust anchors", e.to_string());
    }
    let (id, secret) = match (random::<13>(), random::<32>()) {
        (Ok(id), Ok(secret)) => (id, secret),
        _ => return internal("the system random number generator failed"),
    };
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let token = format!("nett_tok_{id}_{}", URL_SAFE_NO_PAD.encode(secret));
    let anchors_json = match serde_json::to_string(&anchors) {
        Ok(j) => j,
        Err(e) => return internal(e),
    };
    match hub
        .db
        .link(
            &sha256(&req.secret.0),
            now(),
            &anchors_json,
            &id,
            &sha256(token.as_bytes()),
        )
        .await
    {
        Ok(true) => {
            tracing::info!(token_id = %id, "site linked");
            Json(LinkResponse { token }).into_response()
        }
        Ok(false) => problem(
            StatusCode::FORBIDDEN,
            "Link code not accepted",
            "the link code is wrong, expired or used; run `nett-hub init` on the Hub for a new one",
        ),
        Err(e) => internal(e),
    }
}

/// Pushes the whole site state (design/site.md section 8). Every signed artifact in it is verified
/// against the pinned trust anchors; older versions, changed content under the same version and a
/// revoked machine coming back are refused (design/hub.md section 4). Returns the generation.
#[utoipa::path(
    put, path = "/api/v1/site", tag = "site",
    request_body(content = Object, description = "The site state, as `state.json` in the site directory"),
    responses(
        (status = 200, description = "Accepted", body = PushResponse),
        (status = 400, description = "Not a site state", body = Problem),
        (status = 401, description = "No or a wrong owner token", body = Problem),
        (status = 409, description = "Not accepted, with the reason", body = Problem),
    ),
    security(("owner_token" = [])),
    extensions(("x-nett-scope" = json!("owner")), ("x-nett-risk" = json!("medium"))),
)]
pub(crate) async fn push(_: Owner, AxumState(hub): AxumState<Arc<Hub>>, body: Bytes) -> Response {
    let state = match State::from_json(&body) {
        Ok(s) => s,
        Err(e) => return problem(StatusCode::BAD_REQUEST, "Site not accepted", e.to_string()),
    };
    match hub.push(state, now()).await {
        Ok(generation) => {
            tracing::info!(generation, "site pushed");
            Json(PushResponse { generation }).into_response()
        }
        Err(PushError::Rejected(reason)) => {
            tracing::warn!(%reason, "site push rejected");
            problem(StatusCode::CONFLICT, "Site not accepted", reason)
        }
        Err(PushError::NotLinked) => problem(
            StatusCode::CONFLICT,
            "Not linked",
            "the Hub is not linked to a site",
        ),
        Err(PushError::Db(e)) => internal(e),
    }
}

/// Hub-side enrollment, leave and learned addresses (design/hub.md section 4): the signing tool
/// fetches them first with every command.
/// What happened on the Hub that the site has not taken in yet: admission material of machines
/// that joined, machines that left, and learned public addresses (design/hub.md section 4).
#[utoipa::path(
    get, path = "/api/v1/site/updates", tag = "site",
    responses(
        (status = 200, description = "The updates (nett_site::updates::Updates)", body = Object),
        (status = 401, description = "No or a wrong owner token", body = Problem),
    ),
    security(("owner_token" = [])),
    extensions(("x-nett-scope" = json!("owner")), ("x-nett-risk" = json!("low"))),
)]
pub(crate) async fn updates(_: Owner, AxumState(hub): AxumState<Arc<Hub>>) -> Response {
    match hub.updates().await {
        Ok(updates) => Json(updates).into_response(),
        Err(e) => internal(e),
    }
}

/// The live view's stream (design/top.md section 6): each machine's status reports and samples as
/// they arrive, as server-sent events. While it is open every connected machine samples; closing it
/// is what stops them.
#[utoipa::path(
    get, path = "/api/v1/streams/links", tag = "machines",
    responses(
        (status = 200, description = "Server-sent events: `status` (a `LiveStatus`), `sample` \
            (a `LiveSample`), and `resync` when messages were dropped and the status is to be \
            read again", content_type = "text/event-stream", body = String),
        (status = 401, description = "No or a wrong owner token", body = Problem),
        (status = 503, description = "As many live views as the Hub serves are open", body = Problem),
    ),
    security(("owner_token" = [])),
    extensions(("x-nett-scope" = json!("owner")), ("x-nett-risk" = json!("low"))),
)]
pub(crate) async fn links_stream(_: Owner, AxumState(hub): AxumState<Arc<Hub>>) -> Response {
    use crate::live::{KEEP_ALIVE, MAX_STREAMS, Next};
    use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
    let Some(view) = hub.views.open() else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many live views",
            format!("at most {MAX_STREAMS} live views are open at a time"),
        );
    };
    let events = futures_util::stream::unfold(view, |mut view| async move {
        let event = match view.next().await? {
            Next::Item(item) => SseEvent::default().event(item.event).data(&item.data),
            Next::Resync => SseEvent::default().event("resync").data("{}"),
        };
        Some((Ok::<_, std::convert::Infallible>(event), view))
    });
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .into_response()
}

/// A machine's recent events (design/hub.md section 8), newest first: `?node=<ID>&limit=<n>`.
/// Node IDs need no URL decoding.
#[utoipa::path(
    get, path = "/api/v1/site/events", tag = "machines",
    params(
        ("node" = String, Query, description = "The machine's node ID"),
        ("limit" = Option<i64>, Query, description = "How many, 1 to 100 (default 20)"),
    ),
    responses(
        (status = 200, description = "Newest first", body = Vec<Event>),
        (status = 400, description = "`node` is not a node ID", body = Problem),
        (status = 401, description = "No or a wrong owner token", body = Problem),
    ),
    security(("owner_token" = [])),
    extensions(("x-nett-scope" = json!("owner")), ("x-nett-risk" = json!("low"))),
)]
pub(crate) async fn events(
    _: Owner,
    AxumState(hub): AxumState<Arc<Hub>>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_owned)
    };
    let Some(node) = param("node").filter(|n| n.parse::<nett_core::id::NodeId>().is_ok()) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "Bad query",
            "`node` must be a node ID",
        );
    };
    let limit = param("limit")
        .and_then(|l| l.parse::<i64>().ok())
        .unwrap_or(20)
        .clamp(1, crate::db::EVENTS_PER_NODE);
    match hub.db.events(&node, limit).await {
        Ok(rows) => Json(
            rows.into_iter()
                .map(|r| Event {
                    at: r.at,
                    kind: r.kind,
                    detail: r.detail,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => internal(e),
    }
}

/// Every machine's connection, version, last acknowledgement, upgrade answer and local status
/// (design/hub.md section 3.4).
#[utoipa::path(
    get, path = "/api/v1/site/status", tag = "machines",
    responses(
        (status = 200, description = "The status of every machine", body = StatusResponse),
        (status = 401, description = "No or a wrong owner token", body = Problem),
    ),
    security(("owner_token" = [])),
    extensions(("x-nett-scope" = json!("owner")), ("x-nett-risk" = json!("low"))),
)]
pub(crate) async fn status(_: Owner, AxumState(hub): AxumState<Arc<Hub>>) -> Response {
    let rows = match hub.db.nodes().await {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    let online = hub.online().await;
    let site = hub.site().await;
    let mut machines = Vec::new();
    if let Some(site) = &site {
        for (name, m) in &site.state.machines {
            let row = rows.iter().find(|r| r.node_id == m.node_id.as_str());
            machines.push(MachineStatus {
                name: name.to_string(),
                node_id: m.node_id.to_string(),
                address: m.mesh.ipv4.to_string(),
                online: online.contains(&m.node_id),
                last_seen: row.map(|r| r.last_seen),
                nett_version: row.and_then(|r| r.nett_version.clone()),
                platform: row.and_then(|r| r.platform.clone()),
                applied_generation: row
                    .and_then(|r| r.applied_generation)
                    .and_then(|g| u64::try_from(g).ok()),
                result: row.and_then(|r| r.ack_result.clone()),
                reason: row
                    .and_then(|r| r.ack_reason.clone())
                    .filter(|r| !r.is_empty()),
                status: row
                    .and_then(|r| r.status.as_deref())
                    .and_then(|s| serde_json::from_str(s).ok()),
                status_at: row.and_then(|r| r.status_at),
                upgrade_result: row.and_then(|r| r.upgrade_result.clone()),
                upgrade_reason: row
                    .and_then(|r| r.upgrade_reason.clone())
                    .filter(|r| !r.is_empty()),
                backup_at: row
                    .filter(|r| r.backup_sha256.is_some())
                    .and_then(|r| r.backup_at),
            });
        }
    }
    let backup = hub.latest_backup().await.map(|b| BackupStatus {
        made_at: b.made_at,
        bytes: b.sealed.len() as u64,
        held_by: machines
            .iter()
            .filter(|m| {
                rows.iter().any(|r| {
                    r.node_id == m.node_id && r.backup_sha256.as_deref() == Some(&b.sha256[..])
                })
            })
            .map(|m| m.name.clone())
            .collect(),
    });
    Json(StatusResponse {
        hub_version: env!("CARGO_PKG_VERSION").to_owned(),
        hub_upgrade: hub.upgrade_problem(),
        release: hub.release().map(|r| r.version.to_string()),
        url: hub.url.clone(),
        generation: site.map_or(0, |s| s.generation),
        machines,
        backup,
    })
    .into_response()
}
