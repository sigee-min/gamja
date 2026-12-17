//! Single multi-seed delivery policy shared by every `gamja-controller` request.
//!
//! A request is replayed on another seed only when the previous attempt
//! definitely did not apply it: the connection failed before the request was
//! written, the controller redirected before appending (`421`), or the
//! controller answered with a typed pre-append refusal. A reply or transport
//! failure that leaves the outcome open is surfaced as
//! [`Error::OutcomeUnknown`] unless the request is [`Replay::Idempotent`].

use super::rpc::extract_redirect_target;
use crate::{
    http_client::HttpClientError,
    rpc::{http_ctrl::HttpCtrlResponse, http_json::decode_domain_error},
};
use contracts::controller::LeaderRedirect;
use model::{Error, ErrorKind, Result};

pub(crate) use contracts::controller::ControllerReplay as Replay;

/// Seed bookkeeping reported to the caller while the policy runs.
pub(super) enum SeedEvent<'a> {
    /// `origin` answered `200`.
    Answered(&'a str),
    /// `origin` could not serve the request (redirect, refusal or failure).
    Failed(&'a str),
    /// A redirect named `target` as the current leader.
    Redirected(&'a str),
}

/// What one attempt means for the remaining seeds.
enum Step {
    Done(Vec<u8>),
    Next {
        error: Error,
        redirect: Option<String>,
    },
    /// The request may have been applied.
    Ambiguous(Error),
    Stop(Error),
}

/// Deliver one request across `seeds`, following leader redirects.
///
/// `send` performs one attempt against one origin. Returns the `200` body.
pub(super) fn deliver(
    seeds: Vec<String>,
    replay: Replay,
    send: impl FnMut(&str) -> std::result::Result<HttpCtrlResponse, HttpClientError>,
    observe: impl FnMut(SeedEvent<'_>),
) -> Result<Vec<u8>> {
    deliver_with_content_type(seeds, replay, None, send, observe)
}

/// Deliver one request across `seeds`, optionally enforcing an expected `200` `Content-Type`
/// media type fail-closed (e.g., `application/vnd.gamja.ctrl+bin` on binary control routes).
pub(super) fn deliver_with_content_type(
    seeds: Vec<String>,
    replay: Replay,
    expected_content_type: Option<&'static str>,
    mut send: impl FnMut(&str) -> std::result::Result<HttpCtrlResponse, HttpClientError>,
    mut observe: impl FnMut(SeedEvent<'_>),
) -> Result<Vec<u8>> {
    let max_attempts = seeds.len().saturating_add(3);
    let mut queue = seeds;
    let mut idx = 0usize;
    let mut last_err: Option<Error> = None;

    while idx < queue.len() && idx < max_attempts {
        let origin = queue[idx].clone();
        idx += 1;
        let step = match send(&origin) {
            Ok(resp) => classify_reply(resp, expected_content_type),
            Err(err) => classify_failure(err),
        };
        match step {
            Step::Done(body) => {
                observe(SeedEvent::Answered(&origin));
                return Ok(body);
            }
            Step::Next { error, redirect } => {
                observe(SeedEvent::Failed(&origin));
                if let Some(target) = redirect {
                    observe(SeedEvent::Redirected(&target));
                    if !queue[idx..].contains(&target) {
                        queue.insert(idx, target);
                    }
                }
                last_err = Some(error);
            }
            Step::Ambiguous(error) => {
                observe(SeedEvent::Failed(&origin));
                match replay {
                    Replay::Idempotent => last_err = Some(error),
                    Replay::AtMostOnce => {
                        return Err(Error::outcome_unknown(format!(
                            "controller request to {origin} may have been applied: {error}"
                        )));
                    }
                }
            }
            Step::Stop(error) => return Err(error),
        }
    }

    Err(last_err
        .unwrap_or_else(|| Error::ResourceExhausted("gamja-controller quorum unavailable".into())))
}

fn classify_reply(resp: HttpCtrlResponse, expected_content_type: Option<&'static str>) -> Step {
    match resp.status {
        200 => {
            if let Some(expected) = expected_content_type
                && !resp
                    .content_type
                    .as_deref()
                    .is_some_and(|ct| ct.eq_ignore_ascii_case(expected))
            {
                return Step::Stop(Error::Corruption(
                    format!(
                        "controller reply content-type mismatch: expected {expected}, got {:?}",
                        resp.content_type
                    )
                    .into(),
                ));
            }
            Step::Done(resp.body)
        }
        421 => {
            let error = serde_json::from_slice::<LeaderRedirect>(&resp.body)
                .ok()
                .map(|r| r.message)
                .filter(|m| !m.is_empty())
                .map_or_else(
                    || decode_domain_error(421, &resp.body),
                    Error::resource_exhausted,
                );
            Step::Next {
                error,
                redirect: extract_redirect_target(resp.leader_hint, &resp.body),
            }
        }
        503 => {
            let error = decode_domain_error(503, &resp.body);
            // Only an explicit typed `ResourceExhausted` refusal was issued before
            // the proposal reached the log; `OutcomeUnknown` or a malformed/untyped
            // 503 reply is ambiguous and must never be replayed at-most-once.
            if error.kind() == ErrorKind::ResourceExhausted {
                Step::Next {
                    error,
                    redirect: None,
                }
            } else {
                Step::Ambiguous(error)
            }
        }
        status => Step::Stop(decode_domain_error(status, &resp.body)),
    }
}

fn classify_failure(err: HttpClientError) -> Step {
    match err {
        // Authentication failures and local request faults repeat on every
        // seed; stop instead of masking them behind another seed's answer.
        HttpClientError::Untrusted(_)
        | HttpClientError::InvalidUrl(_)
        | HttpClientError::InvalidRequest(_) => Step::Stop(err.into()),
        // The controller answered; every seed would return the same oversized reply.
        HttpClientError::BodyTooLarge(_) => Step::Ambiguous(err.into()),
        err if err.maybe_delivered() => Step::Ambiguous(err.into()),
        // Nothing was sent: try the next seed. If every seed fails this
        // way the caller sees the long-standing "controller unreachable"
        // contract (`OutcomeUnknown`, mapped by callers to "unavailable,
        // retry the same request").
        err => Step::Next {
            error: Error::outcome_unknown(format!("controller transport error: {err}")),
            redirect: None,
        },
    }
}

