//! Reusable Axum extractors enforcing standard sanitized JSON error responses.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::errors::AppError;

/// Optional client peer IP extracted from `ConnectInfo<SocketAddr>` when running on TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionalClientIp(pub Option<IpAddr>);

impl<S> FromRequestParts<S> for OptionalClientIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|connect| connect.0.ip());
        Ok(Self(ip))
    }
}

/// JSON body extractor that converts Serde/syntax errors into sanitized `400 VALIDATION_ERROR`.
#[derive(Debug, Clone)]
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(AppError::Validation(
                "Request Content-Type must be application/json".to_owned(),
            )),
            Err(JsonRejection::JsonDataError(_)) => Err(AppError::Validation(
                "Request JSON does not match expected schema".to_owned(),
            )),
            Err(JsonRejection::JsonSyntaxError(_)) | Err(_) => Err(AppError::Validation(
                "Malformed JSON request body".to_owned(),
            )),
        }
    }
}

/// URL path extractor that maps malformed path parameters (e.g., invalid UUID) to `400 VALIDATION_ERROR`.
#[derive(Debug, Clone)]
pub struct ValidatedPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ValidatedPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(PathRejection::FailedToDeserializePathParams(_)) | Err(_) => Err(
                AppError::Validation("Invalid URL path parameter".to_owned()),
            ),
        }
    }
}

/// URL query extractor that maps invalid or unexpected query parameters to `400 VALIDATION_ERROR`.
#[derive(Debug, Clone)]
pub struct ValidatedQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ValidatedQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(QueryRejection::FailedToDeserializeQueryString(_)) | Err(_) => Err(
                AppError::Validation("Invalid URL query parameter".to_owned()),
            ),
        }
    }
}
