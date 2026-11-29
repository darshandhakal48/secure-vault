//! SecureVault backend application library root.
//!
//! Provides modular Axum routing, fail-closed startup configuration, bounded SQLx
//! PostgreSQL pooling, authentication/session management, strict Origin + HMAC CSRF
//! middleware, and role-based authorization extractors.

pub mod app;
pub mod config;
pub mod database;
pub mod dto;
pub mod errors;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod repositories;
pub mod routes;
pub mod services;
pub mod state;
pub mod utils;
