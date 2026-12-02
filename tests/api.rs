use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use rest_api::{app, init_db};
use serde_json::{json, Value};
use sqlx::sqlite::SqlitePoolOptions;
use tower::ServiceExt;


// creates a fresh app with an in memory db for each test
async fn test_app() -> Router {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();

    init_db(&pool).await;
    app(pool)
}

// helper to send a req and get back status + json (Null if empty)
async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }

    let request = match body {
        Some(b) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };

    let  response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    (status, value)
}

// register + login and grab the jwt token
async fn register_and_login(app: &Router, username: &str) -> String {
    let creds = json!({"username": username, "password": "password123"});
    let (status, _) = send(app, Method::POST, "/register", None, Some(creds.clone())).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = send(app, Method::POST, "/login", None, Some(creds)).await;
    assert_eq!(status, StatusCode::OK);
    body["token"].as_str().unwrap().to_string()
}


#[tokio::test]
async fn health_returns_ok() {
    let app = test_app().await;
    let (status, _) = send(&app, Method::GET, "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn tasks_require_a_token() {
    let app = test_app().await;
    let (status, _) = send(&app, Method::GET, "/tasks", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_token_is_rejected() {
    let app = test_app().await;
    let (status, _) = send(&app, Method::GET, "/tasks", Some("not-a-real-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}


#[tokio::test]
async fn duplicate_username_returns_conflict() {
    let app = test_app().await;
    register_and_login(&app, "onder").await;

    let creds = json!({"username": "onder", "password": "password123"});
    let (status, _) = send(&app, Method::POST, "/register", None, Some(creds)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn short_password_is_rejected() {
    let app = test_app().await;
    let creds = json!({"username": "onder", "password": "short"});
    let (status, _) = send(&app, Method::POST, "/register", None, Some(creds)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn wrong_password_is_unauthorized() {
    let app = test_app().await;
    register_and_login(&app, "onder").await;

    let creds = json!({"username": "onder", "password": "wrongpass1"});
    let (status, _) = send(&app, Method::POST, "/login", None, Some(creds)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn create_and_fetch_a_task() {
    let app = test_app().await;
    let token = register_and_login(&app, "onder").await;

    let (status, created) = send(
        &app, Method::POST, "/tasks", Some(&token), Some(json!({ "title": "write tests" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["title"], "write tests");
    assert_eq!(created["done"], false);

    let  id = created["id"].as_i64().unwrap();
    let (status, fetched) =
        send(&app, Method::GET, &format!("/tasks/{id}"), Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["title"], "write tests");
}

#[tokio::test]
async fn empty_title_is_rejected() {
    let app = test_app().await;
    let token = register_and_login(&app, "onder").await;

    let (status, _) = send(
        &app, Method::POST, "/tasks", Some(&token), Some(json!({"title": "   "})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}


#[tokio::test]
async fn partial_update_keeps_other_fields() {
    let app = test_app().await;
    let token = register_and_login(&app, "onder").await;
    let (_, created) = send(
        &app, Method::POST, "/tasks", Some(&token), Some(json!({"title": "keep me"})),
    )
    .await;
    let id = created["id"].as_i64().unwrap();

    // only updating done, title shouldnt change
    let (status, updated) = send(
        &app, Method::PUT, &format!("/tasks/{id}"), Some(&token), Some(json!({"done": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["done"], true);
    assert_eq!(updated["title"], "keep me");
}

#[tokio::test]
async fn delete_removes_the_task() {
    let app = test_app().await;
    let token = register_and_login(&app, "onder").await;
    let (_, created) = send(
        &app, Method::POST, "/tasks", Some(&token), Some(json!({"title": "temporary"})),
    )
    .await;
    let id = created["id"].as_i64().unwrap();
    let uri = format!("/tasks/{id}");

    let (status, _) = send(&app, Method::DELETE, &uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = send(&app, Method::GET, &uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn missing_task_returns_not_found() {
    let app = test_app().await;
    let token = register_and_login(&app, "onder").await;
    let (status, _) = send(&app, Method::GET, "/tasks/9999", Some(&token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn users_cannot_access_each_others_tasks() {
    let app = test_app().await;
    let alice = register_and_login(&app, "alice").await;
    let bob = register_and_login(&app, "bob").await;

    let (_, created) = send(
        &app, Method::POST, "/tasks", Some(&alice), Some(json!({"title": "private"})),
    )
    .await;
    let uri = format!("/tasks/{}", created["id"].as_i64().unwrap());

    let (status, _) = send(&app, Method::GET, &uri, Some(&bob), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(&app, Method::DELETE, &uri, Some(&bob), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, list) = send(&app, Method::GET, "/tasks", Some(&bob), None).await;
    assert_eq!(list, json!([]));

    // make sure alices task is still there
    let (status, _) = send(&app, Method::GET, &uri, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
}