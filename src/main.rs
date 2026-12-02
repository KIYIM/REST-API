use rest_api::{app, init_db};
use sqlx::sqlite::SqlitePoolOptions;

#[tokio::main]
async fn main() {
    let pool = SqlitePoolOptions::new()
        .connect("sqlite://tasks.db?mode=rwc")
        .await
        .unwrap();
    init_db(&pool).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app(pool)).await.unwrap();
}