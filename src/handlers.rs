use axum::{extract::Path, response::Json};
use serde_json::{json, Value};

pub async fn list_objects() -> Json<Value> {
    Json(json!({
        "objects": []
    }))
}

pub async fn get_object(Path(cid): Path<String>) -> Json<Value> {
    Json(json!({
        "cid": cid,
        "status": "not_found"
    }))
}

pub async fn put_object() -> Json<Value> {
    Json(json!({
        "status": "created"
    }))
}

pub async fn delete_object(Path(cid): Path<String>) -> Json<Value> {
    Json(json!({
        "cid": cid,
        "status": "deleted"
    }))
}
