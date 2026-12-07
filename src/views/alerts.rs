use serde::{Deserialize, Serialize};

use crate::models::_entities::alerts;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AlertResponse {
    pub id: i64,
    pub device_id: i64,
    pub reading_id: Option<i64>,
    pub severity: String,
    pub metric: String,
    pub message: String,
    pub value: f64,
    pub threshold: f64,
    pub acknowledged: bool,
    pub acknowledged_at: Option<String>,
    pub created_at: String,
}

impl From<&alerts::Model> for AlertResponse {
    fn from(a: &alerts::Model) -> Self {
        Self {
            id: a.id,
            device_id: a.device_id,
            reading_id: a.reading_id,
            severity: a.severity.clone(),
            metric: a.metric.clone(),
            message: a.message.clone(),
            value: a.value,
            threshold: a.threshold,
            acknowledged: a.acknowledged,
            acknowledged_at: a.acknowledged_at.map(|ts| ts.to_rfc3339()),
            created_at: a.created_at.to_rfc3339(),
        }
    }
}
