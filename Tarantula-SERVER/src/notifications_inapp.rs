//! In-app notifications, the bell (04-T10; roadmap 3.4, DEC-071/105): the consumer of the outbox events that makes
//! one row per recipient in `user_notifications` (`migrations/0280_user_notifications.sql`). The routes that read
//! and mark the rows are in [`crate::notifications_inapp_api`].
//!
//! * **The consumer** ([`UserNotificationConsumer`], the inbox of 03-T2, consumer [`CONSUMER`]) turns
//!   `alert.opened`, `alert.escalated`, `alert.silence_expired`, `alert.resolved` and `notification.dead_letter`
//!   (04-T9) into rows, one per recipient, in a transaction of its own: the organization is the broker's subject,
//!   never a field of the payload, and a row is unique per (person, event). Who receives, what a row says, the cap
//!   and the retention are decided by the routines of the database (the migration explains them).
//! * **The retention** ([`purge`]) is run by the worker of the external notifications (`Notifier::cycle`, about
//!   hourly), so no extra task needs to be started: 90 days, and the rows of who is no longer an active member.

use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    bus::Event,
    outbox::{Handler, HandlerError},
};

pub const CONSUMER: &str = "user_notifications";

/// Inbox handler of the events that feed the bell: one `user_notification_create` per event. An event of another
/// kind is none of its business.
pub struct UserNotificationConsumer;

impl Handler for UserNotificationConsumer {
    async fn handle(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        event: &Event,
    ) -> Result<(), HandlerError> {
        let (reference, revision) = match event.event_type.as_str() {
            "alert.opened" | "alert.escalated" | "alert.silence_expired" | "alert.resolved" => {
                let payload: Value = serde_json::from_slice(&event.payload)
                    .map_err(|_| HandlerError("invalid_payload"))?;
                let alert = payload
                    .get("alert_id")
                    .and_then(Value::as_str)
                    .ok_or(HandlerError("invalid_payload"))?;
                let revision = payload
                    .get("revision")
                    .and_then(Value::as_i64)
                    .filter(|revision| *revision >= 0)
                    .ok_or(HandlerError("invalid_payload"))?;
                (alert.to_owned(), revision)
            }
            "notification.dead_letter" => {
                let payload: Value = serde_json::from_slice(&event.payload)
                    .map_err(|_| HandlerError("invalid_payload"))?;
                let delivery = payload
                    .get("delivery_id")
                    .and_then(Value::as_str)
                    .ok_or(HandlerError("invalid_payload"))?;
                (delivery.to_owned(), 0)
            }
            _ => return Ok(()),
        };
        if reference.is_empty() || reference.len() > 64 || reference.chars().any(char::is_control) {
            return Err(HandlerError("invalid_payload"));
        }
        sqlx::query("SELECT tarantula.user_notification_create($1,$2,$3,$4)")
            .bind(&event.organization_id)
            .bind(&event.event_type)
            .bind(&reference)
            .bind(revision)
            .execute(&mut **transaction)
            .await
            .map(|_| ())
            .map_err(|_| HandlerError("notification_unavailable"))
    }
}

/// The retention of the bell, item by item: `(purged, failed)`. A failure of the whole call is `None`.
pub async fn purge(pool: &PgPool) -> Option<(i32, i32)> {
    sqlx::query_as("SELECT r_purged,r_failed FROM tarantula.user_notification_purge()")
        .fetch_one(pool)
        .await
        .ok()
}
